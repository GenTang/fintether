#!/usr/bin/env bash
# Verify release archives do not leak builder paths, AppleDouble members, or non-root ownership.
# Usage:
#   scripts/check-release-artifact.sh <archive.tar.gz> [archive2...]
#   scripts/check-release-artifact.sh --stage <unpacked-dir>   # check staged tree before tar
set -euo pipefail

die() {
  echo "check-release-artifact: $*" >&2
  exit 1
}

usage() {
  echo "usage: $0 <archive.tar.gz> [...]" >&2
  echo "       $0 --stage <directory>" >&2
  exit 2
}

CHECK_HOME="${CHECK_HOME:-${HOME:-}}"
CHECK_USER="${CHECK_USER:-${USER:-${LOGNAME:-}}}"

violations=0
record_violation() {
  echo "VIOLATION: $*" >&2
  violations=$((violations + 1))
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "missing required command: $1"
}

scan_binary_leaks() {
  local file="$1"
  local rel="$2"
  [[ -f "$file" ]] || return 0
  if [[ "$file" == *.exe ]]; then
    :
  elif [[ ! -x "$file" ]] && ! file -b "$file" 2>/dev/null | grep -qE 'ELF|Mach-O|PE32|executable'; then
    return 0
  fi

  need_cmd strings
  local blob
  blob="$(strings -a "$file" 2>/dev/null || true)"

  if [[ -n "$CHECK_HOME" && "$CHECK_HOME" == /* && ${#CHECK_HOME} -ge 4 ]]; then
    if printf '%s\n' "$blob" | grep -Fq "$CHECK_HOME"; then
      local n
      n="$(printf '%s\n' "$blob" | grep -Fc "$CHECK_HOME" || true)"
      record_violation "${rel}: binary contains CHECK_HOME (${n} lines)"
    fi
  fi

  if [[ -n "$CHECK_USER" ]]; then
  # Path-shaped username leaks only (not bare substrings).
    if printf '%s\n' "$blob" | grep -Eq "/Users/${CHECK_USER}(/|$)"; then
      record_violation "${rel}: binary contains /Users/${CHECK_USER}/ path"
    fi
    if printf '%s\n' "$blob" | grep -Eq "/home/${CHECK_USER}(/|$)"; then
      record_violation "${rel}: binary contains /home/${CHECK_USER}/ path"
    fi
  fi

  if printf '%s\n' "$blob" | grep -Eq '/Users/[A-Za-z0-9._-]+/'; then
    local nu
    nu="$(printf '%s\n' "$blob" | grep -Ec '/Users/[A-Za-z0-9._-]+/' || true)"
    record_violation "${rel}: binary contains /Users/<user>/ path form (${nu} lines)"
  fi

  if printf '%s\n' "$blob" | grep -Eq '/home/[A-Za-z0-9._-]+/'; then
    local nh
    nh="$(printf '%s\n' "$blob" | grep -Ec '/home/[A-Za-z0-9._-]+/' || true)"
    record_violation "${rel}: binary contains /home/<user>/ path form (${nh} lines)"
  fi
}

check_tree() {
  local root="$1"
  local prefix="$2"
  [[ -d "$root" ]] || die "not a directory: $root"

  while IFS= read -r -d '' member; do
    local base rel
    base="$(basename "$member")"
    rel="${prefix}${member#"$root"}"
    if [[ "$base" == ._* ]]; then
      record_violation "${rel}: AppleDouble member"
    fi
    if [[ -f "$member" ]]; then
      scan_binary_leaks "$member" "$rel"
    fi
  done < <(find "$root" -mindepth 1 -print0)
}

tar_numeric_listing() {
  local archive="$1"
  if tar --version 2>/dev/null | grep -qi GNU; then
    tar --numeric-owner -tzvf "$archive"
  else
    tar -tzvf "$archive"
  fi
}

check_tar_archive() {
  local archive="$1"
  [[ -f "$archive" ]] || die "missing archive: $archive"

  local listing member line name uid gid
  listing="$(tar_numeric_listing "$archive" 2>/dev/null || true)"
  if [[ -z "$listing" ]]; then
    die "could not list archive: $archive"
  fi

  while IFS= read -r line; do
    [[ -n "$line" ]] || continue
    # GNU/bsdtar verbose: permissions uid/gid size date time name
    uid="$(echo "$line" | awk '{print $2}' | cut -d/ -f1)"
    gid="$(echo "$line" | awk '{print $2}' | cut -d/ -f2)"
    name="$(echo "$line" | awk '{$1=$2=$3=$4=$5=$6=""; sub(/^ +/,""); print}')"
    if [[ "$name" == */._* ]] || [[ "$(basename "$name")" == ._* ]]; then
      record_violation "${archive}: tarball member ${name} (AppleDouble)"
    fi
    if [[ "$uid" == root && "$gid" == root ]]; then
      :
    elif [[ "$uid" =~ ^[0-9]+$ && "$gid" =~ ^[0-9]+$ ]]; then
      if [[ "$uid" -ne 0 || "$gid" -ne 0 ]]; then
        record_violation "${archive}: member ${name} owned by ${uid}:${gid} (expected 0:0)"
      fi
    else
      record_violation "${archive}: member ${name} owned by ${uid}:${gid} (expected root or 0:0)"
    fi
  done <<<"$listing"

  tmp="$(mktemp -d)"
  tar -xzf "$archive" -C "$tmp"
  check_tree "$tmp" "${archive}:"
  rm -rf "$tmp"
}

stage_mode=0
stage_dir=""
archives=()

if [[ $# -eq 0 ]]; then
  usage
fi

while [[ $# -gt 0 ]]; do
  case "$1" in
    --stage)
      shift
      [[ $# -ge 1 ]] || usage
      stage_mode=1
      stage_dir="$1"
      shift
      ;;
    -h|--help)
      usage
      ;;
    --)
      shift
      break
      ;;
    *)
      archives+=("$1")
      shift
      ;;
  esac
done

for a in "$@"; do
  archives+=("$a")
done

if [[ "$stage_mode" -eq 1 ]]; then
  check_tree "$(cd "$stage_dir" && pwd)" ""
  if [[ "$violations" -gt 0 ]]; then
  die "${violations} violation(s) in stage ${stage_dir}"
  fi
  echo "check-release-artifact: ok (${stage_dir})"
  exit 0
fi

if [[ "${#archives[@]}" -eq 0 ]]; then
  usage
fi

for archive in "${archives[@]}"; do
  case "$archive" in
    *.tar.gz|*.tgz)
      check_tar_archive "$archive"
      ;;
    *)
      die "unsupported archive type (expected .tar.gz): $archive"
      ;;
  esac
done

if [[ "$violations" -gt 0 ]]; then
  die "${violations} violation(s)"
fi
echo "check-release-artifact: ok (${#archives[@]} archive(s))"