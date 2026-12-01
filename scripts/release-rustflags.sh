#!/usr/bin/env bash
# Append release --remap-path-prefix flags so packaged binaries omit builder paths.
# Usage: source scripts/release-rustflags.sh   (from repository root or any cwd)
# Preserves existing RUSTFLAGS / CARGO_ENCODED_RUSTFLAGS when already set.
set -euo pipefail

_release_rustflags_root() {
  local script
  script="${BASH_SOURCE[0]:-$0}"
  if [[ "$script" == /* ]]; then
    cd "$(dirname "$script")/.." && pwd
  else
    cd "$(dirname "$script")/.." && pwd
  fi
}

_release_rustflags_resolve() {
  local p="$1"
  if [[ -z "$p" ]]; then
    return 1
  fi
  if [[ -d "$p" ]]; then
    (cd "$p" && pwd -P)
  elif [[ -e "$p" ]]; then
    local parent base
    parent="$(dirname "$p")"
    base="$(basename "$p")"
    if [[ -d "$parent" ]]; then
      echo "$(cd "$parent" && pwd -P)/${base}"
    else
      echo "$p"
    fi
  else
  # Best-effort: resolve parent when the leaf does not exist yet (e.g. target paths).
    local parent
    parent="$(dirname "$p")"
    if [[ -d "$parent" ]]; then
      echo "$(cd "$parent" && pwd -P)/$(basename "$p")"
    else
      echo "$p"
    fi
  fi
}

_release_rustflags_has_flag() {
  local needle="$1"
  local f
  for f in ${RUSTFLAGS:-}; do
    if [[ "$f" == "$needle" ]]; then
      return 0
    fi
  done
  return 1
}

_release_rustflags_add_prefix() {
  local abs="$1"
  local neutral="$2"
  local flag="--remap-path-prefix=${abs}/=${neutral}/"
  if _release_rustflags_has_flag "$flag"; then
    return 0
  fi
  if [[ -n "${RUSTFLAGS:-}" ]]; then
    RUSTFLAGS="${RUSTFLAGS} ${flag}"
  else
    RUSTFLAGS="${flag}"
  fi
}

ROOT="$(_release_rustflags_root)"
ROOT_ABS="$(_release_rustflags_resolve "$ROOT")"

CARGO_HOME_ABS="$(_release_rustflags_resolve "${CARGO_HOME:-$HOME/.cargo}")"
RUSTUP_HOME_ABS=""
if [[ -d "${RUSTUP_HOME:-$HOME/.rustup}" ]]; then
  RUSTUP_HOME_ABS="$(_release_rustflags_resolve "${RUSTUP_HOME:-$HOME/.rustup}")"
elif command -v rustup >/dev/null 2>&1; then
  rustc_path="$(command -v rustc)"
  if [[ -n "$rustc_path" ]]; then
    toolchain_dir="$(cd "$(dirname "$rustc_path")/.." && pwd -P 2>/dev/null || true)"
    if [[ -n "$toolchain_dir" && "$toolchain_dir" == *"/toolchains/"* ]]; then
      RUSTUP_HOME_ABS="$(echo "$toolchain_dir" | sed 's|/toolchains/.*||')"
    fi
  fi
fi

HOME_ABS=""
if [[ -n "${HOME:-}" ]]; then
  HOME_ABS="$(_release_rustflags_resolve "$HOME")"
fi

# Seed RUSTFLAGS from CARGO_ENCODED_RUSTFLAGS when RUSTFLAGS is empty (preserve prior env).
if [[ -z "${RUSTFLAGS:-}" && -n "${CARGO_ENCODED_RUSTFLAGS:-}" ]]; then
  RUSTFLAGS="${CARGO_ENCODED_RUSTFLAGS//$'\x1f'/ }"
fi

_release_rustflags_add_prefix "$CARGO_HOME_ABS" "/cargo"
_release_rustflags_add_prefix "$ROOT_ABS" "/build"
if [[ -n "$RUSTUP_HOME_ABS" ]]; then
  _release_rustflags_add_prefix "$RUSTUP_HOME_ABS" "/rustc"
fi
if [[ -n "$HOME_ABS" && "$HOME_ABS" != "$CARGO_HOME_ABS" ]]; then
  _release_rustflags_add_prefix "$HOME_ABS" "/home"
fi

export RUSTFLAGS

# CARGO_ENCODED_RUSTFLAGS (unit separator 0x1f) for toolchains that prefer it.
encoded=""
flag=""
for flag in ${RUSTFLAGS:-}; do
  if [[ -n "$encoded" ]]; then
    encoded+=$'\x1f'
  fi
  encoded+="$flag"
done
export CARGO_ENCODED_RUSTFLAGS="$encoded"