# shellcheck shell=sh
# shellcheck disable=SC3043
# Canonical install helpers — must be byte-identical to the block marked
# FINTETHER_INSTALL_LIB_INLINE in install.sh and install-gateway.sh.
# SPDX-License-Identifier: Apache-2.0
# FINTETHER_INSTALL_LIB_INLINE
fintether_die() {
  printf 'error: %s\n' "$1" >&2
  exit 1
}

fintether_info() {
  printf '==> %s\n' "$1" >&2
}

fintether_need_cmd() {
  command -v "$1" >/dev/null 2>&1 || fintether_die "missing required command: $1"
}

fintether_strip_v() {
  # shellcheck disable=SC2001
  echo "$1" | sed 's/^v//'
}

fintether_validate_version() {
  ver="$1"
  printf '%s\n' "$ver" | awk '
    /^[0-9]+\.[0-9]+\.[0-9]+([+-][0-9A-Za-z.-]+)?$/ { ok=1 }
    END { exit ok ? 0 : 1 }
  ' || fintether_die "invalid version: ${ver} (expected semver like 0.1.0, optional -/+ suffix)"
}

fintether_validate_repo() {
  repo="$1"
  printf '%s\n' "$repo" | awk -F/ '
    NF == 2 && $1 ~ /^[A-Za-z0-9._-]+$/ && $2 ~ /^[A-Za-z0-9._-]+$/ { ok = 1 }
    END { exit ok ? 0 : 1 }
  ' || fintether_die "invalid FINTETHER_REPO: ${repo} (expected owner/name)"
}

fintether_validate_download_base() {
  base="${1:-}"
  [ -n "$base" ] || return 0
  case "$base" in
    http://*)
      fintether_die "FINTETHER_DOWNLOAD_BASE must not use http://"
      ;;
    --*)
      fintether_die "invalid FINTETHER_DOWNLOAD_BASE: ${base}"
      ;;
    -*)
      fintether_die "invalid FINTETHER_DOWNLOAD_BASE: ${base}"
      ;;
  esac
}

fintether_reject_unexpanded_tilde() {
  case "$1" in
    "~"|"~"/*|"~root"|"~root"/*)
      fintether_die "please expand ~ in path (use an absolute path like \$HOME/...)"
      ;;
  esac
}

fintether_reject_writable_install_dir() {
  dir="$1"
  if [ ! -d "$dir" ]; then
    return 0
  fi
  if perms="$(stat -c '%a' "$dir" 2>/dev/null)"; then
    :
  elif perms="$(stat -f '%OLp' "$dir" 2>/dev/null)"; then
    :
  else
    return 0
  fi
  others="${perms#"${perms%?}"}"
  rest="${perms%?}"
  group="${rest#"${rest%?}"}"
  case "$others" in 2|3|6|7)
    fintether_die "refusing group- or world-writable install dir: ${dir} (mode ${perms})"
    ;;
  esac
  case "$group" in 2|3|6|7)
    fintether_die "refusing group- or world-writable install dir: ${dir} (mode ${perms})"
    ;;
  esac
}

fintether_stat_mode() {
  path="$1"
  if stat -c '%a' "$path" 2>/dev/null; then
    return 0
  fi
  stat -f '%OLp' "$path"
}

fintether_xml_escape() {
  # shellcheck disable=SC2001
  printf '%s' "$1" | sed \
    -e 's/&/\&amp;/g' \
    -e 's/</\&lt;/g' \
    -e 's/>/\&gt;/g' \
    -e 's/"/\&quot;/g'
}

fintether_curl_https() {
  url="$1"
  dest="$2"
  case "$url" in
    https://*) ;;
    *)
      fintether_die "refusing non-HTTPS download URL: ${url}"
      ;;
  esac
  curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 --retry-delay 1 -o "$dest" -- "$url" \
    || fintether_die "download failed: ${url}"
}

fintether_gateway_test_mode() {
  [ "${FINTETHER_INSTALL_GATEWAY_ALLOW_NONROOT:-0}" = "1" ] \
    && [ -n "${FINTETHER_GATEWAY_TEST_ROOT:-}" ]
}

fintether_safe_tar_extract() {
  archive="$1"
  if ! tar -tzf "$archive" | awk '
    /^\// { exit 1 }
    {
      n = split($0, a, "/")
      for (i = 1; i <= n; i++) {
        if (a[i] == "..") {
          exit 1
        }
      }
    }
    END { exit 0 }
  '; then
    fintether_die "archive contains unsafe paths (absolute or ..): ${archive}"
  fi
  tar -xzf "$archive"
}

fintether_resolve_version() {
  if [ -z "${VERSION_RAW:-}" ]; then
    if [ -n "${FINTETHER_DOWNLOAD_BASE:-}" ]; then
      if [ -f "${FINTETHER_DOWNLOAD_BASE%/}/release-metadata.json" ]; then
        if command -v python3 >/dev/null 2>&1; then
          VERSION_STRIP="$(
            python3 - "${FINTETHER_DOWNLOAD_BASE%/}/release-metadata.json" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    print(json.load(f).get("version", "") or "")
PY
          )"
        else
          VERSION_STRIP="$(
            sed -En 's/.*"version"[[:space:]]*:[[:space:]]*"([^"]*)".*/\1/p' \
              "${FINTETHER_DOWNLOAD_BASE%/}/release-metadata.json" | head -n 1
          )"
        fi
      else
        fintether_die "FINTETHER_VERSION unset and no release-metadata.json under FINTETHER_DOWNLOAD_BASE"
      fi
    else
      # shellcheck disable=SC2153
      fintether_info "resolving latest release for https://github.com/${REPO}"
      latest_json="$(mktemp)"
      if ! curl --proto '=https' --proto-redir '=https' -fsSL \
        -o "$latest_json" -- "https://api.github.com/repos/${REPO}/releases/latest"; then
        rm -f "$latest_json"
        fintether_die "could not fetch latest release from GitHub; pin a version with FINTETHER_VERSION=x.y.z"
      fi
      if command -v python3 >/dev/null 2>&1; then
        VERSION_STRIP="$(
          python3 - "$latest_json" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    d = json.load(f)
tag = d.get("tag_name", "") or ""
print(tag.lstrip("v"))
PY
        )"
      else
        VERSION_STRIP="$(
          sed -En 's/.*"tag_name"[[:space:]]*:[[:space:]]*"(v?[0-9][^"]*)".*/\1/p' "$latest_json" | head -n 1 | sed 's/^v//'
        )"
      fi
      rm -f "$latest_json"
    fi
    [ -n "${VERSION_STRIP:-}" ] || fintether_die "could not parse latest release tag; pin a version with FINTETHER_VERSION=x.y.z"
  else
    VERSION_STRIP="$(fintether_strip_v "$VERSION_RAW")"
  fi
  fintether_validate_version "$VERSION_STRIP"
  version_tag="v${VERSION_STRIP}"
}

fintether_fetch_file() {
  url="$1"
  dest="$2"
  case "$url" in
    file://*)
      if [ -z "${FINTETHER_DOWNLOAD_BASE:-}" ]; then
        fintether_die "file:// fetch requires FINTETHER_DOWNLOAD_BASE (offline tests only)"
      fi
      cp "${url#file://}" "$dest" || fintether_die "could not copy ${url}"
      ;;
    /*|./*|../*)
      if [ -z "${FINTETHER_DOWNLOAD_BASE:-}" ]; then
        fintether_die "local path fetch requires FINTETHER_DOWNLOAD_BASE (offline tests only)"
      fi
      cp "$url" "$dest" || fintether_die "could not copy ${url}"
      ;;
    https://*)
      fintether_curl_https "$url" "$dest"
      ;;
    *)
      fintether_die "refusing download URL (HTTPS required): ${url}"
      ;;
  esac
}

fintether_release_base() {
  if [ -n "${FINTETHER_DOWNLOAD_BASE:-}" ]; then
    fintether_validate_download_base "$FINTETHER_DOWNLOAD_BASE"
    base="${FINTETHER_DOWNLOAD_BASE%/}"
    case "$base" in
      /*|./*|../*)
        printf '%s' "$base"
        ;;
      file://*)
        printf '%s' "${base#file://}"
        ;;
      *)
        printf '%s' "$base"
        ;;
    esac
  else
    printf 'https://github.com/%s/releases/download/%s' "$REPO" "$version_tag"
  fi
}

fintether_verify_archive_checksum() {
  archive_name="$1"
  if [ "${SKIP_CHECKSUM:-0}" = "1" ]; then
    fintether_info "WARNING: skipping checksum verification (${SKIP_CHECKSUM_ENV_NAME}=1)"
    return 0
  fi
  sums_name="${2:-SHA256SUMS}"
  [ -f "$sums_name" ] || fintether_die "missing ${sums_name}"
  c="$(
    awk -v f="$archive_name" 'NF >= 2 && $NF == f { c++ } END { print c + 0 }' "$sums_name"
  )"
  if [ "$c" -ne 1 ]; then
    fintether_die "expected exactly one SHA256 line for ${archive_name} in ${sums_name} (found ${c})"
  fi
  expected_hash="$(
    awk -v f="$archive_name" 'NF >= 2 && $NF == f { print $1; exit }' "$sums_name"
  )"
  [ -n "$expected_hash" ] || fintether_die "empty hash in ${sums_name} for ${archive_name}"
  if ! printf '%s\n' "$expected_hash" | awk 'length($0)==64 && $0 ~ /^[0-9a-fA-F]+$/ { ok=1 } END { exit ok?0:1 }'; then
    fintether_die "invalid SHA256 in ${sums_name} for ${archive_name} (expected 64 hex chars)"
  fi
  expected_hash="$(printf '%s' "$expected_hash" | tr '[:upper:]' '[:lower:]')"
  if command -v shasum >/dev/null 2>&1; then
    actual_hash="$(shasum -a 256 "$archive_name" | awk '{print $1}')"
  elif command -v sha256sum >/dev/null 2>&1; then
    actual_hash="$(sha256sum "$archive_name" | awk '{print $1}')"
  else
    fintether_die "neither shasum nor sha256sum is available; install one, or set ${SKIP_CHECKSUM_ENV_NAME}=1"
  fi
  actual_hash="$(printf '%s' "$actual_hash" | tr '[:upper:]' '[:lower:]')"
  if [ "$expected_hash" != "$actual_hash" ]; then
    fintether_die "SHA256 mismatch for ${archive_name} (expected ${expected_hash}, got ${actual_hash})"
  fi
  fintether_info "checksum OK (${archive_name})"
}

fintether_gateway_mkdir_owned() {
  dir="$1"
  if fintether_gateway_test_mode; then
    install -d -m 700 "$dir"
  else
    install -d -m 700 -o fintether -g fintether "$dir" \
      || fintether_die "could not create ${dir} owned by fintether:fintether"
  fi
}

fintether_gateway_tighten_dir() {
  dir="$1"
  if [ ! -d "$dir" ]; then
    return 0
  fi
  if fintether_gateway_test_mode; then
    chmod 700 "$dir" 2>/dev/null || true
    return 0
  fi
  chmod 700 "$dir" || fintether_die "could not chmod 700 ${dir}"
  chown fintether:fintether "$dir" || fintether_die "could not chown fintether:fintether ${dir}"
}

fintether_gateway_preflight_enable() {
  env_file="$1"
  tls_dir="$2"
  cert="${tls_dir}/fullchain.pem"
  key="${tls_dir}/privkey.pem"
  if [ ! -f "$cert" ] || [ ! -f "$key" ]; then
    fintether_die "--enable requires TLS files ${cert} and ${key}"
  fi
  if grep -q 'gw\.example\.com' "$env_file" 2>/dev/null; then
    fintether_die "--enable refused: edit ${env_file} and set a real FINTETHER_OWNER_ORIGIN (template still references gw.example.com)"
  fi
}