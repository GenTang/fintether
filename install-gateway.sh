#!/usr/bin/env sh
# Install fintether-gateway and fintether-cli on Linux (root). Download the release, read this script, then run:
#   sudo sh install-gateway.sh
# Do not pipe curl directly into sh for production gateways.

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
usage() {
  cat <<'EOF' >&2
Usage:
  sudo install-gateway.sh [--version <x.y.z>] [--enable]

Requires root. Installs musl-linked fintether-gateway and fintether-cli to /usr/local/bin
(FINTETHER_PREFIX override), creates system user and directories per docs/gateway-setup.md.

Does not generate TLS material or overwrite existing gateway.env, data, or TLS PEMs.
Use --enable to daemon-reload, enable, and start systemd (default: print next steps only).

Environment:
  FINTETHER_VERSION, FINTETHER_PREFIX, FINTETHER_DOWNLOAD_BASE (offline tests only),
  FINTETHER_INSECURE_SKIP_CHECKSUM, FINTETHER_GATEWAY_TEST_ROOT + ALLOW_NONROOT (tests only)
EOF
}

main() {
  set -eu

  REPO="${FINTETHER_REPO:-finogeeks/fintether}"
  VERSION_RAW="${FINTETHER_VERSION:-}"
  SKIP_CHECKSUM="${FINTETHER_INSECURE_SKIP_CHECKSUM:-0}"
  SKIP_CHECKSUM_ENV_NAME="FINTETHER_INSECURE_SKIP_CHECKSUM"
  PREFIX="${FINTETHER_PREFIX:-/usr/local/bin}"
  DEFAULT_PREFIX="/usr/local/bin"
  ENABLE_SERVICE=0

  fintether_validate_repo "$REPO"
  if [ -n "${FINTETHER_DOWNLOAD_BASE:-}" ]; then
    fintether_validate_download_base "$FINTETHER_DOWNLOAD_BASE"
  fi

  while [ "$#" -gt 0 ]; do
    case "$1" in
      -h|--help)
        usage
        return 0
        ;;
      --version)
        [ "$#" -ge 2 ] || fintether_die "--version requires a value"
        VERSION_RAW="$2"
        shift 2
        ;;
      --enable)
        ENABLE_SERVICE=1
        shift
        ;;
      *)
        fintether_die "unknown argument: $1 (see --help)"
        ;;
    esac
  done

  if ! fintether_gateway_test_mode; then
    if [ "$(id -u)" -ne 0 ]; then
      fintether_die "install-gateway.sh must be run as root (e.g. sudo sh install-gateway.sh). Do not curl|sh this script."
    fi
  fi

  os="${FINTETHER_MOCK_UNAME_S:-$(uname -s)}"
  arch="${FINTETHER_MOCK_UNAME_M:-$(uname -m)}"
  [ "$os" = "Linux" ] || fintether_die "gateway installer supports Linux only (got ${os})"

  case "$arch" in
    x86_64|amd64) INSTALL_KIND="linux-x64" ;;
    aarch64|arm64) INSTALL_KIND="linux-arm64" ;;
    *) fintether_die "unsupported Linux machine for gateway: ${arch}" ;;
  esac

  fintether_reject_unexpanded_tilde "$PREFIX"

  if [ "$PREFIX" != "$DEFAULT_PREFIX" ] && ! fintether_gateway_test_mode; then
    fintether_die "FINTETHER_PREFIX is ${PREFIX} but default systemd unit targets ${DEFAULT_PREFIX}; install binaries manually or use default prefix"
  fi

  fintether_need_cmd curl
  fintether_need_cmd mkdir
  fintether_need_cmd mktemp
  fintether_need_cmd tar
  fintether_need_cmd install
  if ! fintether_gateway_test_mode; then
    fintether_need_cmd useradd
  fi

  fintether_resolve_version
  archive_name="fintether-gateway-v${VERSION_STRIP}-${INSTALL_KIND}.tar.gz"
  inner_dir="fintether-gateway-v${VERSION_STRIP}-${INSTALL_KIND}"
  base="$(fintether_release_base)"
  sums_url="${base}/SHA256SUMS"
  archive_url="${base}/${archive_name}"

  stage="$(mktemp -d)"
  cleanup_stage() {
    rm -rf "$stage" >/dev/null 2>&1 || true
  }
  trap cleanup_stage INT TERM EXIT
  cd "$stage" || fintether_die "could not enter temp directory"

  fintether_info "downloading ${archive_url}"
  fintether_fetch_file "$archive_url" "$archive_name"
  if [ "$SKIP_CHECKSUM" != "1" ]; then
    fintether_info "downloading ${sums_url}"
    fintether_fetch_file "$sums_url" SHA256SUMS
    fintether_verify_archive_checksum "$archive_name"
  else
    fintether_info "WARNING: skipping checksum verification (${SKIP_CHECKSUM_ENV_NAME}=1)"
  fi

  fintether_info "extracting ${archive_name}"
  fintether_safe_tar_extract "$archive_name"
  [ -d "$inner_dir" ] || fintether_die "expected directory missing after extract: ${inner_dir}"
  gw="${inner_dir}/fintether-gateway"
  cli="${inner_dir}/fintether-cli"
  [ -f "$gw" ] || fintether_die "missing fintether-gateway in archive"
  [ -f "$cli" ] || fintether_die "missing fintether-cli in archive"

  mkdir -p "$PREFIX"
  install -m 0755 "$gw" "${PREFIX}/fintether-gateway"
  install -m 0755 "$cli" "${PREFIX}/fintether-cli"
  fintether_info "installed ${PREFIX}/fintether-gateway and ${PREFIX}/fintether-cli"

  DATA_DIR="/var/lib/fintether/gateway-data"
  TLS_DIR="/etc/fintether/tls"
  ENV_FILE="/etc/fintether/gateway.env"
  SERVICE_FILE="/etc/systemd/system/fintether-gateway.service"

  if fintether_gateway_test_mode; then
    TEST_ROOT="${FINTETHER_GATEWAY_TEST_ROOT:-}"
    if [ -n "$TEST_ROOT" ]; then
      DATA_DIR="${TEST_ROOT}/var/lib/fintether/gateway-data"
      TLS_DIR="${TEST_ROOT}/etc/fintether/tls"
      ENV_FILE="${TEST_ROOT}/etc/fintether/gateway.env"
      SERVICE_FILE="${TEST_ROOT}/etc/systemd/system/fintether-gateway.service"
    fi
  fi

  if ! fintether_gateway_test_mode; then
    if ! id -u fintether >/dev/null 2>&1; then
      useradd --system --home-dir /var/lib/fintether --shell /usr/sbin/nologin fintether
      fintether_info "created system user fintether"
    fi
  fi

  mkdir -p "$(dirname "$DATA_DIR")" "$(dirname "$TLS_DIR")" "$(dirname "$ENV_FILE")"
  if [ ! -d "$DATA_DIR" ]; then
    fintether_gateway_mkdir_owned "$DATA_DIR"
    fintether_info "created ${DATA_DIR}"
  fi
  if [ ! -d "$TLS_DIR" ]; then
    fintether_gateway_mkdir_owned "$TLS_DIR"
    fintether_info "created ${TLS_DIR}"
  fi
  fintether_gateway_tighten_dir "$DATA_DIR"
  fintether_gateway_tighten_dir "$TLS_DIR"

  if [ ! -f "$ENV_FILE" ]; then
    old_umask="$(umask)"
    umask 027
    cat > "$ENV_FILE" <<'ENV'
# Edit before starting the gateway: set FINTETHER_OWNER_ORIGIN to your public https:// host:port
RUST_LOG=warn,fintether_owner_web_refusal=info
FINTETHER_OWNER_ORIGIN=https://gw.example.com:8788
FINTETHER_HTTP_BIND=0.0.0.0:8788
FINTETHER_OWNER_SETUP_BIND=127.0.0.1:8790
FINTETHER_DATA_DIR=/var/lib/fintether/gateway-data
FINTETHER_TLS_CERT=/etc/fintether/tls/fullchain.pem
FINTETHER_TLS_KEY=/etc/fintether/tls/privkey.pem
ENV
    umask "$old_umask"
    if fintether_gateway_test_mode; then
      :
    else
      chown root:fintether "$ENV_FILE"
      chmod 0640 "$ENV_FILE"
    fi
    fintether_info "wrote template ${ENV_FILE}"
  else
    fintether_info "keeping existing ${ENV_FILE}"
  fi

  if [ ! -f "$SERVICE_FILE" ]; then
    mkdir -p "$(dirname "$SERVICE_FILE")"
    gw_bin="${PREFIX}/fintether-gateway"
    cat > "$SERVICE_FILE" <<UNIT
[Unit]
Description=FinTether gateway
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=fintether
Group=fintether
EnvironmentFile=/etc/fintether/gateway.env
ExecStart=${gw_bin}
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths=/var/lib/fintether/gateway-data
CapabilityBoundingSet=
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true

[Install]
WantedBy=multi-user.target
UNIT
    chmod 0644 "$SERVICE_FILE"
    fintether_info "wrote ${SERVICE_FILE}"
  else
    fintether_info "keeping existing ${SERVICE_FILE}"
  fi

  if [ "$ENABLE_SERVICE" -eq 1 ]; then
    fintether_gateway_preflight_enable "$ENV_FILE" "$TLS_DIR"
    if command -v systemctl >/dev/null 2>&1; then
      systemctl daemon-reload
      systemctl enable --now fintether-gateway
      fintether_info "enabled and started fintether-gateway"
    else
      fintether_die "systemctl not found; cannot --enable"
    fi
  else
    fintether_info "Next steps:"
    fintether_info "  1. Copy your TLS certificate and key into ${TLS_DIR}/ (fullchain.pem, privkey.pem) — not done by this script."
    fintether_info "  2. chown fintether:fintether and chmod 600 the TLS PEM files."
    fintether_info "  3. Edit ${ENV_FILE} (especially FINTETHER_OWNER_ORIGIN)."
    fintether_info "  4. sudo systemctl daemon-reload && sudo systemctl enable --now fintether-gateway"
    fintether_info "  5. Complete owner setup (see docs/gateway-setup.md §5)."
  fi

  fintether_info "done"
}

main "$@"
