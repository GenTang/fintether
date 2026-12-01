#!/usr/bin/env bash
# Offline tests for install.sh and install-gateway.sh (no network).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
INSTALL_SH="${ROOT}/install.sh"
GATEWAY_SH="${ROOT}/install-gateway.sh"
PASS=0
FAIL=0

assert_fail() {
  local title="$1"
  shift
  if "$@" >/dev/null 2>&1; then
    printf 'FAIL (expected failure): %s\n' "$title" >&2
    FAIL=$((FAIL + 1))
  else
    printf 'ok %s\n' "$title"
    PASS=$((PASS + 1))
  fi
}

assert_ok() {
  local title="$1"
  shift
  if "$@" >/dev/null 2>&1; then
    printf 'ok %s\n' "$title"
    PASS=$((PASS + 1))
  else
    printf 'FAIL: %s\n' "$title" >&2
    FAIL=$((FAIL + 1))
  fi
}

make_fake_daemon_archive() {
  local ver="$1"
  local kind="$2"
  local out_dir="$3"
  local name="fintetherd-v${ver}-${kind}"
  local stage="${out_dir}/${name}"
  mkdir -p "$stage"
  printf '#!/bin/sh\necho fintetherd-fake\n' >"${stage}/fintetherd"
  chmod 0755 "${stage}/fintetherd"
  tar -C "$out_dir" -czf "${out_dir}/${name}.tar.gz" "$name"
}

make_fake_gateway_archive() {
  local ver="$1"
  local kind="$2"
  local out_dir="$3"
  local name="fintether-gateway-v${ver}-${kind}"
  local stage="${out_dir}/${name}"
  mkdir -p "$stage"
  for b in fintether-gateway fintether-cli; do
    printf '#!/bin/sh\necho %s-fake\n' "$b" >"${stage}/${b}"
    chmod 0755 "${stage}/${b}"
  done
  printf '# gateway\n' >"${stage}/README.md"
  tar -C "$out_dir" -czf "${out_dir}/${name}.tar.gz" "$name"
}

write_sums() {
  local dir="$1"
  : >"${dir}/SHA256SUMS"
  for f in "$dir"/*.tar.gz; do
  [ -f "$f" ] || continue
    if command -v sha256sum >/dev/null 2>&1; then
      h="$(sha256sum "$f" | awk '{print $1}')"
    else
      h="$(shasum -a 256 "$f" | awk '{print $1}')"
    fi
    printf '%s  %s\n' "$h" "$(basename "$f")" >>"${dir}/SHA256SUMS"
  done
}

VER="9.9.9-test"
BASE="$(mktemp -d)"
trap 'rm -rf "$BASE"' EXIT

make_fake_daemon_archive "$VER" "linux-x64" "$BASE"
make_fake_daemon_archive "$VER" "macos-arm64" "$BASE"
make_fake_gateway_archive "$VER" "linux-x64" "$BASE"
write_sums "$BASE"
printf '{"version":"%s"}\n' "$VER" >"${BASE}/release-metadata.json"

HOME_TMP="$(mktemp -d)"
export HOME="$HOME_TMP"

# Happy path Linux fintetherd
assert_ok "linux fintetherd install" \
  env FINTETHER_VERSION="$VER" FINTETHER_DOWNLOAD_BASE="$BASE" \
    FINTETHER_MOCK_UNAME_S=Linux FINTETHER_MOCK_UNAME_M=x86_64 \
    sh "$INSTALL_SH"

[ -x "${HOME_TMP}/.local/bin/fintetherd" ] || { printf 'FAIL: binary missing\n' >&2; FAIL=$((FAIL + 1)); }

HOME_MAC="$(mktemp -d)"
export HOME="$HOME_MAC"
MAC_ROOT="${HOME_MAC}/Library/Application Support/FinTether"
MAC_BIN="${MAC_ROOT}/bin"
if out="$(
  env FINTETHER_VERSION="$VER" FINTETHER_DOWNLOAD_BASE="$BASE" \
    FINTETHER_MOCK_UNAME_S=Darwin FINTETHER_MOCK_UNAME_M=arm64 \
    sh "$INSTALL_SH" 2>&1
)"; then
  printf 'ok darwin arm64 fintetherd install\n'
  PASS=$((PASS + 1))
else
  printf 'FAIL: darwin arm64 fintetherd install\n%s\n' "$out" >&2
  FAIL=$((FAIL + 1))
fi
[ -x "${MAC_BIN}/fintetherd" ] || { printf 'FAIL: macOS binary missing\n' >&2; FAIL=$((FAIL + 1)); }
[ -f "${MAC_ROOT}/uninstall-macos.sh" ] || { printf 'FAIL: uninstall-macos.sh missing\n' >&2; FAIL=$((FAIL + 1)); }
[ -f "${MAC_ROOT}/README-INSTALLED.txt" ] || { printf 'FAIL: README-INSTALLED.txt missing\n' >&2; FAIL=$((FAIL + 1)); }
case "$out" in
  *'export PATH='*) ;;
  *)
    printf 'FAIL: macOS install did not print PATH hint\n' >&2
    FAIL=$((FAIL + 1))
    ;;
esac

LOCAL_MAC="$(mktemp -d)"
make_fake_daemon_archive "$VER" "macos-arm64" "$LOCAL_MAC"
MAC_ARCHIVE="${LOCAL_MAC}/fintetherd-v${VER}-macos-arm64.tar.gz"
HOME_WRAP="$(mktemp -d)"
export HOME="$HOME_WRAP"
WRAPPER="${ROOT}/packaging/device/macos/install.sh"
if [ "$(uname -s)" = Darwin ] && [ "$(uname -m)" = arm64 ]; then
  assert_ok "macos packaging wrapper local archive" bash "$WRAPPER" "$MAC_ARCHIVE"
else
  assert_ok "macos local archive (wrapper entrypoint)" \
    env FINTETHER_MOCK_UNAME_S=Darwin FINTETHER_MOCK_UNAME_M=arm64 \
      sh "$INSTALL_SH" "$MAC_ARCHIVE"
fi

export HOME="$HOME_TMP"

# Tampered checksum
TAMP="$(mktemp -d)"
cp "${BASE}/fintetherd-v${VER}-linux-x64.tar.gz" "$TAMP/"
echo 'deadbeef  fintetherd-v'"${VER}"'-linux-x64.tar.gz' >"${TAMP}/SHA256SUMS"
assert_fail "tampered checksum rejected" \
  env FINTETHER_VERSION="$VER" FINTETHER_DOWNLOAD_BASE="$TAMP" \
    FINTETHER_MOCK_UNAME_S=Linux FINTETHER_MOCK_UNAME_M=x86_64 \
    sh "$INSTALL_SH"

# Missing checksum line
NOLINE="$(mktemp -d)"
cp "${BASE}/fintetherd-v${VER}-linux-x64.tar.gz" "$NOLINE/"
printf 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  other-file.tar.gz\n' >"${NOLINE}/SHA256SUMS"
assert_fail "missing checksum line rejected" \
  env FINTETHER_VERSION="$VER" FINTETHER_DOWNLOAD_BASE="$NOLINE" \
    FINTETHER_MOCK_UNAME_S=Linux FINTETHER_MOCK_UNAME_M=x86_64 \
    sh "$INSTALL_SH"

# Unsupported platform (Linux arm64 device)
assert_fail "linux arm64 device unsupported" \
  env FINTETHER_VERSION="$VER" FINTETHER_DOWNLOAD_BASE="$BASE" \
    FINTETHER_MOCK_UNAME_S=Linux FINTETHER_MOCK_UNAME_M=aarch64 \
    sh "$INSTALL_SH"

# Gateway refuses non-root
assert_fail "gateway refuses non-root" \
  env FINTETHER_VERSION="$VER" FINTETHER_DOWNLOAD_BASE="$BASE" \
    FINTETHER_MOCK_UNAME_M=x86_64 sh "$GATEWAY_SH"

GW_ROOT="$(mktemp -d)"
GW_HOME="${GW_ROOT}/home"
mkdir -p "$GW_HOME"
export FINTETHER_GATEWAY_TEST_ROOT="$GW_ROOT"
export FINTETHER_INSTALL_GATEWAY_ALLOW_NONROOT=1
export FINTETHER_VERSION="$VER"
export FINTETHER_DOWNLOAD_BASE="$BASE"
export FINTETHER_MOCK_UNAME_M=x86_64
export FINTETHER_PREFIX="${GW_ROOT}/usr/local/bin"
export HOME="$GW_HOME"

assert_ok "gateway non-root test install" sh "$GATEWAY_SH"
[ -x "${GW_ROOT}/usr/local/bin/fintether-gateway" ] || { printf 'FAIL: gateway binary\n' >&2; FAIL=$((FAIL + 1)); }

ENV_PATH="${GW_ROOT}/etc/fintether/gateway.env"
echo 'FINTETHER_OWNER_ORIGIN=https://keep.example:8788' >"$ENV_PATH"
before="$(cat "$ENV_PATH")"
assert_ok "gateway re-run preserves gateway.env" sh "$GATEWAY_SH"
after="$(cat "$ENV_PATH")"
[ "$before" = "$after" ] || { printf 'FAIL: gateway.env overwritten\n' >&2; FAIL=$((FAIL + 1)); }

assert_fail "invalid FINTETHER_VERSION rejected" \
  env FINTETHER_VERSION='not-semver' FINTETHER_DOWNLOAD_BASE="$BASE" \
    FINTETHER_MOCK_UNAME_S=Linux FINTETHER_MOCK_UNAME_M=x86_64 \
    sh "$INSTALL_SH"

assert_fail "checksum hash not 64 hex rejected" \
  env FINTETHER_VERSION="$VER" FINTETHER_DOWNLOAD_BASE="$TAMP" \
    FINTETHER_MOCK_UNAME_S=Linux FINTETHER_MOCK_UNAME_M=x86_64 \
    sh "$INSTALL_SH"

LOCAL_BAD="$(mktemp -d)"
make_fake_daemon_archive "$VER" "macos-arm64" "$LOCAL_BAD"
BAD_ARCHIVE="${LOCAL_BAD}/fintetherd-v${VER}-macos-arm64.tar.gz"
assert_fail "local archive os mismatch" \
  env FINTETHER_MOCK_UNAME_S=Linux FINTETHER_MOCK_UNAME_M=x86_64 \
    sh "$INSTALL_SH" "$BAD_ARCHIVE"

mkdir -p "${GW_ROOT}/etc/fintether/tls"
: >"${GW_ROOT}/etc/fintether/tls/fullchain.pem"
: >"${GW_ROOT}/etc/fintether/tls/privkey.pem"
printf '%s\n' 'FINTETHER_OWNER_ORIGIN=https://gw.example.com:8788' >"$ENV_PATH"
assert_fail "gateway --enable refuses template env" \
  env FINTETHER_VERSION="$VER" FINTETHER_DOWNLOAD_BASE="$BASE" \
    FINTETHER_MOCK_UNAME_M=x86_64 FINTETHER_INSTALL_GATEWAY_ALLOW_NONROOT=1 \
    FINTETHER_GATEWAY_TEST_ROOT="$GW_ROOT" FINTETHER_PREFIX="${GW_ROOT}/usr/local/bin" \
    sh "$GATEWAY_SH" --enable

# Truncated script must not install
TRUNC_HOME="$(mktemp -d)"
export HOME="$TRUNC_HOME"
main_line="$(grep -n '^main "\$@"$' "$INSTALL_SH" | head -1 | cut -d: -f1)"
if [ -n "$main_line" ] && [ "$main_line" -gt 1 ]; then
  head -n "$((main_line - 1))" "$INSTALL_SH" | env FINTETHER_MOCK_UNAME_S=Linux FINTETHER_MOCK_UNAME_M=x86_64 sh >/dev/null 2>&1 || true
  if [ -x "${TRUNC_HOME}/.local/bin/fintetherd" ]; then
    printf 'FAIL: truncated run installed binary\n' >&2
    FAIL=$((FAIL + 1))
  else
    printf 'ok truncated install.sh is inert\n'
    PASS=$((PASS + 1))
  fi
else
  printf 'FAIL: could not find main line in install.sh\n' >&2
  FAIL=$((FAIL + 1))
fi

assert_fail "http:// download base rejected" \
  env FINTETHER_VERSION="$VER" FINTETHER_DOWNLOAD_BASE='http://evil.local/base' \
    FINTETHER_MOCK_UNAME_S=Linux FINTETHER_MOCK_UNAME_M=x86_64 \
    sh "$INSTALL_SH"

assert_fail "dash download base rejected" \
  env FINTETHER_VERSION="$VER" FINTETHER_DOWNLOAD_BASE='-oops' \
    FINTETHER_MOCK_UNAME_S=Linux FINTETHER_MOCK_UNAME_M=x86_64 \
    sh "$INSTALL_SH"

assert_fail "refuse uid 0" \
  env FINTETHER_VERSION="$VER" FINTETHER_DOWNLOAD_BASE="$BASE" \
    FINTETHER_MOCK_UNAME_S=Linux FINTETHER_MOCK_UNAME_M=x86_64 FINTETHER_MOCK_ID_U=0 \
    sh "$INSTALL_SH"

assert_fail "gateway ALLOW_NONROOT ignored without TEST_ROOT" \
  env -u FINTETHER_GATEWAY_TEST_ROOT FINTETHER_VERSION="$VER" FINTETHER_DOWNLOAD_BASE="$BASE" \
    FINTETHER_MOCK_UNAME_M=x86_64 FINTETHER_INSTALL_GATEWAY_ALLOW_NONROOT=1 \
    sh "$GATEWAY_SH"

BAD_TAR_DIR="$(mktemp -d)"
BAD_ARCHIVE="$(
  python3 - "$BAD_TAR_DIR" "$VER" <<'PY'
import io, os, sys, tarfile
out_dir, ver = sys.argv[1], sys.argv[2]
name = f"fintetherd-v{ver}-linux-x64"
path = os.path.join(out_dir, f"{name}.tar.gz")
with tarfile.open(path, "w:gz") as tf:
    info = tarfile.TarInfo(name=f"{name}/../evil")
    info.size = 1
    tf.addfile(info, io.BytesIO(b"x"))
print(path)
PY
)"
assert_fail "tar path-slip rejected" \
  env FINTETHER_MOCK_UNAME_S=Linux FINTETHER_MOCK_UNAME_M=x86_64 \
    sh "$INSTALL_SH" "$BAD_ARCHIVE"

HOME_MAC2="$(mktemp -d)"
export HOME="$HOME_MAC2"
assert_ok "darwin --service stages plist only" \
  env FINTETHER_VERSION="$VER" FINTETHER_DOWNLOAD_BASE="$BASE" \
    FINTETHER_MOCK_UNAME_S=Darwin FINTETHER_MOCK_UNAME_M=arm64 \
    sh "$INSTALL_SH" --service
STAGED="${HOME_MAC2}/Library/Application Support/FinTether/launchd/ai.finaios.fintetherd.plist"
LA="${HOME_MAC2}/Library/LaunchAgents/ai.finaios.fintetherd.plist"
[ -f "$STAGED" ] || { printf 'FAIL: staged plist missing\n' >&2; FAIL=$((FAIL + 1)); }
[ ! -f "$LA" ] || { printf 'FAIL: LaunchAgents plist must not exist at install time\n' >&2; FAIL=$((FAIL + 1)); }

GW_FRESH="$(mktemp -d)"
export FINTETHER_GATEWAY_TEST_ROOT="$GW_FRESH"
export FINTETHER_INSTALL_GATEWAY_ALLOW_NONROOT=1
export FINTETHER_VERSION="$VER"
export FINTETHER_DOWNLOAD_BASE="$BASE"
export FINTETHER_MOCK_UNAME_M=x86_64
export FINTETHER_PREFIX="${GW_FRESH}/usr/local/bin"
export HOME="$GW_FRESH"
assert_ok "gateway env mode 0640" sh "$GATEWAY_SH"
env_mode="$(stat -c '%a' "${GW_FRESH}/etc/fintether/gateway.env" 2>/dev/null || stat -f '%OLp' "${GW_FRESH}/etc/fintether/gateway.env")"
[ "$env_mode" = "640" ] || { printf 'FAIL: gateway.env mode %s not 640\n' "$env_mode" >&2; FAIL=$((FAIL + 1)); }

chmod 755 "${GW_FRESH}/etc/fintether/tls" 2>/dev/null || chmod 777 "${GW_FRESH}/etc/fintether/tls"
assert_ok "gateway tls dir tightened on re-run" sh "$GATEWAY_SH"
tls_mode="$(stat -c '%a' "${GW_FRESH}/etc/fintether/tls" 2>/dev/null || stat -f '%OLp' "${GW_FRESH}/etc/fintether/tls")"
[ "$tls_mode" = "700" ] || { printf 'FAIL: tls dir mode %s not 700\n' "$tls_mode" >&2; FAIL=$((FAIL + 1)); }

printf '\ninstall script tests: %s passed, %s failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ] || exit 1
