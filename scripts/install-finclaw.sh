#!/usr/bin/env bash
# Download and install a pinned FinClaw CLI release to $FINCLAW_INSTALL_DIR
# (default: $PWD/.finclaw-bin). FinClaw is NOT part of FinTether's Apache-2.0 license;
# you bring your own binary and accept upstream FinClaw terms.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=/dev/null
source "$ROOT/scripts/finclaw-release.env"
INSTALL_DIR="${FINCLAW_INSTALL_DIR:-$ROOT/.finclaw-bin}"
mkdir -p "$INSTALL_DIR"

os="$(uname -s | tr '[:upper:]' '[:lower:]')"
arch="$(uname -m)"
case "$os" in
  linux)
    [[ "$arch" == "x86_64" || "$arch" == "amd64" ]] || {
      echo "install-finclaw: unsupported linux arch $arch" >&2
      exit 1
    }
    URL="$FINCLAW_LINUX_X64_URL"
    SHA="$FINCLAW_LINUX_X64_SHA256"
    ;;
  darwin)
    [[ "$arch" == "arm64" ]] || {
      echo "install-finclaw: macOS CI is arm64" >&2
      exit 1
    }
    URL="$FINCLAW_MACOS_ARM64_URL"
    SHA="$FINCLAW_MACOS_ARM64_SHA256"
    ;;
  *)
    echo "install-finclaw: unsupported OS $os" >&2
    exit 1
    ;;
esac

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
ARCHIVE="$TMP/finclaw.tar.zst"
curl -fsSL -o "$ARCHIVE" "$URL"
ACTUAL="$(sha256sum "$ARCHIVE" | awk '{print $1}')"
if [[ "$ACTUAL" != "$SHA" ]]; then
  echo "install-finclaw: checksum mismatch" >&2
  exit 1
fi
command -v zstd >/dev/null || { echo "install-finclaw: need zstd" >&2; exit 1; }
zstd -d -f "$ARCHIVE" -o "$TMP/finclaw.tar"
tar -xf "$TMP/finclaw.tar" -C "$TMP"
BIN="$(find "$TMP" -name finclaw -type f | head -1)"
cp "$BIN" "$INSTALL_DIR/finclaw"
chmod 755 "$INSTALL_DIR/finclaw"
echo "$INSTALL_DIR/finclaw"