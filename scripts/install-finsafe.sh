#!/usr/bin/env bash
# Download and install a pinned FinSafe (FinShield) CLI release to $FINSAFE_INSTALL_DIR
# (default: $PWD/.finsafe-bin). FinSafe is NOT part of FinTether's Apache-2.0 license;
# you bring your own binary and accept upstream FinSafe terms.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=/dev/null
source "$ROOT/scripts/finsafe-release.env"
INSTALL_DIR="${FINSAFE_INSTALL_DIR:-$ROOT/.finsafe-bin}"
mkdir -p "$INSTALL_DIR"

os="$(uname -s | tr '[:upper:]' '[:lower:]')"
arch="$(uname -m)"
case "$os" in
  linux)
    [[ "$arch" == "x86_64" || "$arch" == "amd64" ]] || {
      echo "install-finsafe: unsupported linux arch $arch" >&2
      exit 1
    }
    URL="$FINSAFE_LINUX_X64_URL"
    SHA="$FINSAFE_LINUX_X64_SHA256"
    ;;
  darwin)
    [[ "$arch" == "arm64" ]] || {
      echo "install-finsafe: macOS x86_64 CI uses arm64 finshield tarball on apple runners" >&2
      exit 1
    }
    URL="$FINSAFE_MACOS_ARM64_URL"
    SHA="$FINSAFE_MACOS_ARM64_SHA256"
    ;;
  *)
    echo "install-finsafe: unsupported OS $os (use finsafe_fake on Windows CI)" >&2
    exit 1
    ;;
esac

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
ARCHIVE="$TMP/finshield.tar.zst"
curl -fsSL -o "$ARCHIVE" "$URL"
ACTUAL="$(sha256sum "$ARCHIVE" | awk '{print $1}')"
if [[ "$ACTUAL" != "$SHA" ]]; then
  echo "install-finsafe: checksum mismatch for $URL" >&2
  echo "expected $SHA got $ACTUAL" >&2
  exit 1
fi
if ! command -v zstd >/dev/null; then
  echo "install-finsafe: zstd required" >&2
  exit 1
fi
zstd -d -f "$ARCHIVE" -o "$TMP/finshield.tar"
tar -xf "$TMP/finshield.tar" -C "$TMP"
BIN="$(find "$TMP" -name finsafe -type f | head -1)"
if [[ -z "$BIN" || ! -x "$BIN" ]]; then
  echo "install-finsafe: finsafe binary not found in archive" >&2
  exit 1
fi
cp "$BIN" "$INSTALL_DIR/finsafe"
chmod 755 "$INSTALL_DIR/finsafe"
# Linux cgroup/landlock helpers sit next to finsafe in the tarball — copy for strict mode.
while IFS= read -r helper; do
  cp "$helper" "$INSTALL_DIR/" && chmod 755 "$INSTALL_DIR/$(basename "$helper")"
done < <(find "$TMP" -maxdepth 2 -type f \( -name 'finsafe-helper' -o -name 'finsafe-supervisor' -o -name 'finsafe-landlock-shim' \) 2>/dev/null)
if [[ "$os" == linux && -n "${GITHUB_ACTIONS:-}" ]]; then
  for name in finsafe-helper finsafe-supervisor; do
    bin="$INSTALL_DIR/$name"
    if [[ -x "$bin" ]] && command -v sudo >/dev/null 2>&1; then
      sudo chown root:root "$bin"
      sudo chmod 4755 "$bin"
    fi
  done
fi
echo "$INSTALL_DIR/finsafe"