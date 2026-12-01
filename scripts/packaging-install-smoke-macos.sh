#!/usr/bin/env bash
# User-local install/uninstall smoke with isolated HOME (no LaunchAgent).
# Usage: scripts/packaging-install-smoke-macos.sh [path/to/archive]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="$(grep -E '^version = ' "${ROOT}/Cargo.toml" | head -1 | sed 's/.*"\(.*\)".*/\1/')"
ARCHIVE="${1:-${ROOT}/dist/review/${VERSION}/fintetherd-v${VERSION}-macos-arm64.tar.gz}"

if [[ ! -f "$ARCHIVE" ]]; then
  echo "missing archive: $ARCHIVE" >&2
  exit 1
fi

SMOKE_HOME="$(mktemp -d)"
export HOME="$SMOKE_HOME"
trap 'rm -rf "$SMOKE_HOME"' EXIT

bash "${ROOT}/packaging/device/macos/install.sh" "$ARCHIVE"
test -x "${HOME}/Library/Application Support/FinTether/bin/fintetherd"
bash "${HOME}/Library/Application Support/FinTether/uninstall-macos.sh" 2>/dev/null \
  || bash "${ROOT}/packaging/device/macos/uninstall.sh"
test ! -e "${HOME}/Library/Application Support/FinTether/bin/fintetherd"
echo "packaging-install-smoke-macos: OK"