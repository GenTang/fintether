#!/usr/bin/env bash
# User-local install/uninstall smoke with isolated LOCALAPPDATA (Git Bash with pwsh on a Windows x64 host).
# Usage: scripts/packaging-install-smoke-windows.sh [path/to/archive]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="$(grep -E '^version = ' "${ROOT}/Cargo.toml" | head -1 | sed 's/.*"\(.*\)".*/\1/')"
ARCHIVE="${1:-${ROOT}/dist/review/${VERSION}/fintetherd-v${VERSION}-windows-x64.zip}"

if [[ ! -f "$ARCHIVE" ]]; then
  echo "missing archive: $ARCHIVE" >&2
  exit 1
fi

SMOKE_BASE="$(mktemp -d)"
export LOCALAPPDATA="${SMOKE_BASE}/AppData/Local"
mkdir -p "$LOCALAPPDATA"
trap 'rm -rf "$SMOKE_BASE"' EXIT

pwsh -NoProfile -File "${ROOT}/packaging/device/windows/install.ps1" -ArchivePath "$ARCHIVE"
test -f "${LOCALAPPDATA}/FinTether/bin/fintetherd.exe"
pwsh -NoProfile -File "${LOCALAPPDATA}/FinTether/uninstall-windows.ps1"
test ! -f "${LOCALAPPDATA}/FinTether/bin/fintetherd.exe"
echo "packaging-install-smoke-windows: OK"