#!/usr/bin/env bash
# Remove user-local fintetherd installed by install.sh (does not delete enrollment data elsewhere).
set -euo pipefail

ROOT="${HOME}/Library/Application Support/FinTether"
for label in ai.finaios.fintetherd com.fintether.review.daemon; do
  PLIST="${HOME}/Library/LaunchAgents/${label}.plist"
  if [[ -f "$PLIST" ]]; then
    launchctl bootout "gui/$(id -u)" "$PLIST" 2>/dev/null || true
    rm -f "$PLIST"
  fi
done

rm -f "${ROOT}/launchd/ai.finaios.fintetherd.plist"
rmdir "${ROOT}/launchd" 2>/dev/null || true
rm -f "${ROOT}/bin/fintetherd"
rmdir "${ROOT}/bin" 2>/dev/null || true
rm -f "${ROOT}/README-INSTALLED.txt" "${ROOT}/uninstall-macos.sh"
rmdir "${ROOT}" 2>/dev/null || true

echo "Removed FinTether user install under ${ROOT} (if present)."
