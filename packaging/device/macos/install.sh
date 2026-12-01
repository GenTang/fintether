#!/usr/bin/env bash
# Install unsigned fintetherd from a local release archive (Apple silicon).
# For release downloads, prefer the repository root installer:
#   curl -fsSL https://raw.githubusercontent.com/finogeeks/fintether/main/install.sh | sh
set -euo pipefail

ARCHIVE="${1:?path to fintetherd macOS arm64 .tar.gz}"
REPO_ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "This installer is for macOS only." >&2
  exit 1
fi

if [[ "$(uname -m)" != "arm64" ]]; then
  echo "This package targets Apple silicon (arm64). Got: $(uname -m)" >&2
  exit 1
fi

if [[ ! -f "$ARCHIVE" ]]; then
  echo "Archive not found: $ARCHIVE" >&2
  exit 1
fi

exec sh "${REPO_ROOT}/install.sh" "$ARCHIVE"
