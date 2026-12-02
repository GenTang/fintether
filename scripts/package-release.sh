#!/usr/bin/env bash
# Package signed-off release archives with a short README.
# Usage:
#   scripts/package-release.sh <version> <kind> <dest-dir> <binary> [binary...]
# kind is one of: linux-server | linux-gateway-x64 | linux-gateway-arm64 | linux-daemon | macos-daemon | windows-daemon
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

export COPYFILE_DISABLE=1

if [[ $# -lt 4 ]]; then
  echo "usage: $0 <version> <kind> <dest-dir> <binary> [binary...]" >&2
  exit 2
fi

VERSION="$1"
KIND="$2"
DEST_DIR="$3"
shift 3

if [[ ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$ ]]; then
  echo "version must look like 0.1.0 with no leading v (got: '${VERSION}')" >&2
  exit 1
fi

case "$KIND" in
  linux-server)
    name="fintether-server-v${VERSION}-linux-x64"
    title="FinTether Linux server (x86_64)"
    contents="- \`fintether-gateway\` — the gateway
- \`fintether-cli\` — admin / operator CLI (including \`audit-verify\`)"
    ;;
  linux-gateway-x64)
    name="fintether-gateway-v${VERSION}-linux-x64"
    title="FinTether gateway for Linux (x86_64)"
    contents="- \`fintether-gateway\` — owner gateway (musl-linked; portable on common x86_64 Linux)
- \`fintether-cli\` — admin / operator CLI (including \`audit-verify\`)"
    ;;
  linux-gateway-arm64)
    name="fintether-gateway-v${VERSION}-linux-arm64"
    title="FinTether gateway for Linux (ARM64)"
    contents="- \`fintether-gateway\` — owner gateway (musl-linked; portable on common AArch64 Linux)
- \`fintether-cli\` — admin / operator CLI (including \`audit-verify\`)"
    ;;
  linux-daemon)
    name="fintetherd-v${VERSION}-linux-x64"
    title="FinTether device daemon for Linux (x86_64)"
    contents="- \`fintetherd\` — the device daemon (musl-linked; portable on common x86_64 Linux)"
    ;;
  macos-daemon)
    name="fintetherd-v${VERSION}-macos-arm64"
    title="FinTether device daemon for macOS (Apple silicon)"
    contents="- \`fintetherd\` — the device daemon"
    ;;
  windows-daemon)
    name="fintetherd-v${VERSION}-windows-x64"
    title="FinTether device daemon for Windows (x64)"
    contents="- \`fintetherd.exe\` — the device daemon
- \`install.ps1\` / \`uninstall.ps1\` — user-local install and uninstall helpers"
    ;;
  *)
    echo "unknown kind: ${KIND} (expected linux-server, linux-gateway-x64, linux-gateway-arm64, linux-daemon, macos-daemon, or windows-daemon)" >&2
    exit 2
    ;;
esac

mkdir -p "$DEST_DIR"
DEST_DIR="$(cd "$DEST_DIR" && pwd)"
stage="${DEST_DIR}/${name}"
rm -rf "$stage"
mkdir -p "$stage"

for bin in "$@"; do
  if [[ ! -f "$bin" ]]; then
    echo "missing binary: ${bin}" >&2
    exit 1
  fi
  cp "$bin" "$stage/"
  base="$(basename "$bin")"
  if [[ "$base" != *.exe ]]; then
    chmod +x "${stage}/${base}"
  fi
done

find "$stage" -name '._*' -delete

if [[ "$KIND" == "windows-daemon" ]]; then
  for script in install.ps1 uninstall.ps1; do
    src="${ROOT}/packaging/device/windows/${script}"
    if [[ ! -f "$src" ]]; then
      echo "missing Windows installer script: ${src}" >&2
      exit 1
    fi
    cp "$src" "$stage/"
  done
fi

if [[ -f "$ROOT/LICENSE" ]]; then
  cp "$ROOT/LICENSE" "$stage/"
fi

cat > "${stage}/README.md" <<README
# ${title}

Version **${VERSION}**.

This archive contains:

${contents}

The binaries are **unsigned** (not code-signed or notarized). macOS Gatekeeper and Windows SmartScreen may warn the first time you open them.

FinTether is licensed under Apache-2.0; see the repository \`LICENSE\` and \`THIRD_PARTY_LICENSES.md\`.

Build, configure, and operate from source documentation:

- https://github.com/finogeeks/fintether/blob/main/docs/standard-quickstart.md (Standard owner gateway + paired fintetherd)
- https://github.com/finogeeks/fintether/blob/main/docs/getting-started.md (build, tests, legacy token mode)
- https://github.com/finogeeks/fintether/blob/main/docs/production-deployment.md
README

if [[ "$KIND" == "windows-daemon" ]]; then
  cat >> "${stage}/README.md" <<'WINREADME'

## Install (user-local)

1. Unzip this folder.
2. Open PowerShell and run: `pwsh -NoProfile -File install.ps1`
3. Add `%LOCALAPPDATA%\FinTether\bin` to your PATH if you want `fintetherd` on the command line.

Alternatively: `pwsh -NoProfile -File install.ps1 -ArchivePath path\to\this.zip` (install.ps1 must sit next to uninstall.ps1).

Guided `fintetherd pair` / `connect` are not supported on Windows yet; this package prepares the binary for future support and testing.
WINREADME
fi

find "$stage" -name '._*' -delete

tar_create_root_owned() {
  local archive="$1"
  local bundle="$2"
  if tar --version 2>/dev/null | grep -qi GNU; then
    COPYFILE_DISABLE=1 tar -C "$DEST_DIR" -czf "$archive" \
      --owner=0 --group=0 --numeric-owner "$bundle"
  else
    COPYFILE_DISABLE=1 tar -C "$DEST_DIR" -czf "$archive" \
      --uid 0 --gid 0 --uname root --gname root "$bundle"
  fi
}

case "$KIND" in
  windows-daemon)
    rm -f "${DEST_DIR}/${name}.zip"
    if command -v zip >/dev/null 2>&1; then
      (cd "$DEST_DIR" && zip -r "${name}.zip" "$name")
    else
      python3 - "$DEST_DIR" "$name" <<'PY'
import sys
import zipfile
from pathlib import Path

dest, name = sys.argv[1], sys.argv[2]
root = Path(dest)
stage = root / name
archive = root / f"{name}.zip"
with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    for path in stage.rglob("*"):
        if path.is_file():
            zf.write(path, path.relative_to(root).as_posix())
PY
    fi
    echo "wrote ${DEST_DIR}/${name}.zip"
    ;;
  *)
    rm -f "${DEST_DIR}/${name}.tar.gz"
    archive="${DEST_DIR}/${name}.tar.gz"
    tar_create_root_owned "$archive" "$name"
    bash "${SCRIPT_DIR}/check-release-artifact.sh" "$archive"
    echo "wrote ${archive}"
    ;;
esac