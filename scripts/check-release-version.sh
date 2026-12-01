#!/usr/bin/env bash
# Fail unless RELEASE_VERSION (or $1) is a semver-like string that exactly
# matches [workspace.package].version in Cargo.toml. The release workflow
# does not bump the crate version.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VER="${RELEASE_VERSION:-${1:-}}"
if [[ ! "$VER" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$ ]]; then
  echo "release version must look like 0.1.0 with no leading v (got: '${VER}')" >&2
  exit 1
fi
crate_ver="$(
  python3 - "$ROOT/Cargo.toml" <<'PY'
import sys
from pathlib import Path
text = Path(sys.argv[1]).read_text()
in_sec = False
for line in text.splitlines():
    stripped = line.strip()
    if stripped == "[workspace.package]":
        in_sec = True
        continue
    if in_sec and stripped.startswith("[") and stripped.endswith("]"):
        break
    if in_sec and stripped.startswith("version"):
        _, _, raw = stripped.partition("=")
        print(raw.strip().strip('"').strip("'"))
        raise SystemExit(0)
raise SystemExit("workspace.package version not found in Cargo.toml")
PY
)"
if [[ "$VER" != "$crate_ver" ]]; then
  echo "input version ${VER} does not match Cargo.toml workspace.package.version ${crate_ver}" >&2
  echo "Bump the workspace version on the commit you intend to release, then dispatch with that same version." >&2
  exit 1
fi
echo "release version ok: ${VER}"
