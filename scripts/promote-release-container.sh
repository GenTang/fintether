#!/usr/bin/env bash
# Load a staged docker save tarball and push a single versioned tag (no mutable :latest).
#
# Usage: scripts/promote-release-container.sh <version> <docker-save.tar> <registry/repo>
# Example: scripts/promote-release-container.sh 0.1.0 fintether-gateway-v0.1.0-linux-amd64.docker.tar ghcr.io/org/fintether-gateway
#
# Requires docker login and maintainer authorization. Records digest to stdout.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

if [[ $# -ne 3 ]]; then
  echo "usage: $0 <version> <docker-save.tar> <registry/repo>" >&2
  exit 2
fi

VERSION="$1"
ARCHIVE="$2"
IMAGE_REPO="$3"

if [[ ! -f "$ARCHIVE" ]]; then
  echo "archive not found: $ARCHIVE" >&2
  exit 1
fi

# Reject :latest via IMAGE_REPO suffix or VERSION=latest / non-semver.
if [[ "$IMAGE_REPO" == *:latest ]]; then
  echo "refusing to push :latest; use an explicit version tag" >&2
  exit 1
fi

python3 - "$VERSION" "$ROOT/scripts" <<'PY'
import sys
from pathlib import Path

sys.path.insert(0, sys.argv[2])
from release_common import normalize_version

try:
    normalize_version(sys.argv[1])
except ValueError as exc:
    print(exc, file=sys.stderr)
    raise SystemExit(1)
PY

VERSIONED="${IMAGE_REPO}:${VERSION}"
LOAD_OUT="$(docker load -i "$ARCHIVE")"
echo "$LOAD_OUT"
SRC_TAG="$(echo "$LOAD_OUT" | sed -n 's/^Loaded image: //p' | tail -1)"
if [[ -z "$SRC_TAG" ]]; then
  echo "could not determine loaded image tag" >&2
  exit 1
fi

docker tag "$SRC_TAG" "$VERSIONED"
docker push "$VERSIONED"

DIGEST="$(docker inspect --format='{{index .RepoDigests 0}}' "$VERSIONED" 2>/dev/null || true)"
echo "pushed ${VERSIONED}"
if [[ -n "$DIGEST" ]]; then
  echo "digest: ${DIGEST}"
fi

echo "recovery: if GitHub publish succeeded but registry push failed, re-run this script with the same tarball."
echo "rollback: publish a prior GitHub release version again; do not retag an old digest with a new version number."