#!/usr/bin/env bash
# Build production gateway image per arch and docker save archive (no registry push).
# Usage: scripts/build-release-docker-image.sh <version> <dest-dir> [platform]
# platform: linux/amd64 (default) | linux/arm64
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if [[ $# -lt 2 || $# -gt 3 ]]; then
  echo "usage: $0 <version> <dest-dir> [platform]" >&2
  exit 2
fi

VERSION="$1"
DEST_DIR="$2"
PLATFORM="${3:-linux/amd64}"
RELEASE_VERSION="$VERSION" bash scripts/check-release-version.sh

case "$PLATFORM" in
  linux/amd64) ARCH_SUFFIX="linux-amd64" ;;
  linux/arm64) ARCH_SUFFIX="linux-arm64" ;;
  *)
    echo "unsupported platform: ${PLATFORM} (expected linux/amd64 or linux/arm64)" >&2
    exit 2
    ;;
esac

mkdir -p "$DEST_DIR"
DEST_DIR="$(cd "$DEST_DIR" && pwd)"

IMAGE_REF="fintether-gateway:${VERSION}"
ARCHIVE_NAME="fintether-gateway-v${VERSION}-${ARCH_SUFFIX}.docker.tar"
ARCHIVE_PATH="${DEST_DIR}/${ARCHIVE_NAME}"

docker build --platform "${PLATFORM}" -f packaging/gateway/Dockerfile -t "${IMAGE_REF}" .
docker image save "${IMAGE_REF}" -o "${ARCHIVE_PATH}"
echo "wrote ${ARCHIVE_PATH} (image ${IMAGE_REF}, platform ${PLATFORM})"