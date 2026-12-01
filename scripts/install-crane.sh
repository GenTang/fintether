#!/usr/bin/env bash
# Install a pinned crane binary with checksum verification (Linux amd64 CI hosts).
set -euo pipefail

CRANE_VERSION="${CRANE_VERSION:-v0.20.3}"
INSTALL_DIR="${INSTALL_DIR:-${HOME}/.local/bin}"
ARCHIVE="go-containerregistry_Linux_x86_64.tar.gz"
BASE_URL="https://github.com/google/go-containerregistry/releases/download/${CRANE_VERSION}"
CHECKSUM_URL="${BASE_URL}/checksums.txt"
# From go-containerregistry v0.20.3 checksums.txt (Linux x86_64).
EXPECTED_SHA256="${CRANE_EXPECTED_SHA256:-36c67a932f489b3f2724b64af90b599a8ef2aa7b004872597373c0ad694dc059}"

tmpdir="$(mktemp -d)"
trap 'rm -rf "${tmpdir}"' EXIT

curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${tmpdir}/${ARCHIVE}"
curl -fsSL "${CHECKSUM_URL}" -o "${tmpdir}/checksums.txt"

actual="$(sha256sum "${tmpdir}/${ARCHIVE}" | awk '{print $1}')"
listed="$(awk -v f="${ARCHIVE}" '$2 == f {print $1}' "${tmpdir}/checksums.txt")"
if [[ -z "${listed}" ]]; then
  echo "archive ${ARCHIVE} not found in checksums.txt" >&2
  exit 1
fi
if [[ "${actual}" != "${listed}" ]]; then
  echo "checksum mismatch for ${ARCHIVE}: got ${actual}, expected ${listed}" >&2
  exit 1
fi
if [[ "${actual}" != "${EXPECTED_SHA256}" ]]; then
  echo "checksum ${actual} does not match pinned CRANE_EXPECTED_SHA256 ${EXPECTED_SHA256}" >&2
  exit 1
fi

mkdir -p "${INSTALL_DIR}"
tar -xzf "${tmpdir}/${ARCHIVE}" -C "${tmpdir}"
install -m 0755 "${tmpdir}/crane" "${INSTALL_DIR}/crane"
echo "installed crane ${CRANE_VERSION} to ${INSTALL_DIR}/crane"