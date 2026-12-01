#!/usr/bin/env bash
# Mirror the published multi-arch gateway image from GHCR (read-only) to Docker Hub and Alibaba ACR.
#
# GHCR must already host a manifest list with exactly linux/amd64 and linux/arm64 for VERSION.
# This script never pushes or mutates GHCR.
#
# Usage: scripts/mirror-gateway-image.sh
# Environment:
#   VERSION (required)
#   GITHUB_REPOSITORY (default from gh)
#   GHCR_IMAGE (default ghcr.io/<owner>/fintether-gateway:<version>)
#   MIRROR_DOCKERHUB=true|false (default true)
#   MIRROR_ACR=true|false (default true)
#   DOCKERHUB_NAMESPACE, DOCKERHUB_USERNAME, DOCKERHUB_TOKEN
#   ACR_REGISTRY, ACR_NAMESPACE, ACR_USERNAME, ALIYUN_ACR_PASSWORD
#   CRANE_BIN (default crane on PATH)
#   MIRROR_SUMMARY_ROWS_FILE (optional; one table body row per line for job summary)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SCRIPTS="${ROOT}/scripts"

if [[ -z "${VERSION:-}" ]]; then
  echo "VERSION is required" >&2
  exit 2
fi

CRANE="${CRANE_BIN:-crane}"
REPO="${GITHUB_REPOSITORY:-$(gh repo view --json nameWithOwner -q .nameWithOwner)}"
OWNER="${REPO%%/*}"
MIRROR_DOCKERHUB="${MIRROR_DOCKERHUB:-true}"
MIRROR_ACR="${MIRROR_ACR:-true}"

python3 - "$VERSION" "$ROOT/scripts" <<'PY'
import sys
from pathlib import Path

sys.path.insert(0, sys.argv[2])
from release_common import normalize_version

normalize_version(sys.argv[1])
PY

GHCR_REF="${GHCR_IMAGE:-ghcr.io/${OWNER,,}/fintether-gateway:${VERSION}}"

log() { printf '%s\n' "$*"; }
notice_skip() { printf '::notice title=Mirror skipped::%s\n' "$1"; }

login_stdin() {
  local registry="$1" user="$2" pass="$3"
  printf '%s' "$pass" | "${CRANE}" auth login "$registry" -u "$user" --password-stdin
}

manifest_platforms_strict() {
  local ref="$1"
  local manifest
  manifest="$("${CRANE}" manifest "${ref}")"
  python3 -c "
import sys
sys.path.insert(0, '${SCRIPTS}')
from mirror_gateway_image_lib import assert_ghcr_source_manifest, platforms_display
print(platforms_display(assert_ghcr_source_manifest(sys.argv[1])))
" "${manifest}"
}

verify_published_release() {
  python3 - "${REPO}" "${VERSION}" "${SCRIPTS}" <<'PY'
import sys
sys.path.insert(0, sys.argv[3])
from mirror_gateway_image_lib import (
    assert_git_tag_exists,
    assert_release_published,
    fetch_release_by_tag,
)
repo, version = sys.argv[1], sys.argv[2]
release = fetch_release_by_tag(repo, version=version)
assert_release_published(release, version=version)
assert_git_tag_exists(repo, version=version)
print(release["id"])
PY
}

verify_dest_matches_source() {
  local src="$1" dst="$2"
  local src_d dst_d plats
  src_d="$("${CRANE}" digest "${src}")"
  dst_d="$("${CRANE}" digest "${dst}")"
  if [[ "${src_d}" != "${dst_d}" ]]; then
    echo "digest mismatch: source ${src_d} != destination ${dst_d} (${dst})" >&2
    exit 1
  fi
  plats="$(manifest_platforms_strict "${dst}")"
  printf '%s|%s|%s\n' "${dst}" "${dst_d}" "${plats}"
}

summary_add() {
  printf '%s\n' "$1" >>"${ROWS_FILE}"
}

RELEASE_ID="$(verify_published_release)"

ROWS_FILE="${MIRROR_SUMMARY_ROWS_FILE:-}"
if [[ -z "${ROWS_FILE}" ]]; then
  ROWS_FILE="$(mktemp)"
  trap 'rm -f "${ROWS_FILE}"' EXIT
else
  : >"${ROWS_FILE}"
fi

if [[ -n "${GITHUB_TOKEN:-}" ]]; then
  login_stdin ghcr.io "${GITHUB_ACTOR:-${OWNER}}" "${GITHUB_TOKEN}"
fi

GHCR_PLATFORMS="$(manifest_platforms_strict "${GHCR_REF}")"
SRC_DIGEST="$("${CRANE}" digest "${GHCR_REF}")"

summary_add "| GHCR (source) | \`${GHCR_REF}\` | \`${SRC_DIGEST}\` | ${GHCR_PLATFORMS} | ok |"

maybe_mirror_dockerhub() {
  local skip
  skip="$(DOCKERHUB_NAMESPACE="${DOCKERHUB_NAMESPACE:-}" DOCKERHUB_USERNAME="${DOCKERHUB_USERNAME:-}" DOCKERHUB_TOKEN="${DOCKERHUB_TOKEN:-}" MIRROR_DOCKERHUB="${MIRROR_DOCKERHUB}" python3 - "${SCRIPTS}" <<'PY'
import os, sys
sys.path.insert(0, sys.argv[1])
from mirror_gateway_image_lib import registry_skip_reason_dockerhub
enabled = os.environ.get("MIRROR_DOCKERHUB", "true").lower() in ("1", "true", "yes")
reason = registry_skip_reason_dockerhub(
    os.environ.get("DOCKERHUB_NAMESPACE", ""),
    os.environ.get("DOCKERHUB_USERNAME", ""),
    os.environ.get("DOCKERHUB_TOKEN", ""),
    enabled=enabled,
)
print(reason or "")
PY
)"
  if [[ -n "${skip}" ]]; then
    notice_skip "Docker Hub: ${skip}"
    summary_add "| Docker Hub | — | — | — | skipped (${skip}) |"
    return 0
  fi

  local dst
  dst="$(DOCKERHUB_NAMESPACE="${DOCKERHUB_NAMESPACE:-}" VERSION="${VERSION}" python3 - "${SCRIPTS}" <<'PY'
import os, sys
sys.path.insert(0, sys.argv[1])
from mirror_gateway_image_lib import dockerhub_image_ref
print(dockerhub_image_ref(os.environ["DOCKERHUB_NAMESPACE"], os.environ["VERSION"]))
PY
)"
  login_stdin docker.io "${DOCKERHUB_USERNAME}" "${DOCKERHUB_TOKEN}"
  "${CRANE}" copy "${GHCR_REF}" "${dst}"
  local line
  line="$(verify_dest_matches_source "${GHCR_REF}" "${dst}")"
  IFS='|' read -r _ digest plats <<<"${line}"
  summary_add "| Docker Hub | \`${dst}\` | \`${digest}\` | ${plats} | ok |"
}

maybe_mirror_acr() {
  local skip
  skip="$(ACR_REGISTRY="${ACR_REGISTRY:-}" ACR_NAMESPACE="${ACR_NAMESPACE:-}" ACR_USERNAME="${ACR_USERNAME:-}" ALIYUN_ACR_PASSWORD="${ALIYUN_ACR_PASSWORD:-}" MIRROR_ACR="${MIRROR_ACR}" python3 - "${SCRIPTS}" <<'PY'
import os, sys
sys.path.insert(0, sys.argv[1])
from mirror_gateway_image_lib import registry_skip_reason_acr
enabled = os.environ.get("MIRROR_ACR", "true").lower() in ("1", "true", "yes")
reason = registry_skip_reason_acr(
    os.environ.get("ACR_REGISTRY", ""),
    os.environ.get("ACR_NAMESPACE", ""),
    os.environ.get("ACR_USERNAME", ""),
    os.environ.get("ALIYUN_ACR_PASSWORD", ""),
    enabled=enabled,
)
print(reason or "")
PY
)"
  if [[ -n "${skip}" ]]; then
    notice_skip "Alibaba ACR: ${skip}"
    summary_add "| Alibaba ACR | — | — | — | skipped (${skip}) |"
    return 0
  fi

  local dst reg_host
  dst="$(ACR_REGISTRY="${ACR_REGISTRY:-}" ACR_NAMESPACE="${ACR_NAMESPACE:-}" VERSION="${VERSION}" python3 - "${SCRIPTS}" <<'PY'
import os, sys
sys.path.insert(0, sys.argv[1])
from mirror_gateway_image_lib import acr_image_ref
print(acr_image_ref(os.environ["ACR_REGISTRY"], os.environ["ACR_NAMESPACE"], os.environ["VERSION"]))
PY
)"
  reg_host="${ACR_REGISTRY%%/*}"
  reg_host="${reg_host%%:*}"
  login_stdin "${reg_host}" "${ACR_USERNAME}" "${ALIYUN_ACR_PASSWORD}"
  "${CRANE}" copy "${GHCR_REF}" "${dst}"
  local line
  line="$(verify_dest_matches_source "${GHCR_REF}" "${dst}")"
  IFS='|' read -r _ digest plats <<<"${line}"
  summary_add "| Alibaba ACR | \`${dst}\` | \`${digest}\` | ${plats} | ok |"
}

maybe_mirror_dockerhub
maybe_mirror_acr

log ""
log "Gateway image mirror summary:"
python3 - "${SCRIPTS}" "${ROWS_FILE}" "${VERSION}" "${GHCR_REF}" "${SRC_DIGEST}" <<'PY'
import sys
from pathlib import Path

sys.path.insert(0, sys.argv[1])
from mirror_gateway_image_lib import append_mirror_job_summary, mirror_summary_table

rows_path, version, ghcr_ref, src_digest = sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
rows = [ln for ln in Path(rows_path).read_text(encoding="utf-8").splitlines() if ln.strip()]
append_mirror_job_summary(
    version=version,
    ghcr_ref=ghcr_ref,
    src_digest=src_digest,
    table_body_rows=rows,
)
print(mirror_summary_table(rows))
PY

log "release_id=${RELEASE_ID}"
log "done"