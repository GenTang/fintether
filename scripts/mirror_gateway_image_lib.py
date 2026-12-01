"""Helpers for gateway image mirroring (offline-testable)."""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, Callable

from release_common import (
    gh_api_json,
    normalize_version,
    tag_for_version,
)

EXPECTED_PLATFORMS = frozenset({"linux/amd64", "linux/arm64"})
MANIFEST_LIST_TYPE = "application/vnd.oci.image.index.v1+json"
DOCKER_MANIFEST_LIST_TYPE = "application/vnd.docker.distribution.manifest.list.v2+json"


def fetch_release_by_tag(repo: str, *, version: str, run: Callable[..., bytes] | None = None) -> dict[str, Any]:
    ver = normalize_version(version)
    tag = tag_for_version(ver)
    release = gh_api_json([f"repos/{repo}/releases/tags/{tag}"], run=run)
    if not isinstance(release, dict):
        raise ValueError(f"unexpected GitHub release payload for {tag!r}")
    return release


def assert_git_tag_exists(repo: str, *, version: str, run: Callable[..., bytes] | None = None) -> str:
    tag = tag_for_version(normalize_version(version))
    ref = gh_api_json([f"repos/{repo}/git/ref/tags/{tag}"], run=run)
    obj = ref.get("object") or {}
    if obj.get("type") not in ("commit", "tag"):
        raise ValueError(f"unexpected tag ref object for {tag!r}: {obj.get('type')!r}")
    sha = (obj.get("sha") or "").lower()
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ValueError(f"tag {tag!r} has invalid object sha {sha!r}")
    return sha


def assert_release_published(release: dict[str, Any], *, version: str) -> None:
    ver = normalize_version(version)
    tag = tag_for_version(ver)
    if release.get("draft"):
        raise ValueError(f"release {tag!r} is still a draft; publish GitHub release before mirroring")
    if release.get("tag_name") != tag:
        raise ValueError(f"release tag {release.get('tag_name')!r} != expected {tag!r}")


def _platforms_from_manifest_list(manifest: dict[str, Any]) -> set[str]:
    media_type = manifest.get("mediaType") or manifest.get("MediaType") or ""
    if media_type not in (MANIFEST_LIST_TYPE, DOCKER_MANIFEST_LIST_TYPE):
        raise ValueError(f"expected manifest list, got mediaType={media_type!r}")
    manifests = manifest.get("manifests")
    if not isinstance(manifests, list):
        raise ValueError("manifest list missing manifests array")
    platforms: set[str] = set()
    for entry in manifests:
        if not isinstance(entry, dict):
            continue
        platform = entry.get("platform") or {}
        os_name = platform.get("os")
        arch = platform.get("architecture")
        if not os_name or not arch:
            continue
        variant = platform.get("variant")
        plat = f"{os_name}/{arch}"
        if variant:
            plat = f"{plat}/{variant}"
        platforms.add(plat)
    return platforms


def manifest_list_platforms(manifest_json: str | dict[str, Any]) -> frozenset[str]:
    if isinstance(manifest_json, str):
        manifest = json.loads(manifest_json)
    else:
        manifest = manifest_json
    platforms = _platforms_from_manifest_list(manifest)
    return frozenset(platforms)


def assert_manifest_list_platforms(platforms: frozenset[str] | set[str]) -> None:
    have = frozenset(platforms)
    missing = EXPECTED_PLATFORMS - have
    extra = have - EXPECTED_PLATFORMS
    if missing or extra:
        parts: list[str] = []
        if missing:
            parts.append(f"missing platforms: {', '.join(sorted(missing))}")
        if extra:
            parts.append(f"unexpected platforms: {', '.join(sorted(extra))}")
        raise ValueError("; ".join(parts))


def assert_ghcr_source_manifest(manifest_json: str) -> frozenset[str]:
    """Require an existing GHCR multi-arch index (linux/amd64 + linux/arm64 only)."""
    platforms = manifest_list_platforms(manifest_json)
    assert_manifest_list_platforms(platforms)
    return platforms


def platforms_display(platforms: frozenset[str]) -> str:
    return " ".join(sorted(platforms))


def ghcr_image_ref(owner: str, version: str) -> str:
    ver = normalize_version(version)
    owner = owner.lower()
    return f"ghcr.io/{owner}/fintether-gateway:{ver}"


def dockerhub_image_ref(namespace: str, version: str) -> str:
    ver = normalize_version(version)
    namespace = namespace.strip().strip("/")
    if not namespace:
        raise ValueError("DOCKERHUB_NAMESPACE is empty")
    return f"docker.io/{namespace}/fintether-gateway:{ver}"


def acr_image_ref(registry: str, namespace: str, version: str) -> str:
    ver = normalize_version(version)
    registry = registry.strip().strip("/")
    namespace = namespace.strip().strip("/")
    if not registry or not namespace:
        raise ValueError("ACR registry/namespace is empty")
    return f"{registry}/{namespace}/fintether-gateway:{ver}"


def mirror_summary_row(
    *,
    registry: str,
    ref: str,
    digest: str,
    platforms: str,
    status: str,
) -> str:
    ref_cell = f"`{ref}`" if ref and ref != "—" else "—"
    digest_cell = f"`{digest}`" if digest and digest != "—" else "—"
    return f"| {registry} | {ref_cell} | {digest_cell} | {platforms} | {status} |"


def mirror_summary_table(rows: list[str]) -> str:
    header = "| Registry | Image | Digest | Platforms | Status |\n| --- | --- | --- | --- | --- |"
    return "\n".join([header, *rows])


def mirror_job_summary_markdown(
    *,
    version: str,
    ghcr_ref: str,
    src_digest: str,
    table_body_rows: list[str],
) -> str:
    table = mirror_summary_table(table_body_rows)
    return (
        f"## Gateway image mirror ({version})\n\n"
        f"Source: `{ghcr_ref}` digest `{src_digest}`\n\n"
        f"{table}\n\n"
        "Verify pulls: compare `crane digest <ref>` across registries (must match exactly).\n"
    )


def append_mirror_job_summary(
    *,
    version: str,
    ghcr_ref: str,
    src_digest: str,
    table_body_rows: list[str],
    summary_path: str | None = None,
) -> str:
    """Build the job summary markdown and append to GITHUB_STEP_SUMMARY when set."""
    md = mirror_job_summary_markdown(
        version=version,
        ghcr_ref=ghcr_ref,
        src_digest=src_digest,
        table_body_rows=table_body_rows,
    )
    path = summary_path if summary_path is not None else os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with Path(path).open("a", encoding="utf-8") as fh:
            fh.write(md)
    return md


def registry_skip_reason_dockerhub(
    namespace: str,
    username: str,
    token: str,
    *,
    enabled: bool,
) -> str | None:
    if not enabled:
        return "disabled via workflow input"
    if not namespace.strip():
        return "DOCKERHUB_NAMESPACE repository variable is unset"
    if not username.strip():
        return "DOCKERHUB_USERNAME repository variable is unset"
    if not token.strip():
        return "DOCKERHUB_TOKEN secret is unset"
    return None


def registry_skip_reason_acr(
    registry: str,
    namespace: str,
    username: str,
    password: str,
    *,
    enabled: bool,
) -> str | None:
    if not enabled:
        return "disabled via workflow input"
    if not registry.strip():
        return "ACR_REGISTRY repository variable is unset"
    if not namespace.strip():
        return "ACR_NAMESPACE repository variable is unset"
    if not username.strip():
        return "ACR_USERNAME repository variable is unset"
    if not password.strip():
        return "ALIYUN_ACR_PASSWORD secret is unset"
    return None