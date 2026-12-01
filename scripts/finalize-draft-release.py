#!/usr/bin/env python3
"""Validate a hybrid draft release; optionally publish GitHub release or print registry steps.

GitHub publish and container registry promotion are intentionally separate (non-atomic).
Default: validation only (dry-run). Pass --publish-github to publish the draft (creates git tag).
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from release_common import (
    assert_draft_release_matches,
    download_release_assets,
    fetch_draft_release,
    normalize_sha,
    normalize_version,
    tag_for_version,
    validate_complete_assets_dir,
)


def validate_assets(dest: Path, version: str, sha: str) -> list[str]:
    return validate_complete_assets_dir(dest, version=version, sha=sha)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", required=True)
    parser.add_argument("--sha", required=True)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--publish-github", action="store_true", help="Publish draft on GitHub (creates tag)")
    parser.add_argument("--registry-image", default="", help="e.g. ghcr.io/owner/fintether-gateway (optional plan)")
    args = parser.parse_args()

    try:
        ver = normalize_version(args.version)
        sha = normalize_sha(args.sha)
        tag = tag_for_version(ver)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2

    release = fetch_draft_release(args.repo, version=ver, sha=sha)
    try:
        assert_draft_release_matches(release, version=ver, sha=sha)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory() as tmp:
        staging = Path(tmp)
        download_release_assets(release, args.repo, staging)
        try:
            assets = validate_assets(staging, ver, sha)
        except (ValueError, json.JSONDecodeError, OSError) as exc:
            print(exc, file=sys.stderr)
            return 1
        report = {
            "status": "ok",
            "draft": True,
            "tag": tag,
            "sha": sha,
            "assets": assets,
            "publish_github_requested": args.publish_github,
        }
        if args.registry_image:
            report["registry_promotion"] = {
                "image_repo": args.registry_image,
                "next_step": f"bash scripts/promote-release-container.sh {ver} "
                f"{staging / f'fintether-gateway-v{ver}-linux-amd64.docker.tar'} {args.registry_image}",
                "note": "Run only after maintainer approval for registry promotion; not simultaneous with GitHub publish.",
            }
        print(json.dumps(report, indent=2))

    if not args.publish_github:
        print("Dry-run validation complete. Pass --publish-github to publish the GitHub release.", file=sys.stderr)
        return 0

    release_id = release["id"]
    subprocess.check_call(
        ["gh", "api", "--method", "PATCH", f"repos/{args.repo}/releases/{release_id}", "-f", "draft=false"]
    )
    print(f"published GitHub release {tag} (git tag created). Registry promotion remains a separate step.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())