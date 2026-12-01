#!/usr/bin/env python3
"""Create a draft GitHub release and upload release assets (hybrid-hosted set).

macOS device archive is attached later on the maintainer Mac at the same SHA.

Usage:
  scripts/create-draft-release.py --version 0.1.0 --sha <commit> --repo owner/name --assets-dir DIR
  scripts/create-draft-release.py ... --dry-run
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from release_common import (
    draft_release_body,
    is_release_payload_file,
    normalize_sha,
    normalize_version,
    tag_for_version,
    validate_hosted_assets_dir,
)


def run_gh(args: list[str], input_bytes: bytes | None = None) -> bytes:
    return subprocess.check_output(["gh", "api", *args], input=input_bytes)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", required=True)
    parser.add_argument("--sha", required=True)
    parser.add_argument("--repo", required=True, help="owner/name")
    parser.add_argument("--assets-dir", required=True)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    try:
        ver = normalize_version(args.version)
        sha = normalize_sha(args.sha)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2

    tag = tag_for_version(ver)
    repo = args.repo
    assets_dir = Path(args.assets_dir)
    if not assets_dir.is_dir():
        print(f"assets dir not found: {assets_dir}", file=sys.stderr)
        return 1

    try:
        validate_hosted_assets_dir(assets_dir, version=ver, sha=sha)
    except (ValueError, json.JSONDecodeError, OSError) as exc:
        print(exc, file=sys.stderr)
        return 1

    files = sorted(p for p in assets_dir.iterdir() if p.is_file() and is_release_payload_file(p.name))

    body = draft_release_body(ver, sha)
    payload = {
        "tag_name": tag,
        "target_commitish": sha,
        "name": tag,
        "body": body,
        "draft": True,
        "prerelease": False,
        "generate_release_notes": False,
    }

    if args.dry_run:
        print(json.dumps({"would_create": payload, "assets": [p.name for p in files]}, indent=2))
        return 0

    created = json.loads(
        run_gh(["--method", "POST", f"repos/{repo}/releases", "--input", "-"], json.dumps(payload).encode())
    )
    release_id = created["id"]
    print(f"created draft release id={release_id} tag_name={tag} target={sha} url={created.get('html_url')}")

    for path in files:
        q = urllib.parse.urlencode({"name": path.name})
        url = f"https://uploads.github.com/repos/{repo}/releases/{release_id}/assets?{q}"
        asset = json.loads(
            run_gh(
                [
                    "--method",
                    "POST",
                    "-H",
                    "Content-Type: application/octet-stream",
                    "--input",
                    str(path),
                    url,
                ]
            )
        )
        print(f"uploaded {asset.get('name')} size={asset.get('size')} state={asset.get('state')}")

    info = json.loads(run_gh([f"repos/{repo}/releases/{release_id}"]))
    print(
        json.dumps(
            {
                "html_url": info.get("html_url"),
                "draft": info.get("draft"),
                "tag_name": info.get("tag_name"),
                "target_commitish": info.get("target_commitish"),
                "assets": [a.get("name") for a in info.get("assets") or []],
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())