#!/usr/bin/env python3
"""Attach or replace a macOS daemon archive on an existing draft (fallback path).

Normal releases include macOS from GitHub Actions. Use this only to rebuild
the macOS asset locally at the same SHA (for example a failed runner).

Default is dry-run (no GitHub writes). Pass --upload to perform asset changes.
Optional --dry-run is accepted for documentation clarity; it is the default.

Downloads only SHA256SUMS (not the hosted docker/linux payloads). Hosted hash
lines are kept unchanged; only the local macOS archive line is added or replaced.
"""
from __future__ import annotations

import argparse
import json
import platform
import shutil
import subprocess
import sys
import tempfile
import urllib.parse
from pathlib import Path
from typing import Callable

sys.path.insert(0, str(Path(__file__).resolve().parent))
from release_common import (
    assert_draft_release_matches,
    assert_sha256sums_lists_exactly,
    download_named_release_asset,
    expected_hosted_asset_names,
    expected_pre_attach_hosted_asset_names,
    fetch_draft_release,
    hosted_payload_asset_names,
    hosted_payload_asset_names_pre_attach,
    normalize_sha,
    normalize_version,
    sha256sums_preserving_existing,
    tag_for_version,
    verify_sha256sums_present_files,
)


def run_gh(args: list[str], input_bytes: bytes | None = None) -> bytes:
    return subprocess.check_output(["gh", "api", *args], input=input_bytes)


def delete_release_asset(repo: str, asset_id: int) -> None:
    run_gh(["--method", "DELETE", f"repos/{repo}/releases/assets/{asset_id}"])


def upload_release_asset(repo: str, release_id: int, path: Path) -> dict:
    q = urllib.parse.urlencode({"name": path.name})
    url = f"https://uploads.github.com/repos/{repo}/releases/{release_id}/assets?{q}"
    return json.loads(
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


def assert_local_platform() -> None:
    if platform.system().lower() != "darwin":
        raise RuntimeError("macOS attach helper must run on Darwin")
    machine = platform.machine().lower()
    if machine not in ("arm64", "aarch64"):
        raise RuntimeError(f"expected Apple silicon (arm64), got {machine!r}")


def assert_clean_checkout_sha(expected_sha: str) -> None:
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip().lower()
    if head != normalize_sha(expected_sha):
        raise ValueError(f"git HEAD {head} != required {normalize_sha(expected_sha)}")
    dirty = subprocess.check_output(["git", "status", "--porcelain"], text=True).strip()
    if dirty:
        raise ValueError("refusing to attach from a dirty working tree")


def assert_draft_lists_hosted_assets(release: dict, *, version: str) -> None:
    existing = {a.get("name") for a in release.get("assets") or []}
    missing = [n for n in expected_pre_attach_hosted_asset_names(version) if n not in existing]
    if missing:
        raise ValueError(f"draft is missing hosted assets before Mac attach: {', '.join(missing)}")


def main(
    *,
    platform_check: Callable[[], None] | None = None,
    git_check: Callable[[str], None] | None = None,
) -> int:
    parser = argparse.ArgumentParser(
        description="Attach macOS arm64 daemon archive to a hybrid draft release. Dry-run by default."
    )
    parser.add_argument("--version", required=True)
    parser.add_argument("--sha", required=True)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--mac-archive", required=True, type=Path)
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Plan only (default). Accepted for docs/CLI clarity; uploads require --upload.",
    )
    parser.add_argument("--upload", action="store_true", help="Perform uploads (overrides dry-run)")
    args = parser.parse_args()

    if args.upload and args.dry_run:
        print("pass either --dry-run (default) or --upload, not both", file=sys.stderr)
        return 2

    dry_run = not args.upload

    try:
        ver = normalize_version(args.version)
        sha = normalize_sha(args.sha)
        tag = tag_for_version(ver)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2

    mac_path = args.mac_archive.resolve()
    expected_name = f"fintetherd-v{ver}-macos-arm64.tar.gz"
    if mac_path.name != expected_name:
        print(f"mac archive must be named {expected_name} (got {mac_path.name})", file=sys.stderr)
        return 1
    if not mac_path.is_file():
        print(f"mac archive not found: {mac_path}", file=sys.stderr)
        return 1

    try:
        (platform_check or assert_local_platform)()
        (git_check or assert_clean_checkout_sha)(sha)
    except (RuntimeError, ValueError) as exc:
        print(exc, file=sys.stderr)
        return 1

    release = fetch_draft_release(args.repo, version=ver, sha=sha, run=run_gh)
    try:
        assert_draft_release_matches(release, version=ver, sha=sha)
        assert_draft_lists_hosted_assets(release, version=ver)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 1

    release_id = release["id"]
    existing = {a["name"]: a for a in release.get("assets") or []}
    if f"fintetherd-v{ver}-macos-arm64.tar.gz" in existing:
        hosted_payloads = hosted_payload_asset_names(ver)
    else:
        hosted_payloads = hosted_payload_asset_names_pre_attach(ver)

    with tempfile.TemporaryDirectory() as tmp:
        staging = Path(tmp)
        try:
            download_named_release_asset(
                release, args.repo, "SHA256SUMS", staging / "SHA256SUMS", run=run_gh
            )
            sums_text = (staging / "SHA256SUMS").read_text(encoding="utf-8")
            preserved = assert_sha256sums_lists_exactly(sums_text, hosted_payloads)
        except ValueError as exc:
            print(exc, file=sys.stderr)
            return 1

        shutil.copy2(mac_path, staging / mac_path.name)
        rewritten = sha256sums_preserving_existing(sums_text, staging / mac_path.name)
        (staging / "SHA256SUMS").write_text(rewritten, encoding="utf-8")
        try:
            verify_sha256sums_present_files(staging)
        except ValueError as exc:
            print(exc, file=sys.stderr)
            return 1

        plan = {
            "release_id": release_id,
            "tag": tag,
            "sha": sha,
            "upload_mac": mac_path.name,
            "refresh_sha256sums": True,
            "downloaded_assets": ["SHA256SUMS"],
            "verified_hosted_asset_names": expected_hosted_asset_names(ver),
            "preserved_hosted_sha256_lines": sorted(preserved.keys()),
            "staging_files": sorted(p.name for p in staging.iterdir() if p.is_file()),
        }
        if dry_run:
            print(json.dumps({"dry_run": True, "would_do": plan}, indent=2))
            return 0

        if mac_path.name in existing:
            delete_release_asset(args.repo, int(existing[mac_path.name]["id"]))
        upload_release_asset(args.repo, release_id, mac_path)

        if "SHA256SUMS" in existing:
            delete_release_asset(args.repo, int(existing["SHA256SUMS"]["id"]))
        upload_release_asset(args.repo, release_id, staging / "SHA256SUMS")

        print(json.dumps({"uploaded": [mac_path.name, "SHA256SUMS"], "release_id": release_id}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
