#!/usr/bin/env python3
"""AC-8 S-3 artifact scan over journey / browser / ZAP evidence (not process argv).

L5 soak portion is waived by the owner and is not scanned here.
Never prints matched secret values; reports only counts and locations.
"""
from __future__ import annotations

import argparse, json, os, re, sys
from pathlib import Path

# Structural secret-like patterns. Do not echo group 0.
PATTERNS = [
    ("jwt", re.compile(rb"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("host_cookie_assignment", re.compile(rb"__Host-ft_(?:owner|login)=[^\s\"';]{8,}")),
    ("authorization_bearer", re.compile(rb"Authorization: Bearer [A-Za-z0-9._\-]+", re.I)),
    ("pairing_code", re.compile(rb"\b[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{3}\b")),
]

# Files that are expected to hold credentials for the live AC-10 hold and
# must not be committed; we still record that they exist, but do not scan
# them as leaks.
SKIP_NAMES = {
    "owner.cookie",
    "owner.csrf",
    "mcp.token",
    "ca.pem",
    "ready.json",  # may contain args_digest only; still skip token-adjacent metadata
    "zap-replacer.conf",  # intentional 0600 cookie source for ZAP; never committed
    "diag.json",
}

SKIP_DIR_NAMES = {"chrome-profile"}

# ZAP reports may echo request headers. Scan them, but redact before any copy into git.
TEXT_SUFFIXES = {".txt", ".json", ".jsonl", ".html", ".md", ".log", ".xml", ".yaml", ".yml", ".csv"}


def should_skip(path: Path, root: Path) -> bool:
    if path.name in SKIP_NAMES or path.name.startswith("."):
        return True
    for part in path.relative_to(root).parts:
        if part in SKIP_DIR_NAMES:
            return True
    return False


def scan_file(path: Path) -> list[tuple[str, int]]:
    try:
        data = path.read_bytes()
    except OSError:
        return []
    hits = []
    for name, pat in PATTERNS:
        n = len(pat.findall(data))
        if n:
            hits.append((name, n))
    return hits


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence-root", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--also", type=Path, nargs="*", default=[], help="extra roots (hold dir, zap wrk)")
    args = parser.parse_args()
    roots = [args.evidence_root] + list(args.also)
    findings = []
    scanned = 0
    skipped = 0
    for root in roots:
        if not root.exists():
            continue
        for path in root.rglob("*"):
            if not path.is_file():
                continue
            if should_skip(path, root):
                skipped += 1
                continue
            if path.suffix.lower() not in TEXT_SUFFIXES and path.suffix.lower() not in {".out", ""}:
                # still scan unknown text-like small files
                if path.stat().st_size > 5_000_000:
                    skipped += 1
                    continue
            scanned += 1
            hits = scan_file(path)
            if hits:
                rel = str(path.relative_to(root) if root in path.parents or path.parent == root else path.name)
                findings.append({"root": root.name, "file": rel, "hits": [{"pattern": n, "count": c} for n, c in hits]})
    verdict = "PASS" if not findings else "FAIL"
    report = {
        "verdict": verdict,
        "scanned_files": scanned,
        "skipped_files": skipped,
        "finding_files": len(findings),
        "findings": findings,
        "l5_waived": True,
        "waiver": "maintainer waiver: L5 soak deferred to release-gating nightly run",
    }
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(f"AC-8 S-3 artifact scan verdict={verdict} scanned={scanned} finding_files={len(findings)} (L5 waived)")
    for f in findings:
        pats = ",".join(h["pattern"] for h in f["hits"])
        print(f"  HIT {f['root']}/{f['file']} patterns={pats}")
    return 0 if verdict == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
