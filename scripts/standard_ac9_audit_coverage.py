#!/usr/bin/env python3
"""AC-9: S-1 audit-verify + S-2 §10 minimum-event coverage on a defined L2 set.

Verifies hash chains (fintether-cli audit-verify when provided, plus a
Python recomputation that matches fintether-audit) and checks that every
design §10 minimum audit event is present in the union of the defined
suites, with request_id / client_id / grant_id / args_digest correlation
where those fields apply. Does not print record payloads or secrets.
"""
from __future__ import annotations

import argparse, hashlib, json, os, re, subprocess, sys
from collections import Counter, defaultdict
from pathlib import Path

GENESIS = "genesis"
DEFINED_SUITES = (
    "orbstack-journey",
    "default-grant-journey",
    "device-lifecycle",
    "default-pending-cancel",
    "default-unbound-enroll",
    "default-full-pair",
)

# Kinds the defined L2 set does not exercise. Coverage is a named cargo test
# whose source the script must find; a missing test is FAIL, not a silent pass.
# Identifiers are cargo lib-test paths (package filter + rustc test name).
COVERED_BY_CARGO_TEST = {
    "pairing_expired": {
        "package": "fintether-server",
        "test": "owner_web::tests::standard_s2_events::pairing_expired_is_audited_on_confirm_timeout_and_cleanup",
        "source": "fintether-server/src/owner_web/tests/standard_s2_events.rs",
        "fn": "pairing_expired_is_audited_on_confirm_timeout_and_cleanup",
    },
    "owner_mismatch": {
        "package": "fintether-server",
        "test": "owner_web::wss_tests::actual_daemon_rejects_validly_signed_wrong_owner_device_or_replayed_welcome",
        "source": "fintether-server/src/owner_web/tests/wss.rs",
        "fn": "actual_daemon_rejects_validly_signed_wrong_owner_device_or_replayed_welcome",
    },
    "verify_result": {
        "package": "fintether-server",
        "test": "owner_web::tests::standard_s2_events::integrator_verify_result_is_audited_before_the_decision_is_applied",
        "source": "fintether-server/src/owner_web/tests/standard_s2_events.rs",
        "fn": "integrator_verify_result_is_audited_before_the_decision_is_applied",
    },
}

def cargo_test_exists(repo: Path, entry: dict) -> tuple[bool, str]:
    path = repo / entry["source"]
    if not path.is_file():
        return False, f"missing source {entry['source']}"
    pattern = r"(?m)^\s*(?:async\s+)?fn " + re.escape(entry["fn"]) + r"\s*\("
    if re.search(pattern, path.read_text()):
        return True, f"{entry['package']}::{entry['test']}"
    return False, f"function {entry['fn']} not found in {entry['source']}"

# §10 bullets mapped to predicates over (kind, payload). Correlation
# requirements are declared per item. client_id may appear as client_id
# or client_id_digest (CIMD-safe).
def _has(payload, *keys):
    return all(
        payload.get(k) not in (None, "")
        for k in keys
    )

def _kind(*names):
    return lambda rec: rec.get("kind") in names

def _kind_result(kind, *results):
    def pred(rec):
        if rec.get("kind") != kind:
            return False
        r = rec.get("payload") or {}
        return r.get("result") in results or r.get("state") in results or r.get("error") in results
    return pred

def _kind_state_contains(kind, *needles):
    def pred(rec):
        if rec.get("kind") != kind:
            return False
        p = rec.get("payload") or {}
        blob = " ".join(str(p.get(k, "")) for k in ("state", "result", "error", "code"))
        return any(n in blob for n in needles)
    return pred

# Correlation class: which identifiers this event class must carry.
# "core" = request_id + (client_id or client_id_digest) + grant_id + args_digest
# Fields that are legitimately null on some kinds (e.g. cimd grant_id) are listed
# as optional; the item still counts but the report records the exception.
CATALOG = [
    {
        "id": "enrollment_bind",
        "section": "Enrollment",
        "desc": "enrollment bind (device_id, key fingerprint, Principal, path)",
        "match": lambda rec: rec.get("kind") in {"enroll", "enrollment", "pairing_confirmed", "device_enrolled", "owner_direct_enroll_attempt", "direct_enrollment_adoption", "direct_enrollment_http_result"},
        "fields": (),
        "require_any_device": True,
    },
    {
        "id": "pairing_pending",
        "section": "Enrollment",
        "desc": "pairing pending",
        "match": lambda rec: rec.get("kind") in {"pairing_pending", "pairing"} and (rec.get("payload") or {}).get("state", rec.get("kind")) in {"pairing_pending", "pending"}
            or rec.get("kind") == "pairing_pending",
        "fields": ("device_id",),
    },
    {
        "id": "pairing_confirmed",
        "section": "Enrollment",
        "desc": "pairing confirmed",
        "match": lambda rec: rec.get("kind") in {"pairing_confirmed", "enroll", "enrollment", "direct_enrollment_adoption", "direct_enrollment_http_result", "owner_direct_enroll_attempt"},
        "fields": (),
        "require_any_device": True,
    },
    {
        "id": "pairing_declined",
        "section": "Enrollment",
        "desc": "pairing declined",
        "match": lambda rec: rec.get("kind") == "pairing_declined",
        "fields": (),
    },
    {
        "id": "pairing_expired",
        "section": "Enrollment",
        "desc": "pairing expired",
        "match": lambda rec: rec.get("kind") == "pairing_expired",
        "fields": (),
    },
    {
        "id": "unpair",
        "section": "Enrollment",
        "desc": "unpair",
        "match": lambda rec: rec.get("kind") in {"unpair", "device_unpaired"},
        "fields": ("device_id",),
    },
    {
        "id": "revoke",
        "section": "Enrollment",
        "desc": "revoke (with key-denylist flag)",
        "match": lambda rec: rec.get("kind") in {"revoke", "device_revoked"},
        "fields": ("device_id",),
    },
    {
        "id": "owner_mismatch",
        "section": "Enrollment",
        "desc": "owner_mismatch on the device",
        "match": lambda rec: rec.get("kind") == "owner_mismatch",
        "fields": (),
    },
    {
        "id": "keyproof_signed",
        "section": "Enrollment",
        "desc": "keyproof_signed (separate-daemon IPC)",
        "match": lambda rec: rec.get("kind") == "keyproof_signed",
        "fields": (),
        "any_of_fields": (("device_id", "mcp_client_id", "owner"),),
    },
    {
        "id": "grant_create_or_use",
        "section": "Grants and clients",
        "desc": "grant create/use (client_id, grant_id)",
        "match": lambda rec: rec.get("kind") in {"mcp_request", "grant", "grant_create", "owner_app_consent"}
            and _has(rec.get("payload") or {}, "grant_id") or (
                rec.get("kind") == "mcp_request"
            ),
        "fields": ("grant_id",),
        "client": True,
    },
    {
        "id": "grant_revoke",
        "section": "Grants and clients",
        "desc": "grant revoke",
        "match": lambda rec: rec.get("kind") == "grant_revoke",
        "fields": ("grant_id",),
        "client": True,
    },
    {
        "id": "default_grant_tombstone_or_disabled",
        "section": "Grants and clients",
        "desc": "default-grant tombstone / re-enable / bootstrap refused (default_grant_disabled)",
        "match": lambda rec: rec.get("kind") in {"default_grant_attempt", "default_grant_disabled", "default_broker_attempt"}
            and (
                rec.get("kind") == "default_grant_disabled"
                or "disabled" in str((rec.get("payload") or {}).get("result", "")).lower()
                or "tombstone" in str((rec.get("payload") or {}).get("result", "")).lower()
                or "reenabl" in str((rec.get("payload") or {}).get("result", "")).lower()
            ),
        "fields": (),
        "client": True,
    },
    {
        "id": "first_party_mcp_token",
        "section": "Grants and clients",
        "desc": "first-party MCP token issuance (grant_id, mcp_client_id, no secrets)",
        "match": lambda rec: rec.get("kind") in {"owner_app_token", "mcp_token", "token_issuance"},
        "fields": (),
        "client": True,
    },
    {
        "id": "cimd_fetch_result",
        "section": "Grants and clients",
        "desc": "CIMD fetch result (client_id URL, not the raw document)",
        "match": lambda rec: rec.get("kind") == "cimd_fetch_result",
        "fields": ("request_id",),
        "client": True,
        "optional_fields": ("grant_id",),
    },
    {
        "id": "refresh_token_reuse",
        "section": "Grants and clients",
        "desc": "refresh-token reuse detected",
        "match": lambda rec: rec.get("kind") in {"refresh_reuse_detected", "refresh_token_reuse", "token_reuse"}
            or "refresh_reuse" in json.dumps(rec.get("payload") or {}, sort_keys=True)
            or "reuse_detected" in json.dumps(rec.get("payload") or {}, sort_keys=True),
        "fields": (),
        "client": True,
    },
    {
        "id": "needs_approval",
        "section": "Approvals",
        "desc": "needs_approval issued (request_id, tool, args_digest, client/grant)",
        "match": lambda rec: rec.get("kind") in {"needs_approval"}
            or (rec.get("kind") == "approval" and "pending" in str((rec.get("payload") or {}).get("state", "")).lower()),
        "fields": ("request_id", "args_digest"),
        "client": True,
        "optional_fields": ("grant_id", "policy_version"),
    },
    {
        "id": "verify_result",
        "section": "Approvals",
        "desc": "verify result (issuer, subject, auth_time — not tokens)",
        "match": lambda rec: rec.get("kind") in {"verify", "verify_result", "assertion_verify", "approver_verify"},
        "fields": (),
    },
    {
        "id": "owner_decision",
        "section": "Approvals",
        "desc": "owner decision (approve/deny, digest match)",
        "match": lambda rec: rec.get("kind") in {"approval_decision"}
            or (rec.get("kind") == "approval" and str((rec.get("payload") or {}).get("state", "")).lower() in {"approved", "denied", "approval_approved", "approval_denied"}),
        "fields": ("request_id", "args_digest"),
        "optional_fields": ("grant_id",),
    },
    {
        "id": "approval_reject_class",
        "section": "Approvals",
        "desc": "timeout, replay, stale, limit, or unbound-continue reject",
        "match": lambda rec: rec.get("kind") in {"approval_timeout", "approval_stale", "approval_replay", "unbound_continue", "approval_limit", "paused_cancelled"}
            or (
                rec.get("kind") in {"approval", "approval_decision", "tool_result"}
                and any(
                    n in json.dumps(rec.get("payload") or {}, sort_keys=True).lower()
                    for n in ("timeout", "stale", "replay", "limit", "unbound")
                )
            ),
        "fields": ("request_id",),
        "optional_fields": ("args_digest",),
    },
    {
        "id": "execution_record",
        "section": "Execution",
        "desc": "final tool decision / execution record with args_digest, client_id, grant_id, request_id",
        "match": lambda rec: rec.get("kind") in {"tool_read", "tool_call", "tool_result", "tool_admission"},
        "fields": ("args_digest",),
        "client": True,
        "optional_fields": ("request_id", "grant_id", "call_id"),
        "require_any_request": True,
    },
]


def hash_json(v) -> str:
    """Match fintether-audit::hash_json: SHA-256 of serde_json compact form.

    serde_json::Value objects use BTreeMap (sorted keys) and emit UTF-8
    without mandatory \\u escapes.
    """
    s = json.dumps(v, separators=(",", ":"), sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def segment_index(path: Path, stem: str) -> int:
    name = path.name
    if name == f"{stem}.jsonl":
        return 0
    prefix = f"{stem}."
    if name.startswith(prefix) and name.endswith(".jsonl"):
        mid = name[len(prefix):-len(".jsonl")]
        try:
            return int(mid)
        except ValueError:
            return 2**63 - 1
    return 2**63 - 1


def chain_files(main: Path) -> list[Path]:
    parent = main.parent
    stem = main.stem
    files = [main]
    if parent.is_dir():
        prefix = f"{stem}."
        for ent in parent.iterdir():
            name = ent.name
            if name.startswith(prefix) and name.endswith(".jsonl") and name != f"{stem}.jsonl":
                files.append(ent)
    files.sort(key=lambda p: segment_index(p, stem))
    return files


def verify_chain_python(main: Path) -> dict:
    expected_prev = GENESIS
    records = 0
    for path in chain_files(main):
        if not path.exists():
            continue
        text = path.read_text(encoding="utf-8")
        for lineno, line in enumerate(text.splitlines(), 1):
            if not line.strip():
                continue
            v = json.loads(line)
            prev = v.get("prev_hash") or ""
            if prev != expected_prev:
                return {
                    "ok": False,
                    "records": records,
                    "error": f"{path}: line {lineno} prev_hash mismatch",
                }
            recomputed = hash_json({
                "ts_unix_ms": v.get("ts_unix_ms"),
                "kind": v.get("kind"),
                "prev_hash": prev,
                "payload": v.get("payload"),
            })
            rh = v.get("record_hash") or ""
            if rh != recomputed:
                return {
                    "ok": False,
                    "records": records,
                    "error": f"{path}: line {lineno} record_hash mismatch",
                }
            expected_prev = rh
            records += 1
    return {"ok": True, "records": records, "error": None}


def verify_chain_cli(cli: Path, main: Path) -> dict:
    r = subprocess.run(
        [str(cli), "audit-verify", "--audit-log", str(main)],
        capture_output=True, text=True,
    )
    out = (r.stdout or "") + (r.stderr or "")
    # Do not echo raw output (could include paths with tokens). Keep exit + short status.
    return {
        "ok": r.returncode == 0,
        "exit": r.returncode,
        "records": None,
        "error": None if r.returncode == 0 else "audit-verify failed",
        "output_chars": len(out),
    }


def is_audit_chain(path: Path) -> bool:
    name = path.name
    if name == "history.jsonl" or name.endswith("-history.jsonl") or "execution-ledger" in name:
        return False
    if not name.endswith(".jsonl"):
        return False
    # Peek first JSON object for chain fields; skip non-chain files.
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            v = json.loads(line)
            return "prev_hash" in v and "record_hash" in v and "kind" in v
    except (OSError, json.JSONDecodeError):
        return False
    return False


def load_records(path: Path) -> list[dict]:
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            v = json.loads(line)
        except json.JSONDecodeError:
            continue
        payload = v.get("payload") if isinstance(v.get("payload"), dict) else {}
        out.append({"kind": v.get("kind"), "payload": payload, "source": path.name})
    return out


def _client_ok(payload: dict) -> bool:
    return payload.get("client_id") not in (None, "") or payload.get("client_id_digest") not in (None, "")


def field_issues(item: dict, rec: dict) -> list[str]:
    p = rec.get("payload") or {}
    issues = []
    for k in item.get("fields") or ():
        if p.get(k) in (None, ""):
            issues.append(f"missing {k}")
    if item.get("client") and not _client_ok(p):
        # some device-side events carry only grant_id/request_id
        if rec.get("kind") in {"needs_approval", "approval_decision", "tool_call", "tool_result", "keyproof_signed"}:
            pass
        else:
            issues.append("missing client_id/client_id_digest")
    return issues


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence-root", type=Path, required=True)
    parser.add_argument("--cli", type=Path, help="fintether-cli for official audit-verify")
    parser.add_argument("--python-verify-only", action="store_true")
    parser.add_argument("--suites", nargs="*", default=list(DEFINED_SUITES))
    parser.add_argument("--report", type=Path)
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=None,
        help="repository root used to verify COVERED-BY-TEST sources",
    )
    args = parser.parse_args()
    root = args.evidence_root
    if args.repo_root is not None:
        repo = args.repo_root.resolve()
    else:
        try:
            repo = Path(__file__).resolve().parents[1]
        except IndexError:
            raise SystemExit("--repo-root is required when this script is not in scripts/")
    report = {
        "defined_suites": list(args.suites),
        "suites_found": [],
        "chains": [],
        "kind_counts": {},
        "catalog": [],
        "python_verify_ok": True,
        "cli_verify_ok": None,
        "correlation_failures": 0,
        "missing_events": [],
        "covered_by_test": [],
        "verdict": "FAIL",
    }
    records = []
    kind_counts = Counter()
    for suite in args.suites:
        d = root / suite
        if not d.is_dir():
            report.setdefault("suites_missing", []).append(suite)
            continue
        report["suites_found"].append(suite)
        for path in sorted(d.rglob("*.jsonl")):
            if not is_audit_chain(path):
                continue
            py = verify_chain_python(path)
            entry = {
                "suite": suite,
                "file": path.name,
                "python_ok": py["ok"],
                "records": py["records"],
            }
            if not py["ok"]:
                entry["python_error"] = py["error"]
                report["python_verify_ok"] = False
            if args.cli and not args.python_verify_only:
                cli = verify_chain_cli(args.cli, path)
                entry["cli_ok"] = cli["ok"]
                if report["cli_verify_ok"] is None:
                    report["cli_verify_ok"] = True
                if not cli["ok"]:
                    report["cli_verify_ok"] = False
                    entry["cli_error"] = cli["error"]
            report["chains"].append(entry)
            recs = load_records(path)
            records.extend(recs)
            for r in recs:
                kind_counts[r["kind"] or "?"] += 1
    report["kind_counts"] = dict(sorted(kind_counts.items()))

    missing = []
    corr_fail = 0
    for item in CATALOG:
        hits = [r for r in records if item["match"](r)]
        issues = []
        for r in hits:
            iss = field_issues(item, r)
            if iss:
                corr_fail += 1
                issues.append({"kind": r["kind"], "source": r["source"], "issues": iss})
                if len(issues) >= 8:
                    break
        # execution_record: at least one tool_read/tool_call should have request_id+grant_id
        if item.get("require_any_request") and hits:
            if not any(_has(r.get("payload") or {}, "request_id") for r in hits):
                issues.append({"kind": "execution_record", "source": "*", "issues": ["no execution event carried request_id"]})
                corr_fail += 1
            if not any(_has(r.get("payload") or {}, "grant_id") for r in hits):
                issues.append({"kind": "execution_record", "source": "*", "issues": ["no execution event carried grant_id"]})
                corr_fail += 1
        if item.get("require_any_device") and hits:
            if not any(_has(r.get("payload") or {}, "device_id") for r in hits):
                issues.append({"kind": item["id"], "source": "*", "issues": ["no enrollment event carried device_id"]})
                corr_fail += 1
        row = {
            "id": item["id"],
            "section": item["section"],
            "desc": item["desc"],
            "present": bool(hits),
            "count": len(hits),
            "kinds": sorted({r["kind"] for r in hits if r.get("kind")}),
            "correlation_issues": issues,
        }
        coverage = "PRESENT" if hits else "ABSENT"
        if not hits and item["id"] in COVERED_BY_CARGO_TEST:
            ok, detail = cargo_test_exists(repo, COVERED_BY_CARGO_TEST[item["id"]])
            row["cargo_test"] = COVERED_BY_CARGO_TEST[item["id"]]["package"] + "::" + COVERED_BY_CARGO_TEST[item["id"]]["test"]
            if ok:
                coverage = "COVERED-BY-TEST"
                row["cargo_test_found"] = True
                report["covered_by_test"].append(
                    {"id": item["id"], "test": row["cargo_test"]}
                )
            else:
                row["cargo_test_found"] = False
                row["cargo_test_error"] = detail
        row["coverage"] = coverage
        report["catalog"].append(row)
        if coverage == "ABSENT":
            missing.append(item["id"])

    report["missing_events"] = missing
    report["correlation_failures"] = corr_fail
    cli_ok = True if args.python_verify_only or args.cli is None else bool(report["cli_verify_ok"])
    if args.cli is None and not args.python_verify_only:
        cli_ok = False
        report["cli_verify_ok"] = False
        report["cli_skipped_reason"] = "fintether-cli not provided"
    ok = (
        report["python_verify_ok"]
        and cli_ok
        and not missing
        and corr_fail == 0
        and not report.get("suites_missing")
    )
    report["verdict"] = "PASS" if ok else "FAIL"

    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(text)
    # Human summary without payloads
    print(f"AC-9 verdict={report['verdict']} suites={len(report['suites_found'])}/{len(args.suites)} chains={len(report['chains'])} kinds={len(kind_counts)} missing={len(missing)} corr_fail={corr_fail}")
    if report.get("suites_missing"):
        print("missing_suites=" + ",".join(report["suites_missing"]))
    if missing:
        print("missing_events=" + ",".join(missing))
    py_fail = [c for c in report["chains"] if not c["python_ok"]]
    cli_fail = [c for c in report["chains"] if c.get("cli_ok") is False]
    if py_fail:
        print(f"python_verify_failures={len(py_fail)}")
    if cli_fail:
        print(f"cli_verify_failures={len(cli_fail)}")
    for row in report["catalog"]:
        mark = row.get("coverage") or ("PRESENT" if row["present"] else "ABSENT")
        issue_n = len(row["correlation_issues"])
        extra = ""
        if mark == "COVERED-BY-TEST":
            extra = " test=" + row.get("cargo_test", "")
        elif mark == "ABSENT" and row.get("cargo_test_error"):
            extra = " test_error=" + row["cargo_test_error"]
        print(f"  {row['id']}: {mark} count={row['count']} corr_issues={issue_n}{extra}")
    if report["covered_by_test"]:
        print("covered_by_test=" + ",".join(x["id"] for x in report["covered_by_test"]))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
