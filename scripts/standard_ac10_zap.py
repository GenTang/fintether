#!/usr/bin/env python3
"""Run OWASP ZAP baseline in OrbStack Docker against the held owner approval UI.

Requires 0 High alerts. Keeps the report under the evidence dir. Never
prints cookies or the docker command line (the cookie is passed via a
0600 config file inside the evidence dir).
"""
from __future__ import annotations

import argparse, json, os, shutil, subprocess, sys, time, urllib.parse
from pathlib import Path


def parse_high(report: Path) -> list[dict]:
    highs = []
    if not report.exists():
        return [{"name": "missing_report"}]
    data = json.loads(report.read_text(encoding="utf-8"))
    sites = data if isinstance(data, list) else data.get("site") or data.get("sites") or []
    if isinstance(data, dict) and not sites and "alerts" in data:
        sites = [{"alerts": data["alerts"]}]
    if isinstance(sites, dict):
        sites = [sites]
    for site in sites:
        alerts = site.get("alerts") or site.get("alert") or []
        if isinstance(alerts, dict):
            alerts = [alerts]
        for a in alerts:
            risk = str(a.get("riskdesc") or a.get("risk") or a.get("riskcode") or "").lower()
            # ZAP baseline json uses riskcode 3 = High
            code = str(a.get("riskcode") or "")
            if "high" in risk or code == "3":
                highs.append({
                    "name": a.get("alert") or a.get("name") or "alert",
                    "pluginid": a.get("pluginid") or a.get("pluginId"),
                    "count": a.get("count"),
                })
    return highs


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hold-dir", type=Path, required=True)
    parser.add_argument("--wrk", type=Path, required=True)
    parser.add_argument("--report-json", type=Path, required=True)
    parser.add_argument("--context", default="orbstack")
    args = parser.parse_args()
    ready = json.loads((args.hold_dir / "ready.json").read_text())
    cookie = (args.hold_dir / ready["cookie_path"]).read_text().strip()
    wrk = args.wrk
    wrk.mkdir(parents=True, exist_ok=True)
    os.chmod(wrk, 0o700)
    # Copy CA so ZAP can trust the fixture cert (SAN includes host.docker.internal).
    shutil.copy(args.hold_dir / ready["ca_path"], wrk / "ca.pem")
    os.chmod(wrk / "ca.pem", 0o600)
    # Replacer config: add the owner session cookie. 0600, not committed.
    # ZAP accepts a config file via -configfile.
    cfg = wrk / "zap-replacer.conf"
    cfg.write_text(
        "\n".join([
            "replacer.enabled=true",
            "replacer.rules.rule(0).description=owner-session",
            "replacer.rules.rule(0).enabled=true",
            "replacer.rules.rule(0).matchtype=REQ_HEADER_STR",
            "replacer.rules.rule(0).matchstr=Cookie",
            "replacer.rules.rule(0).replacement=" + cookie,
            "replacer.rules.rule(0).replacementtype=REQ_HEADER_ADD",
            "",
        ])
    )
    os.chmod(cfg, 0o600)
    target = f"https://host.docker.internal:{ready['public_port']}{urllib.parse.urlparse(ready['approval_url']).path}"
    # Also add a second target file listing origin + approval URL.
    urls = wrk / "urls.txt"
    origin_host = f"https://host.docker.internal:{ready['public_port']}"
    path = urllib.parse.urlparse(ready["approval_url"]).path
    urls.write_text("\n".join([
        origin_host + "/owner",
        origin_host + "/owner/login",
        origin_host + "/approvals/" + ready["request_id"],
        origin_host + path,
        "",
    ]))
    os.chmod(urls, 0o600)
    # Compose argv in-process; do not print it (contains config path next to cookie file).
    cmd = [
        "docker", "--context", args.context, "run", "--rm",
        "-v", f"{wrk}:/zap/wrk:rw",
        "ghcr.io/zaproxy/zaproxy:stable",
        "zap-baseline.py",
        "-t", target,
        "-z", f"-configfile /zap/wrk/zap-replacer.conf -config network.connection.timeoutInSecs=60",
        "-J", "zap-baseline.json",
        "-r", "zap-baseline.html",
        "-w", "zap-baseline.md",
        "-I",
    ]
    env = {k: os.environ[k] for k in ("PATH", "HOME", "TMPDIR", "USER") if k in os.environ}
    proc = subprocess.run(cmd, cwd=str(wrk), env=env, capture_output=True)
    # Persist sanitized exit record (no argv, no env).
    (wrk / "zap-exit.txt").write_text(f"exit={proc.returncode}\nstdout_bytes={len(proc.stdout or b'')}\nstderr_bytes={len(proc.stderr or b'')}\n")
    # Copy stdout/stderr with cookie redaction
    def redact(b: bytes) -> str:
        text = (b or b"").decode("utf-8", "replace")
        if cookie:
            text = text.replace(cookie, "[REDACTED_COOKIE]")
            if "=" in cookie:
                text = text.replace(cookie.split("=", 1)[1], "[REDACTED_COOKIE]")
        return text
    (wrk / "zap-stdout.txt").write_text(redact(proc.stdout))
    (wrk / "zap-stderr.txt").write_text(redact(proc.stderr))
    raw_json = wrk / "zap-baseline.json"
    highs = parse_high(raw_json)
    # Sanitized copy for the repo: drop request headers / URL cookies
    if raw_json.exists():
        data = json.loads(raw_json.read_text(encoding="utf-8"))
        def walk(o):
            if isinstance(o, dict):
                out = {}
                for k, v in o.items():
                    lk = k.lower()
                    if any(s in lk for s in ("cookie", "authorization", "token", "csrf", "password")):
                        out[k] = "[REDACTED]"
                    else:
                        out[k] = walk(v)
                return out
            if isinstance(o, list):
                return [walk(x) for x in o]
            if isinstance(o, str) and cookie.split("=", 1)[-1] in o:
                return "[REDACTED]"
            return o
        args.report_json.parent.mkdir(parents=True, exist_ok=True)
        args.report_json.write_text(json.dumps(walk(data), indent=2, sort_keys=True) + "\n")
        os.chmod(args.report_json, 0o600)
    verdict = "PASS" if not highs else "FAIL"
    summary = {
        "verdict": verdict,
        "high_count": len(highs),
        "highs": highs,
        "zap_exit": proc.returncode,
        "target_host": "host.docker.internal",
        "report_present": raw_json.exists(),
    }
    (wrk / "zap-summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    print(f"AC-10 ZAP baseline verdict={verdict} high={len(highs)} zap_exit={proc.returncode}")
    for h in highs:
        print(f"  HIGH {h.get('name')}")
    return 0 if verdict == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
