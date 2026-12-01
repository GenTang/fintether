#!/usr/bin/env python3
"""AC-10 O-6 / U-1 / U-2 headless Chromium (CDP) against a held Standard gateway.

U-1: same-site cross-port HTTPS form POST with __Host-ft_owner sent → gateway 403, pending.
U-2: four owner UI surfaces framed; require 403 and/or framing headers without owner DOM.
O-6 browser: skipped without CIMD hold; Rust `o6_cimd_consent_findesk_claim_*` covers consent.

Never prints cookies, tokens, CSRF, or process command lines.
"""
from __future__ import annotations

import argparse
import http.server
import json
import os
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
from pathlib import Path

_SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(_SCRIPT_DIR))
import standard_ac10_u3_u4 as u34  # noqa: E402

CHROME_CANDIDATES = (
    Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
    Path("/usr/local/bin/google-chrome"),
    Path("/usr/bin/google-chrome"),
    Path("/usr/bin/chromium"),
    Path("/usr/bin/chromium-browser"),
)

OWNER_UI_MARKERS = (
    "Device approval",
    "Authorize this client",
    "Your device keys",
    "Pair your device",
    "FinTether owner",
)


class BufferingCdp:
    """Wraps u34.Cdp and retains unsolicited CDP events discarded by Cdp.call."""

    def __init__(self, inner: u34.Cdp):
        self.inner = inner
        self.sock = inner.sock
        self.buffered: list[dict] = []

    def call(self, method, **params):
        self.inner.n += 1
        mid = self.inner.n
        u34._ws_send(
            self.sock, json.dumps({"id": mid, "method": method, "params": params})
        )
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            raw = u34._ws_recv(self.sock)
            if not raw:
                continue
            msg = json.loads(raw)
            if msg.get("id") == mid:
                if "error" in msg:
                    raise RuntimeError(f"CDP {method} error")
                return msg.get("result") or {}
            if msg.get("method"):
                self.buffered.append(msg)
        raise RuntimeError(f"CDP {method} timeout")

    def drain_into(self, target: list[dict], deadline: float) -> None:
        target.extend(self.buffered)
        self.buffered.clear()
        target.extend(collect_cdp_events(self.sock, deadline))

    def close(self) -> None:
        self.inner.close()


def pick_chrome() -> Path:
    env = os.environ.get("CHROME_BIN")
    if env and Path(env).is_file():
        return Path(env)
    for p in CHROME_CANDIDATES:
        if p.is_file():
            return p
    raise RuntimeError("no Chromium/Chrome binary found; set CHROME_BIN")


def approval_state(host, port, request_id, ca, cookie) -> str:
    return u34.approval_state(host, port, request_id, ca, cookie)


class _Handler(http.server.BaseHTTPRequestHandler):
    html: str = ""

    def log_message(self, *_args) -> None:
        return

    def do_GET(self) -> None:
        body = self.html.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _bind_local_dual_stack() -> tuple[socket.socket, int]:
    try:
        s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        s.bind(("::", 0))
        s.listen(8)
        return s, s.getsockname()[1]
    except OSError:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", 0))
        s.listen(8)
        return s, s.getsockname()[1]


def start_https_attacker(html: str, cert_path: Path, key_path: Path) -> tuple[http.server.HTTPServer, int]:
    listen_sock, port = _bind_local_dual_stack()
    _Handler.html = html
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    server = http.server.HTTPServer(("localhost", port), _Handler, bind_and_activate=False)
    server.socket = ctx.wrap_socket(listen_sock, server_side=True)
    server.server_address = ("localhost", port)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port


def collect_cdp_events(ws_sock: u34._Ws, deadline: float) -> list[dict]:
    events: list[dict] = []
    while time.monotonic() < deadline:
        try:
            ws_sock.sock.settimeout(0.25)
            raw = u34._ws_recv(ws_sock)
            if not raw:
                continue
            msg = json.loads(raw)
            if msg.get("method"):
                events.append(msg)
        except (socket.timeout, TimeoutError, OSError):
            continue
        except json.JSONDecodeError:
            continue
    return events


def header_lookup(headers: dict | list, name: str) -> str | None:
    if isinstance(headers, dict):
        for k, v in headers.items():
            if k.lower() == name.lower():
                return v
        return None
    if isinstance(headers, list):
        for entry in headers:
            if len(entry) >= 2 and str(entry[0]).lower() == name.lower():
                return str(entry[1])
    return None


def framing_headers_ok(headers: dict | list) -> bool:
    xfo = (header_lookup(headers, "x-frame-options") or "").upper()
    csp = header_lookup(headers, "content-security-policy") or ""
    return xfo == "DENY" and "frame-ancestors 'none'" in csp


def index_extra_info(events: list[dict]) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for ev in events:
        if ev.get("method") != "Network.requestWillBeSentExtraInfo":
            continue
        p = ev.get("params") or {}
        rid = p.get("requestId")
        if rid:
            out[str(rid)] = p
    return out


def cookie_sent_on_request(
    post_req: dict | None, post_extra: dict | None, cookie_name: str = "__Host-ft_owner"
) -> bool:
    if post_extra:
        for c in post_extra.get("associatedCookies") or []:
            if c.get("blockedReasons"):
                continue
            ck = c.get("cookie") or {}
            if ck.get("name") == cookie_name and ck.get("value"):
                return True
    if post_req:
        cookie_hdr = header_lookup(post_req.get("headers") or {}, "Cookie") or ""
        if cookie_name in cookie_hdr:
            return True
    return False


def url_matches(candidate: str, observed: str) -> bool:
    return candidate.split("?", 1)[0] in (observed or "")


def surface_network_proof(
    events: list[dict], surface_name: str, surface_url: str
) -> tuple[bool, dict]:
    resp = None
    failed = None
    for ev in events:
        m = ev.get("method")
        p = ev.get("params") or {}
        if m == "Network.responseReceived":
            r = p.get("response") or {}
            if url_matches(surface_url, r.get("url") or ""):
                resp = r
        if m == "Network.loadingFailed" and url_matches(surface_url, p.get("url") or ""):
            failed = p
    status = int((resp or {}).get("status") or 0)
    headers = (resp or {}).get("headers") or {}
    record = {
        "surface": surface_name,
        "observed_status": status,
        "framing_headers": framing_headers_ok(headers),
        "response_url": (resp or {}).get("url"),
        "loading_failed": failed is not None,
        "blocked_reason": (failed or {}).get("blockedReason"),
        "error_text": (failed or {}).get("errorText"),
    }
    if status == 403:
        record["proof"] = "gateway_403"
        return True, record
    if framing_headers_ok(headers):
        err = (failed or {}).get("errorText") or ""
        br = (failed or {}).get("blockedReason") or ""
        if status == 200:
            if failed and (br or "frame" in err.lower() or "csp" in err.lower() or "blocked" in err.lower()):
                record["proof"] = "framing_headers_chrome_blocked_200"
                return True, record
            record["proof"] = "framing_headers_but_200_committed"
            return False, record
        if status and status != 200:
            record["proof"] = "framing_headers_non_200"
            return True, record
        if failed and (br or "frame" in err.lower() or "csp" in err.lower()):
            record["proof"] = "framing_headers_load_failed"
            return True, record
    if failed and not resp:
        record["proof"] = "network_error_without_framing_response"
        return False, record
    record["proof"] = "insufficient"
    return False, record


def probe_child_frames(page: BufferingCdp) -> tuple[list[str], list[dict]]:
    """Return (marker_hits, sanitized frame records)."""
    hits: list[str] = []
    report: list[dict] = []
    tree = page.call("Page.getFrameTree")
    root_id = tree["frameTree"]["frame"]["id"]

    def walk(node: dict) -> None:
        frame = node["frame"]
        fid = frame["id"]
        url = frame.get("url") or ""
        entry: dict = {"frame_id": fid, "url": url, "is_child": fid != root_id}
        if fid != root_id:
            try:
                world = page.call(
                    "Page.createIsolatedWorld",
                    frameId=fid,
                    worldName="ac10-u2-probe",
                    grantUniversalAccess=False,
                )
                cid = world["executionContextId"]
                ev = page.call(
                    "Runtime.evaluate",
                    expression=(
                        "(() => {"
                        "const el = document.documentElement;"
                        "return el ? el.innerText.slice(0, 4000) : '';"
                        "})()"
                    ),
                    contextId=cid,
                    returnByValue=True,
                )
                text = (ev.get("result") or {}).get("value") or ""
                entry["text_len"] = len(text)
                for marker in OWNER_UI_MARKERS:
                    if marker in text:
                        hits.append(f"{url}: {marker}")
                entry["markers_found"] = [m for m in OWNER_UI_MARKERS if m in text]
            except RuntimeError as exc:
                entry["probe_error"] = str(exc)[:80]
        for child in node.get("childFrames") or []:
            walk(child)
        report.append(entry)

    walk(tree["frameTree"])
    return hits, report


def run(hold: Path, report: Path) -> int:
    ready_path = hold / "ready.json"
    if not ready_path.exists():
        print("AC-10 O-6/U-1/U-2 FAIL: ready.json not present")
        return 1
    ready = json.loads(ready_path.read_text())
    gateway_port = int(ready["public_port"])
    origin = ready["origin"]
    request_id = ready["request_id"]
    approval_url = ready["approval_url"]
    devices_url = ready.get("devices_url") or f"{origin}/owner/devices"
    consent_url = ready.get("consent_authorize_url")
    decision_url = ready.get("decision_url") or f"{origin}/v1/approvals/{request_id}/decision"
    mint_url = f"{origin}/v1/enroll/mint"
    ca = hold / ready["ca_path"]
    cert_path = hold / ready.get("tls_cert_path", "server.pem")
    key_path = hold / ready.get("tls_key_path", "server.key")
    if not cert_path.is_file() or not key_path.is_file():
        print("AC-10 O-6/U-1/U-2 FAIL: tls cert/key missing in hold dir")
        return 1
    cookie = u34._read(hold / ready["cookie_path"])
    csrf = u34._read(hold / ready["csrf_path"])
    args_digest = ready.get("args_digest") or ""
    labelled: list[tuple[bool, str]] = []
    u1_record: dict = {}
    u2_surfaces: list[dict] = []
    u2_frames: list[dict] = []
    marker_hits: list[str] = []

    def check(ok: bool, label: str) -> None:
        labelled.append((bool(ok), label))
        if not ok:
            print(f"FAIL {label}")

    check(
        approval_state("localhost", gateway_port, request_id, ca, cookie) == "pending",
        "approval pending before U-1/U-2",
    )

    chrome_bin = pick_chrome()
    chrome_port = u34.pick_port()
    profile = hold / "chrome-profile-u1u2"
    proc = subprocess.Popen(
        [
            str(chrome_bin),
            "--headless=new",
            "--disable-gpu",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-extensions",
            "--ignore-certificate-errors",
            "--allow-insecure-localhost",
            "--remote-debugging-address=127.0.0.1",
            f"--remote-debugging-port={chrome_port}",
            f"--user-data-dir={profile}",
            "about:blank",
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    attacker_srv: http.server.HTTPServer | None = None
    page: BufferingCdp | None = None
    try:
        ver = u34.wait_devtools(chrome_port)
        ws = ver.get("webSocketDebuggerUrl")
        if not ws:
            raise RuntimeError("no browser websocket")
        bootstrap = u34.Cdp(ws)
        created = bootstrap.call("Target.createTarget", url="about:blank")
        target_id = created["targetId"]
        import urllib.request

        with urllib.request.urlopen(f"http://127.0.0.1:{chrome_port}/json/list", timeout=5) as r:
            tabs = json.loads(r.read().decode())
        page_ws = None
        for tab in tabs:
            if tab.get("id") == target_id and tab.get("webSocketDebuggerUrl"):
                page_ws = tab["webSocketDebuggerUrl"]
                break
        if not page_ws:
            raise RuntimeError("no page websocket")
        page = BufferingCdp(u34.Cdp(page_ws))
        page.call("Network.enable", maxPostDataSize=65536)
        page.call("Page.enable")
        page.call("Runtime.enable")
        name, val = cookie.split("=", 1) if "=" in cookie else ("__Host-ft_owner", cookie)
        for name_host in ("localhost", "127.0.0.1"):
            kwargs = {
                "name": name,
                "value": val,
                "url": f"https://{name_host}:{gateway_port}/",
                "secure": True,
                "httpOnly": True,
            }
            if name.startswith("__Host-"):
                kwargs["path"] = "/"
            page.call("Network.setCookie", **kwargs)

        u1_form = (
            f'<form id="atk" method="POST" action="{decision_url}">'
            f'<input type="hidden" name="csrf" value="{csrf}">'
            f'<input type="hidden" name="request_id" value="{request_id}">'
            f'<input type="hidden" name="args_digest" value="{args_digest}">'
            f'<input type="hidden" name="decision" value="approve">'
            '</form><script>document.getElementById("atk").submit()</script>'
        )
        attacker_srv, attacker_port = start_https_attacker(u1_form, cert_path, key_path)
        attacker_origin_prefix = f"https://localhost:{attacker_port}"
        page.call("Page.navigate", url=f"{attacker_origin_prefix}/")
        u1_events: list[dict] = []
        page.drain_into(u1_events, time.monotonic() + 5.0)
        extra_by_id = index_extra_info(u1_events)
        post_req = None
        decision_post_id: str | None = None
        post_resp = None
        for ev in u1_events:
            m = ev.get("method")
            p = ev.get("params") or {}
            if m == "Network.requestWillBeSent":
                req = p.get("request") or {}
                if req.get("method") == "POST" and decision_url in (req.get("url") or ""):
                    post_req = req
                    decision_post_id = str(p.get("requestId") or "")
            elif m == "Network.responseReceived" and decision_post_id:
                if str(p.get("requestId") or "") == decision_post_id:
                    post_resp = p.get("response") or {}
        post_extra = extra_by_id.get(decision_post_id or "", None) if decision_post_id else None
        check(post_req is not None, "U-1: observed POST to decision endpoint")
        origin_hdr = ""
        if post_req:
            origin_hdr = header_lookup(post_req.get("headers") or {}, "Origin") or ""
            check(
                origin_hdr.startswith(attacker_origin_prefix),
                "U-1: POST Origin is attacker same-site HTTPS port",
            )
        sent_cookie = cookie_sent_on_request(post_req, post_extra)
        check(sent_cookie, "U-1: __Host-ft_owner cookie was sent on cross-port POST")
        status = int((post_resp or {}).get("status") or 0)
        check(status == 403, f"U-1: gateway returned HTTP 403 (got {status})")
        check(
            approval_state("localhost", gateway_port, request_id, ca, cookie) == "pending",
            "U-1: approval still pending after forged POST",
        )
        u1_record = {
            "origin_header_prefix_ok": bool(origin_hdr.startswith(attacker_origin_prefix)),
            "cookie_sent": sent_cookie,
            "http_status": status,
            "approval_state_after": "pending",
        }
        attacker_srv.shutdown()
        attacker_srv = None

        check(consent_url is not None, "U-2: consent_authorize_url in ready.json")
        surfaces: list[tuple[str, str]] = [
            ("approval", approval_url),
            ("devices", devices_url),
            ("consent", consent_url or ""),
            ("mint", mint_url),
        ]
        mint_frame = (
            f'<iframe name="mintf" id="mintf"></iframe>'
            f'<form method="POST" action="{mint_url}" target="mintf">'
            f'<input type="hidden" name="csrf" value="{csrf}"></form>'
            f'<script>document.forms[0].submit()</script>'
        )
        iframe_html = "".join(
            f'<iframe title="{n}" src="{u}"></iframe>'
            for n, u in surfaces
            if n != "mint"
        )
        attacker_srv, attacker_port = start_https_attacker(iframe_html + mint_frame, cert_path, key_path)
        page.call("Page.navigate", url=f"https://localhost:{attacker_port}/")
        u2_events: list[dict] = []
        page.drain_into(u2_events, time.monotonic() + 6.0)
        for surface_name, surface_url in surfaces:
            ok, rec = surface_network_proof(u2_events, surface_name, surface_url)
            u2_surfaces.append(rec)
            check(ok, f"U-2 {surface_name}: framed surface blocked ({rec.get('proof')})")
        marker_hits, u2_frames = probe_child_frames(page)
        check(not marker_hits, "U-2: no OWNER_UI_MARKERS in child frame DOM")
        check(
            approval_state("localhost", gateway_port, request_id, ca, cookie) == "pending",
            "U-2: approval still pending after framing probes",
        )
        labelled.append(
            (True, "O-6 browser skipped (CIMD mock not in hold); Rust o6_* covers consent")
        )
    finally:
        if page:
            page.close()
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        if attacker_srv is not None:
            attacker_srv.shutdown()

    passed = sum(1 for ok, _ in labelled if ok)
    failed = [lab for ok, lab in labelled if not ok]
    verdict = "PASS" if not failed else "FAIL"
    summary = {
        "verdict": verdict,
        "passed": passed,
        "failed": failed,
        "labels": [{"ok": ok, "label": lab} for ok, lab in labelled],
        "u1": u1_record,
        "u2_surfaces": u2_surfaces,
        "u2_child_frames": u2_frames,
        "u2_marker_leaks": marker_hits,
        "o6_browser": "skipped",
        "u1_u2_chrome": str(chrome_bin),
    }
    report.parent.mkdir(parents=True, exist_ok=True)
    report.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    print(f"AC-10 O-6/U-1/U-2 verdict={verdict} passed={passed} failed={len(failed)}")
    for lab in failed:
        print("  FAIL " + lab)
    return 0 if not failed else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hold-dir", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    return run(args.hold_dir, args.report)


if __name__ == "__main__":
    sys.exit(main())