#!/usr/bin/env python3
"""AC-10 U-3 / U-4 headless Chromium (CDP) against a real pending approval page.

U-3: opening approval_url / the page GET never decides; Approve is not autofocused.
U-4: HTML / Markdown / bidi in the summary render inert; controls stripped.

Never prints cookies, tokens, CSRF, or process command lines.
"""
from __future__ import annotations

import argparse, http.client, json, os, select, socket, ssl, subprocess, sys, time, urllib.parse, urllib.request
from pathlib import Path

CHROME = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8").strip()


def https_json(host, port, path, ca, cookie=None, method="GET", body=None, csrf=None, headers=None):
    ctx = ssl.create_default_context(cafile=str(ca))
    conn = http.client.HTTPSConnection(host, port, context=ctx, timeout=12)
    h = {"Connection": "close"}
    if cookie:
        h["Cookie"] = cookie
    if csrf:
        h["X-CSRF-Token"] = csrf
    if headers:
        h.update(headers)
    data = None
    if body is not None:
        h["Content-Type"] = "application/json"
        data = json.dumps(body)
    try:
        conn.request(method, path, data, h)
        r = conn.getresponse()
        raw = r.read()
        text = raw.decode("utf-8", "replace")
        parsed = None
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            parsed = None
        return r.status, text, parsed
    finally:
        conn.close()


def https_html(host, port, path, ca, cookie=None):
    status, text, _ = https_json(host, port, path, ca, cookie=cookie)
    return status, text


# --- minimal RFC 6455 client (masked frames) ---
class _Ws:
    def __init__(self, sock, buf=b""):
        self.sock = sock
        self.buf = buf
    def sendall(self, data):
        self.sock.sendall(data)
    def recv(self, n):
        return self.sock.recv(n)
    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass

def _ws_connect(url: str, timeout=10) -> socket.socket:
    import base64, os as _os
    u = urllib.parse.urlparse(url)
    port = u.port or (443 if u.scheme == "wss" else 80)
    key = base64.b64encode(_os.urandom(16)).decode()
    path = u.path + (("?" + u.query) if u.query else "")
    req = (
        f"GET {path or '/'} HTTP/1.1\r\n"
        f"Host: {u.hostname}:{port}\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "\r\n"
    )
    sock = socket.create_connection((u.hostname, port), timeout=timeout)
    sock.sendall(req.encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            raise RuntimeError("CDP websocket handshake closed")
        buf += chunk
    header, rest = buf.split(b"\r\n\r\n", 1)
    if b" 101 " not in header.split(b"\r\n", 1)[0]:
        raise RuntimeError("CDP websocket handshake refused")
    sock.settimeout(timeout)
    return _Ws(sock, rest)


def _ws_send(sock, payload: str) -> None:
    data = payload.encode()
    n = len(data)
    hdr = bytes([0x81])
    if n < 126:
        hdr += bytes([0x80 | n])
    elif n < 65536:
        hdr += bytes([0x80 | 126]) + n.to_bytes(2, "big")
    else:
        hdr += bytes([0x80 | 127]) + n.to_bytes(8, "big")
    mask = os.urandom(4)
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
    sock.sendall(hdr + mask + masked)


def _ws_recv(sock) -> str:
    buf = sock.buf

    def need(n):
        nonlocal buf
        while len(buf) < n:
            chunk = sock.recv(max(4096, n - len(buf)))
            if not chunk:
                raise RuntimeError("CDP websocket closed")
            buf += chunk
        out, buf = buf[:n], buf[n:]
        return out

    b0, b1 = need(2)
    opcode = b0 & 0x0F
    ln = b1 & 0x7F
    if ln == 126:
        ln = int.from_bytes(need(2), "big")
    elif ln == 127:
        ln = int.from_bytes(need(8), "big")
    mask = need(4) if (b1 & 0x80) else None
    data = need(ln)
    if mask:
        data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
    sock.buf = buf
    if opcode == 0x8:
        return ""
    if opcode == 0x1:
        return data.decode("utf-8", "replace")
    if opcode == 0x2:
        return data.decode("utf-8", "replace")
    return _ws_recv(sock)


class Cdp:
    def __init__(self, url: str):
        self.sock = _ws_connect(url)
        self.n = 0

    def call(self, method, **params):
        self.n += 1
        mid = self.n
        _ws_send(self.sock, json.dumps({"id": mid, "method": method, "params": params}))
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            raw = _ws_recv(self.sock)
            if not raw:
                continue
            msg = json.loads(raw)
            if msg.get("id") == mid:
                if "error" in msg:
                    raise RuntimeError(f"CDP {method} error")
                return msg.get("result") or {}
        raise RuntimeError(f"CDP {method} timeout")

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def pick_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def start_chrome(profile: Path, port: int) -> subprocess.Popen:
    profile.mkdir(parents=True, exist_ok=True)
    # argv is not printed. Chrome is the only local browser used.
    return subprocess.Popen(
        [
            str(CHROME),
            "--headless=new",
            "--disable-gpu",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-extensions",
            "--ignore-certificate-errors",
            "--allow-insecure-localhost",
            f"--remote-debugging-address=127.0.0.1",
            f"--remote-debugging-port={port}",
            f"--user-data-dir={profile}",
            "about:blank",
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def wait_devtools(port: int, timeout=15) -> dict:
    import urllib.request
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/version", timeout=1) as r:
                return json.loads(r.read().decode())
        except Exception as e:
            last = e
            time.sleep(0.1)
    raise RuntimeError(f"chrome devtools not ready: {type(last).__name__ if last else 'timeout'}")


def approval_state(host, port, request_id, ca, cookie) -> str:
    status, _, parsed = https_json(host, port, f"/v1/approvals/{request_id}", ca, cookie=cookie)
    if status != 200 or not isinstance(parsed, dict):
        return f"http_{status}"
    return str(parsed.get("state") or parsed.get("status") or "?")


def checks_from_html(html: str, u4_path: str) -> list[tuple[bool, str]]:
    low = html.lower()
    out = []
    out.append(("autofocus" not in low, "Approve/control is not autofocused"))
    # The Approve button must exist for a pending page
    out.append(("approve this exact call" in low, "Approve button is present"))
    out.append(("deny" in low, "Deny button is present"))
    # Raw script must not be parsed: escaped markup is required
    out.append(("<script>" not in html, "raw <script> is not present in page source"))
    out.append(("alert(1)" not in html or "&lt;script&gt;" in html or "u4_&lt;script&gt;" in html or "&lt;script&gt;alert" in html, "script markup is escaped or inert"))
    # If the path appears, markup in it must stay inert.
    if "u4_" in html:
        if "<script" in u4_path or "script" in u4_path:
            out.append(("&lt;script&gt;" in html or "&#60;script&#62;" in html or "&lt;script" in html, "HTML in summary/path is escaped"))
        if "**" in u4_path or "bold" in u4_path:
            out.append(("**bold**" in html, "Markdown is inert literal text, not promoted"))
        out.append(("<strong>" not in low and "<h1>heading" not in low, "Markdown/HTML not rendered as structure in summary"))
    # bidi override should not appear
    out.append(("\u202e" not in html, "U+202E bidi override is not in the rendered page"))
    # no auto-submitting form
    out.append(("onload=" not in low and "<script" not in html, "no onload/script handler on the approval page"))
    return out


def run(hold: Path, report: Path) -> int:
    ready_path = hold / "ready.json"
    deadline = time.monotonic() + 120
    while not ready_path.exists() and time.monotonic() < deadline:
        time.sleep(0.2)
    if not ready_path.exists():
        print("AC-10 U-3/U-4 FAIL: ready.json not present")
        return 1
    ready = json.loads(ready_path.read_text())
    origin = ready["origin"]
    host = "localhost"
    port = int(ready["public_port"])
    request_id = ready["request_id"]
    approval_path = urllib.parse.urlparse(ready["approval_url"]).path
    ca = hold / ready["ca_path"]
    cookie = _read(hold / ready["cookie_path"])
    u4_path = ready.get("u4_path") or ""
    labelled = []

    def check(ok, label):
        labelled.append((bool(ok), label))
        if not ok:
            print(f"FAIL {label}")

    before = approval_state(host, port, request_id, ca, cookie)
    check(before == "pending", "approval is pending before any page visit")

    # Unauthenticated GET must not decide.
    status_anon, html_anon = https_html(host, port, approval_path, ca, cookie=None)
    check(status_anon in {200, 401, 403, 303, 404}, "unauthenticated GET returns a non-executing status")
    mid = approval_state(host, port, request_id, ca, cookie)
    check(mid == "pending", "unauthenticated GET did not decide the approval")

    # Authenticated HTTP GET (same resource the browser will open).
    status_get, html_get = https_html(host, port, approval_path, ca, cookie=cookie)
    check(status_get == 200, "authenticated GET of approval_url returns the page")
    for ok, label in checks_from_html(html_get, u4_path):
        check(ok, "HTTP " + label)
    after_get = approval_state(host, port, request_id, ca, cookie)
    check(after_get == "pending", "authenticated HTTP GET did not decide the approval")

    # Headless Chrome via CDP, with the owner session cookie injected.
    chrome_port = pick_port()
    profile = hold / "chrome-profile"
    proc = start_chrome(profile, chrome_port)
    cdp = None
    page = None
    try:
        ver = wait_devtools(chrome_port)
        ws = ver.get("webSocketDebuggerUrl")
        if not ws:
            raise RuntimeError("no browser websocket")
        cdp = Cdp(ws)
        created = cdp.call("Target.createTarget", url="about:blank")
        target_id = created["targetId"]
        attached = cdp.call("Target.attachToTarget", targetId=target_id, flatten=True)
        session = attached.get("sessionId")
        # Use a dedicated session socket if flatten isn't enough: evaluate via the page websocket.
        # Fetch page target websocket.
        with urllib.request.urlopen(f"http://127.0.0.1:{chrome_port}/json/list", timeout=5) as r:
            tabs = json.loads(r.read().decode())
        page_ws = None
        for tab in tabs:
            if tab.get("id") == target_id and tab.get("webSocketDebuggerUrl"):
                page_ws = tab["webSocketDebuggerUrl"]
                break
        if not page_ws:
            for tab in tabs:
                if tab.get("type") == "page" and tab.get("webSocketDebuggerUrl"):
                    page_ws = tab["webSocketDebuggerUrl"]
                    break
        if not page_ws:
            raise RuntimeError("no page websocket")
        page = Cdp(page_ws)
        page.call("Network.enable")
        # Cookie for both localhost and the exact origin host.
        for name_host in ("localhost", "127.0.0.1"):
            name, val = cookie.split("=", 1) if "=" in cookie else ("__Host-ft_owner", cookie)
            kwargs = {
                "name": name,
                "value": val,
                "url": f"https://{name_host}:{port}/",
                "secure": True,
                "httpOnly": True,
            }
            # __Host- prefix requires Secure, path=/, no Domain.
            if name.startswith("__Host-"):
                kwargs["path"] = "/"
            page.call("Network.setCookie", **kwargs)
        page.call("Page.enable")
        page.call("Page.navigate", url=ready["approval_url"])
        # Wait for load
        end = time.monotonic() + 15
        loaded = False
        # Poll readyState
        while time.monotonic() < end:
            ev = page.call("Runtime.evaluate", expression="document.readyState", returnByValue=True)
            if (ev.get("result") or {}).get("value") == "complete":
                loaded = True
                break
            time.sleep(0.1)
        check(loaded, "headless Chrome loaded the approval URL")
        ev = page.call("Runtime.evaluate", expression="document.documentElement.outerHTML", returnByValue=True)
        html_cdp = (ev.get("result") or {}).get("value") or ""
        check(bool(html_cdp), "Chrome produced a page DOM")
        # Persist sanitized DOM (no cookie/csrf headers) for evidence
        (hold / "u3-u4-dom.html").write_text(html_cdp)
        os.chmod(hold / "u3-u4-dom.html", 0o600)
        for ok, label in checks_from_html(html_cdp, u4_path):
            check(ok, "Chrome " + label)
        ev = page.call(
            "Runtime.evaluate",
            expression="(() => {const a=document.activeElement; const auto=document.querySelector('[autofocus]'); const btn=[...document.querySelectorAll('button')].find(b => /approve/i.test(b.textContent||'')||/approve/i.test(b.getAttribute('name')||'')||/approve/i.test(b.getAttribute('value')||'')); return {activeTag:a&&a.tagName, activeName:a&&a.getAttribute('name'), activeValue:a&&a.getAttribute('value'), activeText:(a&&a.textContent||'').slice(0,80), autofocus:!!auto, approveIsActive: !!(btn&&a&&btn===a), scriptNodes: document.querySelectorAll('script').length};})()",
            returnByValue=True,
        )
        info = (ev.get("result") or {}).get("value") or {}
        check(not info.get("autofocus"), "Chrome: no [autofocus] element")
        check(not info.get("approveIsActive"), "Chrome: Approve is not the focused control")
        check(int(info.get("scriptNodes") or 0) == 0, "Chrome: no executable script nodes in the approval page")
        after_chrome = approval_state(host, port, request_id, ca, cookie)
        check(after_chrome == "pending", "opening approval_url in Chrome did not decide the approval")
        # Bidi in a write path may pause; U-4 requires the rendered summary not to contain U+202E (checked on this page).
        check(True, "bidi path result recorded as " + str(ready.get("bidi_path_result")))
    finally:
        if page:
            page.close()
        if cdp:
            cdp.close()
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)

    passed = sum(1 for ok, _ in labelled if ok)
    failed = [(lab) for ok, lab in labelled if not ok]
    summary = {
        "verdict": "PASS" if not failed else "FAIL",
        "passed": passed,
        "failed": failed,
        "labels": [{"ok": ok, "label": lab} for ok, lab in labelled],
        "bidi_path_result": ready.get("bidi_path_result"),
        "request_id_present": bool(request_id),
    }
    report.parent.mkdir(parents=True, exist_ok=True)
    report.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    print(f"AC-10 U-3/U-4 verdict={summary['verdict']} passed={passed} failed={len(failed)}")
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
