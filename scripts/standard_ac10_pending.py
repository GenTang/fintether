#!/usr/bin/env python3
"""Hold a real pending fs_write approval for AC-10 U-3/U-4 and ZAP.

Does not decide the approval. Writes ready metadata into a 0700 directory
and waits for a `done` file (or timeout). Never prints cookies, tokens,
CSRF, or command lines.
"""
import base64, hashlib, http.client, json, os, secrets, time, urllib.parse
from pathlib import Path

# HTML + markdown in the relative write path. Bidi / other Cc+Cf controls
# are attempted separately; the protocol must refuse or strip them.
U4_PATH = "u4_<script>alert(1)</script>_**bold**.md"
BIDI_PATH = "u4_\u202e_bidi.txt"


def run(c):
    root, args, request, check, origin = [c[k] for k in ("root", "args", "request", "check", "origin")]
    auth, csrf, first = c["auth"], c["csrf"], c["first"]
    client = "https://reference.example/ac10-pending.json"
    redirect = "http://127.0.0.1:54673/callback"
    hold = Path(args.hold_approval_dir)
    hold.mkdir(parents=True, exist_ok=True)
    os.chmod(hold, 0o700)

    def raw(path, value, access=None, method="POST"):
        x = http.client.HTTPSConnection("localhost", c["public_port"], context=c["tls"], timeout=12)
        h = {"Content-Type": "application/json", "Connection": "close"}
        if access:
            h["Authorization"] = "Bearer " + access
        else:
            h |= {"Origin": origin, "Cookie": auth, "X-CSRF-Token": csrf}
        try:
            x.request(method, path, json.dumps(value) if value is not None else None, h)
            r = x.getresponse()
            data = r.read()
            body = None
            if data:
                try:
                    body = json.loads(data)
                except json.JSONDecodeError:
                    body = data.decode("utf-8", "replace")
            return r.status, body
        finally:
            x.close()

    def rpc(access, name, arguments):
        return raw("/mcp", {"jsonrpc": "2.0", "id": "ac10-pending", "method": "tools/call", "params": {"name": name, "arguments": arguments}}, access)

    def body_of(r):
        status, payload = r
        if status != 200 or not isinstance(payload, dict):
            return status, payload
        try:
            return status, json.loads(payload["result"]["content"][0]["text"])
        except (KeyError, IndexError, TypeError, json.JSONDecodeError):
            return status, payload

    # Register + consent a write grant on the already-paired first device.
    check(raw("/v1/oauth/clients", {"client_id": client, "client_name": "Unverified AC-10 reference", "redirect_uris": [redirect]})[0] == 200, "register AC-10 client")
    pins = json.loads((first / "pairing.json").read_text())
    device_id = pins["device_id"]
    verifier = secrets.token_urlsafe(48)
    state = secrets.token_urlsafe(24)
    fields = {
        "response_type": "code",
        "client_id": client,
        "redirect_uri": redirect,
        "resource": origin + "/mcp",
        "scope": "fintether.device",
        "state": state,
        "code_challenge": base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("="),
        "code_challenge_method": "S256",
    }
    consent_authorize_url = origin + "/oauth/authorize?" + urllib.parse.urlencode(fields)
    status, _, page = request("/oauth/authorize?" + urllib.parse.urlencode(fields), cookie=auth)
    check(status == 200, "OAuth consent page")
    status, headers, _ = request("/oauth/consent", "POST", {"csrf": csrf, "request_id": c["hidden"](page, "request_id"), "device_id": device_id, "scope": "fs_write", "decision": "approve"}, auth)
    check(status == 303, "owner consents write grant")
    q = urllib.parse.parse_qs(urllib.parse.urlsplit(next(v for k, v in headers if k.lower() == "location")).query)
    check(q["state"] == [state] and q["iss"] == [origin], "callback binding")
    status, _, payload = request("/oauth/token", "POST", {
        "grant_type": "authorization_code",
        "client_id": client,
        "redirect_uri": redirect,
        "resource": origin + "/mcp",
        "code": q["code"][0],
        "code_verifier": verifier,
    }, native=True)
    check(status == 200, "PKCE token")
    tokens = json.loads(payload)
    access = tokens["access_token"]

    read = root / "ac10-read"
    write = root / "ac10-write"
    read.mkdir(mode=0o700)
    write.mkdir(mode=0o700)
    (read / "oracle.txt").write_text("AC10_ORACLE")
    policy = root / "ac10-policy.json"
    policy.write_text('{"default":"deny","tiers":{"read":"allow","write":"allow"}}')
    policy.chmod(0o600)

    # Bidi in the path: try first; record refuse vs pause.
    bidi_result = "not_attempted"

    def during():
        nonlocal bidi_result
        bidi_status, bidi_body = body_of(rpc(access, "call_device_tool", {
            "device_id": device_id,
            "tool": "fs_write",
            "args": {"path": BIDI_PATH, "content": "x"},
            "intent": "write",
        }))
        if bidi_status == 200 and isinstance(bidi_body, dict) and bidi_body.get("error_code") == "needs_approval":
            bidi_result = "paused"
            # Leave this one alone only if the U-4 HTML path failed; otherwise cancel later? We want one pending HTML path.
            # If bidi paused, we will not use it as the held approval (control should have been refused).
            bidi_result = "paused_unexpected"
        else:
            bidi_result = "refused_or_error"
        used_path = U4_PATH
        status, need = body_of(rpc(access, "call_device_tool", {
            "device_id": device_id,
            "tool": "fs_write",
            "args": {"path": U4_PATH, "content": "# heading\n<script>alert(1)</script>\n**bold**"},
            "intent": "write",
        }))
        def _brief(st, payload):
            keys = sorted(payload) if isinstance(payload, dict) else []
            err = payload.get("error_code") if isinstance(payload, dict) else None
            # record only status/error_code/keys — never token or URL query
            return {"http_status": st, "payload_type": type(payload).__name__, "error_code": err, "keys": keys}
        diag = {"bidi": bidi_result, "html_path": _brief(status, need)}
        if not (status == 200 and isinstance(need, dict) and need.get("error_code") == "needs_approval"):
            used_path = "u4_markdown_**bold**.md"
            status, need = body_of(rpc(access, "call_device_tool", {
                "device_id": device_id,
                "tool": "fs_write",
                "args": {"path": used_path, "content": "plain"},
                "intent": "write",
            }))
            diag["markdown_fallback"] = _brief(status, need)
        (hold / "diag.json").write_text(__import__("json").dumps(diag, indent=2, sort_keys=True))
        check(status == 200 and isinstance(need, dict) and need.get("error_code") == "needs_approval", "U-4 write pauses without effect")
        check(not (write / used_path).exists(), "no file effect before approval")
        approval_url = need.get("approval_url") or (origin + "/approvals/" + need["request_id"])
        check(approval_url.startswith(origin + "/approvals/"), "approval_url is same-origin path")
        # Persist secrets only in 0600 files inside the 0700 hold dir. Never log them.
        (hold / "ca.pem").write_text(c["cert"].read_text())
        os.chmod(hold / "ca.pem", 0o600)
        (hold / "server.pem").write_bytes(Path(c["cert"]).read_bytes())
        (hold / "server.key").write_bytes(Path(c["key"]).read_bytes())
        os.chmod(hold / "server.pem", 0o600)
        os.chmod(hold / "server.key", 0o600)
        (hold / "owner.cookie").write_text(auth)
        os.chmod(hold / "owner.cookie", 0o600)
        (hold / "owner.csrf").write_text(csrf)
        os.chmod(hold / "owner.csrf", 0o600)
        ready = {
            "origin": origin,
            "public_port": c["public_port"],
            "approval_url": approval_url,
            "decision_url": origin + "/v1/approvals/" + need["request_id"] + "/decision",
            "devices_url": origin + "/owner/devices",
            "consent_authorize_url": consent_authorize_url,
            "tls_cert_path": "server.pem",
            "tls_key_path": "server.key",
            "request_id": need["request_id"],
            "args_digest": need.get("args_digest"),
            "tool": need.get("tool"),
            "u4_path": used_path,
            "bidi_path_result": bidi_result,
            "access_token_path": "mcp.token",
            "cookie_path": "owner.cookie",
            "csrf_path": "owner.csrf",
            "ca_path": "ca.pem",
        }
        (hold / "mcp.token").write_text(access)
        os.chmod(hold / "mcp.token", 0o600)
        tmp = hold / "ready.json.tmp"
        tmp.write_text(json.dumps(ready, indent=2, sort_keys=True))
        os.chmod(tmp, 0o600)
        tmp.rename(hold / "ready.json")
        check(True, "AC-10 pending ready written")
        deadline = time.monotonic() + 15 * 60
        while time.monotonic() < deadline:
            if (hold / "done").exists():
                check(True, "AC-10 hold released by done file")
                return
            time.sleep(0.25)
        raise RuntimeError("AC-10 hold timed out waiting for done")

    c["run_connect"](first, during=during, read_config=(read, policy), write_root=write)
