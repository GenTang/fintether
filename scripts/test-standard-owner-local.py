#!/usr/bin/env python3
"""Real-binary owner-only Mac smoke; NOT an MCP/client/Standard acceptance test.
Uses only ephemeral loopback listeners and a temporary test CA/data directory.
Passwords/cookies/keys are never printed or passed on argv. No Docker needed.
"""
import argparse
import contextlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import subprocess
import tempfile
import time
import urllib.parse
import uuid


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gateway", required=True, type=Path)
    parser.add_argument("--orbstack-probe", action="store_true", help="run isolated cached Python TLS role-negative client in OrbStack")
    args = parser.parse_args()
    gateway = args.gateway.resolve(strict=True)
    checks = 0
    def check(condition, label):
        nonlocal checks
        if not condition:
            raise RuntimeError("check failed: " + label)
        checks += 1

    with tempfile.TemporaryDirectory(prefix="aa9-owner-smoke-") as temp:
        root = Path(temp)
        cert, key = root / "cert.pem", root / "key.pem"
        # OpenSSL creates only this temporary fixture; never changes trust store.
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                        "-days", "1", "-keyout", str(key), "-out", str(cert)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        key.chmod(0o600)
        tls = ssl.create_default_context(cafile=str(cert))
        public_port, setup_port = port(), port()
        while public_port == setup_port:
            setup_port = port()
        public_origin = f"https://localhost:{public_port}"
        setup_origin = f"http://127.0.0.1:{setup_port}"
        password = secrets.token_urlsafe(32)
        command = [str(gateway), "--owner-origin", public_origin, "--data-dir", str(root / "state"),
                   "--http-bind", f"127.0.0.1:{public_port}", "--owner-setup-bind", f"127.0.0.1:{setup_port}",
                   "--tls-cert", str(cert), "--tls-key", str(key)]
        # An allowlist avoids inheriting legacy auth/proxy settings or account secrets.
        env = {name: os.environ[name] for name in ("PATH", "TMPDIR") if name in os.environ}
        def request(path, method="GET", fields=None, cookie="", setup=False, extra=None):
            origin = setup_origin if setup else public_origin
            connection = (http.client.HTTPConnection("127.0.0.1", setup_port, timeout=10) if setup else
                          http.client.HTTPSConnection("localhost", public_port, context=tls, timeout=10))
            headers = {"Connection": "close"}
            if fields is not None:
                headers.update({"Origin": origin, "Content-Type": "application/x-www-form-urlencoded"})
            if cookie:
                headers["Cookie"] = cookie
            headers.update(extra or {})
            try:
                connection.request(method, path, body=urllib.parse.urlencode(fields) if fields is not None else None, headers=headers)
                result = connection.getresponse()
                return result.status, result.getheaders(), result.read().decode("utf-8")
            finally:
                connection.close()
        def hidden(body, name):
            return re.search(r'name="' + name + r'" value="([a-f0-9]+)"', body).group(1)
        def cookie(headers, name):
            return next(value.split(";", 1)[0] for key, value in headers
                        if key.lower() == "set-cookie" and value.startswith(name + "="))
        @contextlib.contextmanager
        def running():
            process = subprocess.Popen(command, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            try:
                deadline = time.monotonic() + 10
                while True:
                    if process.poll() is not None:
                        raise RuntimeError("isolated gateway exited during startup: " + process.stderr.read(2048).decode("utf-8", errors="replace"))
                    try:
                        request("/setup", setup=True)
                        break
                    except (OSError, http.client.HTTPException):
                        if time.monotonic() >= deadline:
                            raise RuntimeError("isolated gateway startup timeout") from None
                        # Bounded startup backoff, not a long-running job polling loop.
                        time.sleep(0.02)
                yield
            finally:
                if process.poll() is None:
                    process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
        with running():
            check(request("/owner")[0] == 503, "unprovisioned public owner denied")
            check(request("/setup")[0] == 404, "setup absent from TLS listener")
            check(request("/setup", setup=True, extra={"Host": "evil.example"})[0] == 403, "host defense")
            _, _, body = request("/setup", setup=True)
            result = request("/setup", "POST", {"challenge": hidden(body, "challenge"), "csrf": hidden(body, "csrf"),
                             "password": password, "confirm": password}, setup=True)
            check(result[0] == 201, "provision")
            check(not any(k.lower() == "set-cookie" for k, _ in result[1]), "no plaintext setup cookie")
            check(request("/setup", setup=True)[0] == 410, "second setup closed")
            _, headers, body = request("/owner/login")
            pre = cookie(headers, "__Host-ft_login")
            result = request("/owner/login", "POST", {"csrf": hidden(body, "csrf"), "password": password}, pre)
            check(result[0] == 303, "TLS login")
            auth = cookie(result[1], "__Host-ft_owner")
            check(all(flag in next(v for k,v in result[1] if k.lower()=="set-cookie" and v.startswith("__Host-ft_owner="))
                      for flag in ("Secure", "HttpOnly", "SameSite=Strict", "Path=/")), "cookie flags")
            check(json.loads(request("/owner/session", cookie=auth)[2])["fresh"] is True, "fresh server session")
            check(request("/owner/session", extra={"Authorization": "Bearer agent-fixture"})[0] == 401, "agent is not owner")
            _, _, body = request("/owner", cookie=auth)
            csrf = hidden(body, "csrf")
            check(request("/owner/logout", "POST", {"csrf": csrf}, auth, extra={"Origin":"https://evil.example"})[0] == 403, "cross-origin logout denied")
            result = request("/owner/reauth", "POST", {"csrf": csrf, "password": password}, auth)
            check(result[0] == 303, "password reauth")
            renewed = cookie(result[1], "__Host-ft_owner")
            check(request("/owner/session", cookie=auth)[0] == 401, "old session revoked")
            _, _, body = request("/owner", cookie=renewed)
            check(request("/owner/logout", "POST", {"csrf": hidden(body,"csrf")}, renewed)[0] == 303, "logout")
            check(request("/owner/session", cookie=renewed)[0] == 401, "logged-out session denied")
            if args.orbstack_probe:
                resource = "aa9-owner-probe-" + uuid.uuid4().hex[:12]
                docker = ["docker", "--context", "orbstack"]
                subprocess.run(docker + ["network", "create", "--label", "fintether.owner=aa9", resource],
                               check=True, stdout=subprocess.DEVNULL)
                print("OWN_RESOURCE created network " + resource, flush=True)
                code = """import socket, ssl, sys
context=ssl.create_default_context(cafile='/aa9-test-ca.pem')
port=int(sys.argv[1])
for path, expected, bearer in [('/setup',404,False),('/owner/session',401,True),('/mcp',404,False)]:
    with socket.create_connection(('host.docker.internal',port),timeout=10) as raw:
        with context.wrap_socket(raw,server_hostname='localhost') as stream:
            headers=f'GET {path} HTTP/1.1\\r\\nHost: localhost:{port}\\r\\nConnection: close\\r\\n'
            if bearer: headers+='Authorization: Bearer agent-fixture\\r\\n'
            stream.sendall((headers+'\\r\\n').encode())
            first=stream.recv(4096).split(b'\\r\\n',1)[0]
            assert first.split()[1]==str(expected).encode(), 'role/listener negative failed'
print('PASS OrbStack TLS negative-only protocol probe: 3 checks; no MCP product compatibility claim')
"""
                try:
                    subprocess.run(docker + ["run", "--rm", "--pull=never", "--name", resource,
                                   "--network", resource, "--read-only", "--cap-drop=ALL",
                                   "--security-opt", "no-new-privileges", "--pids-limit", "32",
                                   "--memory", "64m", "--cpus", "0.5", "--user", "65534:65534",
                                   "--mount", f"type=bind,source={cert},target=/aa9-test-ca.pem,readonly",
                                   "python:3.12-slim", "python", "-c", code, str(public_port)], check=True)
                finally:
                    subprocess.run(docker + ["network", "rm", resource], check=True, stdout=subprocess.DEVNULL)
                    print("OWN_RESOURCE removed network " + resource, flush=True)

        with running():
            check(request("/setup", setup=True)[0] == 410, "owner survives binary restart")
            check(request("/owner/session", cookie=auth)[0] == 401, "session never resurrected")
        print(f"PASS owner-only real-binary Mac smoke: {checks} checks; protocol/client/bridge acceptance NOT tested")


if __name__ == "__main__":
    main()
