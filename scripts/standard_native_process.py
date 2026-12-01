"""Secret-safe scoped native fixture diagnostics; never changes production guards."""
import re,subprocess

def recovery_directory(root):
    # The parent is an owned unique TemporaryDirectory; do not exceed Darwin sun_path.
    return root/'new'

def failure_record(child, stdout=b'', secrets=()):
    observed=child.poll();forced=observed is None
    if forced:child.kill()
    timed_out=False
    try:out,err=child.communicate(timeout=5)
    except subprocess.TimeoutExpired as exc:
        timed_out=True;out=exc.output;err=exc.stderr
        for pipe in (child.stdout,child.stderr):
            if pipe:pipe.close()
        child.wait(timeout=5)
    def safe(value):
        text=value.decode(errors='replace') if isinstance(value,(bytes,bytearray)) else (value or '')
        for secret in sorted((str(x) for x in secrets if x),key=len,reverse=True):text=text.replace(secret,'[REDACTED]')
        text=re.sub(r'[A-Za-z0-9_-]{24,}|\b[A-Z0-9]{4}(?:-[A-Z0-9]{4}){3}\b','[REDACTED]',text)
        return text if len(text)<=65536 else text[:32768]+'[TRUNCATED]'+text[-32768:]
    before=bytes(stdout) if isinstance(stdout,bytearray) else stdout
    return {'pid':child.pid,'observed_returncode':observed,'returncode':child.returncode,'forced_cleanup':forced,'pipe_drain_timeout':timed_out,'stdout':safe((before or b'')+(out or b'')),'stderr':safe(err)}


def proof_exchange(endpoint,payload):
    import socket,json
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as sock:
        sock.settimeout(5);sock.connect(str(endpoint));sock.sendall(json.dumps(payload).encode());sock.shutdown(socket.SHUT_WR);raw=b''
        while True:
            chunk=sock.recv(4096)
            if not chunk:break
            raw+=chunk
            if len(raw)>8192:raise RuntimeError('oversized proof response')
    return json.loads(raw)
