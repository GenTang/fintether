#!/usr/bin/env python3
"""Normal gateway owner-app OAuth/challenge/proof-admission prerequisite ONLY.
No default grant/broker/daemon IPC/browser/Standard acceptance claim. Secrets
stay in process memory/private pipes; test CA is per-client only. Waits actual
120s nonce/code expiry, no debug clock, storage injection or transport flags.
"""
import argparse, contextlib, http.client, json, os, re, secrets, socket, sqlite3
import ssl, subprocess, tempfile, time, urllib.parse
from pathlib import Path

def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0)); return s.getsockname()[1]

def fixture_state(root):
    state=root/"state";authdir=state;authdir.mkdir(parents=True,mode=0o700);state.chmod(0o700)
    return state,authdir

def response_headers(pairs):
    h={k.lower():v for k,v in pairs if k.lower()!="set-cookie"}
    h["set-cookie"]=[v for k,v in pairs if k.lower()=="set-cookie"]
    return h

def scoped_cookie(headers,name):
    return next(v.split(";",1)[0] for v in headers["set-cookie"] if v.startswith(name+"="))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gateway",required=True,type=Path)
    parser.add_argument("--proof-signer",required=True,type=Path)
    parser.add_argument("--evidence",required=True,type=Path)
    args=parser.parse_args(); gateway=args.gateway.resolve(strict=True); signer=args.proof_signer.resolve(strict=True)
    checks=[]; sensitive=[]; pids=[]
    def check(ok,label):
        if not ok: raise RuntimeError("check failed: "+label)
        checks.append(label); print("PASS "+label,flush=True)
    with tempfile.TemporaryDirectory(prefix="aa9-owner-app-") as td:
        root=Path(td); root.chmod(0o700); state,authdir=fixture_state(root)
        cert=root/"cert.pem"; key=root/"key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-subj","/CN=localhost","-addext","subjectAltName=DNS:localhost","-days","1","-keyout",str(key),"-out",str(cert)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);key.chmod(0o600)
        tls=ssl.create_default_context(cafile=str(cert));public,setup=port(),port()
        while public==setup:setup=port()
        origin=f"https://localhost:{public}";setup_origin=f"http://127.0.0.1:{setup}"
        client="https://owner-app.invalid/owner.json";second="https://owner-app.invalid/second.json";redirect="https://owner-app.invalid/callback";mcp="https://owner-app.invalid/mcp.json"
        cfg=authdir/"owner-apps.json";cfg.write_text(json.dumps({"owner_apps":[{"client_id":c,"redirect_uris":[redirect],"mcp_client_ids":[mcp]} for c in (client,second)]}));cfg.chmod(0o600)
        password=secrets.token_urlsafe(32);sensitive.append(password);seed=secrets.token_hex(32);sensitive.append(seed)
        sentinel=root/"unrelated-owned-file";sentinel.write_bytes(b"owner-api-has-no-file-authority\n")
        env={n:os.environ[n] for n in ("PATH","TMPDIR") if n in os.environ}
        command=[str(gateway),"--owner-origin",origin,"--data-dir",str(state),"--http-bind",f"127.0.0.1:{public}","--owner-setup-bind",f"127.0.0.1:{setup}","--tls-cert",str(cert),"--tls-key",str(key)]
        def request(path,method="GET",fields=None,cookie="",body=None,bearer=None,extra=None,local=False):
            conn=http.client.HTTPConnection("127.0.0.1",setup,timeout=10) if local else http.client.HTTPSConnection("localhost",public,context=tls,timeout=10)
            headers={"Connection":"close"}
            if fields is not None:headers.update({"Origin":setup_origin if local else origin,"Content-Type":"application/x-www-form-urlencoded"});body=urllib.parse.urlencode(fields)
            if isinstance(body,dict):headers["Content-Type"]="application/json";body=json.dumps(body)
            if cookie:headers["Cookie"]=cookie
            if bearer:headers["Authorization"]="Bearer "+bearer
            headers.update(extra or {})
            try:
                conn.request(method,path,body=body,headers=headers);r=conn.getresponse();return r.status,response_headers(r.getheaders()),r.read().decode()
            finally:conn.close()
        def hidden(body,name):return re.search(r'name="'+name+r'" value="([a-f0-9]+)"',body).group(1)
        def cookie(headers,name):
            result=scoped_cookie(headers,name);check(result.startswith(name+"="),"expected scoped cookie");sensitive.append(result);sensitive.append(result.split("=",1)[1]);return result
        @contextlib.contextmanager
        def running():
            log=root/f"gateway-{len(pids)}.log"
            with log.open("wb") as output:
                p=subprocess.Popen(command,env=env,stdout=output,stderr=output);pids.append(p.pid);args.evidence.write_text(json.dumps({"running":True,"pids_recorded":pids}));args.evidence.chmod(0o600)
                try:
                    deadline=time.monotonic()+10
                    while True:
                        if p.poll() is not None:raise RuntimeError("owned gateway startup failed; private fixture log retained only until cleanup")
                        try:request("/setup",local=True);break
                        except (OSError,http.client.HTTPException):
                            if time.monotonic()>=deadline:raise RuntimeError("owned gateway startup timeout") from None
                            time.sleep(.02)
                    yield
                finally:
                    if p.poll() is None:p.terminate()
                    try:p.wait(timeout=5)
                    except subprocess.TimeoutExpired:p.kill();p.wait(timeout=5)
                    check(p.poll() is not None,"exact owned gateway PID reaped")
        def login():
            _,h,b=request("/owner/login");pre=cookie(h,"__Host-ft_login")
            s,h,_=request("/owner/login","POST",fields={"csrf":hidden(b,"csrf"),"password":password},cookie=pre);check(s==303,"fresh native local-owner sign-in");a=cookie(h,"__Host-ft_owner");principal=json.loads(request("/owner/session",cookie=a)[2])["principal"];return a,principal
        def start_auth(auth,c=client,**overrides):
            import base64,hashlib
            f={"response_type":"code","client_id":c,"redirect_uri":redirect,"resource":origin+"/v1","scope":"owner.enroll owner.grants","code_challenge":base64.urlsafe_b64encode(hashlib.sha256(b"x"*43).digest()).decode().rstrip("="),"code_challenge_method":"S256","state":"native-owner-state-123456"};f.update(overrides)
            return request("/oauth/authorize?"+urllib.parse.urlencode(f),cookie=auth)
        def issue_code(auth,c=client,decision="approve"):
            s,_,b=start_auth(auth,c);check(s==200 and "owner.enroll" in b,"allowlisted privileged owner consent without MCP picker")
            rid=hidden(b,"request_id");csrf=hidden(b,"csrf")
            check(request("/oauth/owner-consent","POST",fields={"request_id":rid,"csrf":"wrong","decision":"approve"},cookie=auth)[0]==403,"owner consent CSRF enforced")
            s,h,_=request("/oauth/owner-consent","POST",fields={"request_id":rid,"csrf":csrf,"decision":decision},cookie=auth);check(s==303,"explicit owner consent decision")
            f=dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(h["location"]).query));check(f.get("iss")==origin and f.get("state")=="native-owner-state-123456","issuer and state redirect binding")
            check(request("/oauth/owner-consent","POST",fields={"request_id":rid,"csrf":csrf,"decision":decision},cookie=auth)[0]==400,"owner consent request single use")
            if "code" in f:sensitive.append(f["code"])
            return f
        def exchange(code,c=client,resource=None,verifier="x"*43):return request("/oauth/token","POST",fields={"grant_type":"authorization_code","client_id":c,"redirect_uri":redirect,"resource":resource or origin+"/v1","code":code,"code_verifier":verifier})
        def access(auth,c=client):
            f=issue_code(auth,c);s,_,b=exchange(f["code"],c);check(s==200,"normal issuer owner-code S256 exchange");t=json.loads(b);check(t["resource"]==origin+"/v1" and t["scope"]=="owner.enroll owner.grants" and "refresh_token" not in t,"owner-only audience scope no MCP or refresh credential");sensitive.append(t["access_token"]);check(exchange(f["code"],c)[0]==400,"authorization code replay refused");return t["access_token"]
        def nonce(token):
            s,_,b=request("/v1/devices/challenge","POST",body={},bearer=token);check(s==200,"native owner bearer obtains nonce");n=json.loads(b);check(n["expires_in"]==120,"nonce lifetime exactly120 seconds");sensitive.append(n["nonce"]);return n["nonce"]
        def proof(n,principal,alter=None,body_alter=None):
            binding={"nonce":n,**{k:principal[k] for k in ("tenant_id","issuer","subject")},"mcp_client_id":mcp,"grant_mode":"current_device_default"};binding.update(alter or {})
            payload={"purpose":"bootstrap","gateway_origin":origin,"public_key_hex":"","binding":binding,"iat":int(time.time()*1000)}
            out=subprocess.run([str(signer)],input=json.dumps({"seed_hex":seed,"payload":payload}),text=True,capture_output=True,check=True,env=env)
            r=json.loads(out.stdout);sensitive.append(r["device_key_proof"])
            r.update({"platform":"server","display_name":"owned native reference signer","mcp_client_id":mcp,"scope":["fs_read"],"grant_mode":"current_device_default"});r.update(body_alter or {});return r
        with running():
            _,_,b=request("/setup",local=True);check(request("/setup","POST",fields={"challenge":hidden(b,"challenge"),"csrf":hidden(b,"csrf"),"password":password,"confirm":password},local=True)[0]==201,"fresh private gateway provisioned")
            auth,principal=login();token=access(auth)
            check(start_auth(auth,"https://unknown.invalid/owner.json")[0]==401,"unknown owner-app denied without CIMD substitution")
            check(start_auth(auth,scope="fintether.device")[0]==400,"MCP scope cannot request owner authority")
            check(start_auth(auth,code_challenge_method="plain")[0]==400,"PKCE plain downgrade refused")
            check("code" not in issue_code(auth,decision="deny"),"denied owner consent mints no code")
            for label,kwargs in [("wrong client",{"c":mcp}),("wrong audience",{"resource":origin+"/mcp"}),("wrong PKCE",{"verifier":"z"*43})]:
                f=issue_code(auth);check(exchange(f["code"],**kwargs)[0]==400,label+" exchange refused")
            check(request("/mcp","POST",body={},bearer=token)[0]==401,"real owner bearer never authorizes MCP")
            check(request("/owner/session",bearer=token)[0]==401,"owner bearer never substitutes browser session")
            check(request("/v1/devices/challenge","POST",body={},cookie=auth)[0]==401,"cookie-only challenge refused")
            check(request("/v1/devices/challenge","POST",body={},bearer="agent-fixture")[0]==401,"unissued agent-shaped bearer refused")
            check(request("/v1/devices/challenge","POST",body={},bearer=token,cookie=auth)[0]==401,"mixed cookie and bearer refused")
            check(request("/v1/devices/challenge","POST",body={"principal":principal},bearer=token)[0]==400,"caller Principal assertion refused")
            check(request("/v1/devices/challenge","POST",body={},bearer=token,extra={"Origin":"https://wrong.invalid"})[0]==403,"wrong Origin remains denied")
            n=nonce(token);body=proof(n,principal);s,_,b=request("/v1/integrations/bootstrap","POST",body=body,bearer=token)
            check(s==403 and "grant_id" not in b,"correct signed but unenrolled key cannot create default")
            check(request("/v1/integrations/bootstrap","POST",body=body,bearer=token)[0]==401,"signed proof nonce replay refused")
            for label,alter in [("wrong owner",{"subject":"other-owner"}),("wrong issuer",{"issuer":"https://other.invalid"}),("extra binding",{"extra":"ambiguous"}),("wrong signed client",{"mcp_client_id":"https://other.invalid/mcp.json"})]:
                n=nonce(token);check(request("/v1/integrations/bootstrap","POST",body=proof(n,principal,alter),bearer=token)[0]==401,label+" proof refused")
            n=nonce(token);check(request("/v1/integrations/bootstrap","POST",body=proof(n,principal,body_alter={"mcp_client_id":"https://unassociated.invalid/mcp.json"}),bearer=token)[0]==401,"non-associated MCP client refused")
            other=access(auth,second);n=nonce(token);body=proof(n,principal)
            check(request("/v1/integrations/bootstrap","POST",body=body,bearer=other)[0]==401,"other allowlisted owner-app cannot consume original nonce")
            check(request("/v1/integrations/bootstrap","POST",body=body,bearer=token)[0]==403,"wrong-app attempt did not consume rightful nonce before enrolled-key denial")
            expiring=issue_code(auth)["code"];old_nonce=nonce(token);start=time.monotonic()
            print("WAIT actual normal-binary120s nonce/code expiry",flush=True)
            time.sleep(max(0,121.1-(time.monotonic()-start)))
            check(exchange(expiring)[0]==400,"actual code expiry refused without debug clock")
            check(request("/v1/devices/challenge","POST",body={},bearer=token)[0]==200,"owner bearer still live when old nonce expires")
            check(request("/v1/integrations/bootstrap","POST",body=proof(old_nonce,principal),bearer=token)[0]==401,"actual nonce expiry refused with fresh signature and live token")
            _,_,b=request("/owner",cookie=auth);check(request("/owner/logout","POST",fields={"csrf":hidden(b,"csrf")},cookie=auth)[0]==303,"owner logout")
            check(request("/v1/devices/challenge","POST",body={},bearer=token)[0]==401,"logout immediately removes owner API authority")
            auth,principal=login();survivor=access(auth);survivor_nonce=nonce(survivor)
        with running():
            check(request("/v1/devices/challenge","POST",body={},bearer=survivor)[0]==401,"normal process restart never resurrects owner access")
            check(request("/owner/session",cookie=auth)[0]==401,"normal restart invalidates owner session")
            new_auth,_=login();new_token=access(new_auth);check(request("/v1/integrations/bootstrap","POST",body=proof(survivor_nonce,principal),bearer=new_token)[0]==401,"restart never reconstructs lost challenge")
        cfg.rename(authdir/"owner-apps.saved")
        with running():
            auth,_=login();check(start_auth(auth)[0]==401,"missing explicit allowlist defaults disabled after restart")
        db=sqlite3.connect(authdir/"owner.sqlite3");counts={t:db.execute("SELECT count(*) FROM "+t).fetchone()[0] for t in ("agent_grants","pairing_devices")};db.close();check(all(v==0 for v in counts.values()),"independent SQL no device or grant creation")
        check(sentinel.read_bytes()==b"owner-api-has-no-file-authority\n","independent owned file unchanged (no daemon execution claim)")
        audit=(authdir/"owner-audit.jsonl").read_text();logs="\n".join(p.read_text() for p in root.glob("gateway-*.log"))
        check(all(secret not in audit+logs for secret in sensitive),"audit/server logs contain no collected credentials nonce proof or seed")
        check('owner_bootstrap_proof' in audit and 'verified' in audit,"independent proof-admission audit evidence")
        for pid in pids:
            try:os.kill(pid,0)
            except ProcessLookupError:continue
            raise RuntimeError("owned PID still exists")
        check(True,"all recorded exact owned PIDs absent")
        result={"kind":"DEFAULT gateway/native HTTP; fixture signer NOT daemon IPC; no successful default bootstrap","checks":len(checks),"labels":checks,"pids_reaped":pids,"sql_counts":counts,"owner_api_access_expiry":"unit fake-clock only; native covers120s code and nonce expiry","daemon_or_grant_execution":False,"resources":"3private native gateway processes only; temporary root removed; no browser/OrbStack/trust install"}
        args.evidence.write_text(json.dumps(result,indent=2)+"\n");args.evidence.chmod(0o600)
    print(f"PASS native owner-app prerequisite: {len(checks)} checks; default/broker/IPC/Standard NOT accepted",flush=True)
if __name__=="__main__":main()
