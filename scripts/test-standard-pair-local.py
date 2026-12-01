#!/usr/bin/env python3
"""Own Mac gateway + real daemon + native OAuth reference. No MCP tools/Windows/product-compatibility claim or real credentials."""
import base64, hashlib, queue
import argparse, contextlib, errno, http.client, http.server, json, os, pty, re, secrets, select, signal, socket, sqlite3, ssl, subprocess, tempfile, termios, threading, time, urllib.parse
from pathlib import Path
from standard_native_process import failure_record

def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0)); return sock.getsockname()[1]

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("--gateway",required=True,type=Path);parser.add_argument("--daemon",required=True,type=Path);parser.add_argument("--fault-daemon",type=Path);parser.add_argument("--terminal-recovery-only",action="store_true");parser.add_argument("--reconnect-only",action="store_true");parser.add_argument("--cancel-only",action="store_true");parser.add_argument("--ack-only",action="store_true");parser.add_argument("--idempotency-only",action="store_true");parser.add_argument("--orbstack-journey",action="store_true");parser.add_argument("--owner-recovery-journey",action="store_true");parser.add_argument("--device-lifecycle-journey",action="store_true");parser.add_argument("--default-grant-journey",action="store_true");parser.add_argument("--default-pending-cancel",action="store_true");parser.add_argument("--default-unbound-proof",action="store_true");parser.add_argument("--default-unbound-enroll",action="store_true");parser.add_argument("--default-evidence",type=Path);parser.add_argument("--copy-audit-dir",type=Path,help="copy audit jsonl out before the fixture tempdir is removed");parser.add_argument("--hold-approval-dir",type=Path,help="hold a real pending write approval for AC-10 U-3/U-4; does not decide");parser.add_argument("--default-reenable-ui",action="store_true",help="trusted owner HTML HTTP flow, not browser proof");parser.add_argument("--gateway-key-roster",action="store_true",help="current key discovery only; not rotation/trust reset");parser.add_argument("--gateway-successor-prepare",action="store_true");parser.add_argument("--gateway-manual-rotation",action="store_true");parser.add_argument("--gateway-repeated-rotation",action="store_true");parser.add_argument("--gateway-emergency-revoke",action="store_true");parser.add_argument("--default-emergency-unpair",action="store_true");parser.add_argument("--default-emergency-reenroll",action="store_true");parser.add_argument("--owner-shell-contract",action="store_true");parser.add_argument("--owner-backend-startup",action="store_true");parser.add_argument("--gateway-pending-restart",action="store_true");parser.add_argument("--daemon-kill-replay",action="store_true",help="R-6 daemon SIGKILL while paused + old-decision replay");args=parser.parse_args()
    checks=0
    def check(value,label):
        nonlocal checks
        if not value: raise RuntimeError("check failed: "+label)
        checks+=1
    with tempfile.TemporaryDirectory(prefix="aa9-pair-pty-") as temp:
        root=Path(temp);cert=root/"cert.pem";key=root/"tls.key"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-subj","/CN=localhost","-addext","subjectAltName=DNS:localhost,DNS:host.docker.internal,IP:127.0.0.1","-addext","basicConstraints=critical,CA:FALSE","-days","1","-keyout",str(key),"-out",str(cert)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);key.chmod(0o600)
        tls=ssl.create_default_context(cafile=str(cert));public_port=port();setup_port=port()
        while public_port==setup_port:setup_port=port()
        origin=f"https://localhost:{public_port}";setup=f"http://127.0.0.1:{setup_port}"
        env={k:os.environ[k] for k in ("PATH","TMPDIR") if k in os.environ}
        def request(path,method="GET",fields=None,cookie="",on_setup=False,native=False):
            connection=http.client.HTTPConnection("127.0.0.1",setup_port,timeout=10) if on_setup else http.client.HTTPSConnection("localhost",public_port,context=tls,timeout=10)
            headers={"Connection":"close"}
            if fields is not None:
                headers.update({"Content-Type":"application/x-www-form-urlencoded"})
                if not native:headers["Origin"]=setup if on_setup else origin
            if cookie:headers["Cookie"]=cookie
            try:
                connection.request(method,path,urllib.parse.urlencode(fields) if fields is not None else None,headers);r=connection.getresponse();return r.status,r.getheaders(),r.read().decode()
            finally:connection.close()
        def hidden(body,name):return re.search(r'name="'+name+r'" value="([a-f0-9]+)"',body).group(1)
        def cookie(headers,name):return next(v.split(";",1)[0] for k,v in headers if k.lower()=="set-cookie" and v.startswith(name+"="))
        command=[str(args.gateway.resolve()),"--owner-origin",origin,"--http-bind",f"127.0.0.1:{public_port}","--owner-setup-bind",f"127.0.0.1:{setup_port}","--data-dir",str(root/"gateway-state"),"--tls-cert",str(cert),"--tls-key",str(key)]
        if args.default_grant_journey:
            data=root/"gateway-state";data.mkdir(mode=0o700)
            cfg=data/"owner-apps.json";cfg.write_text(json.dumps({"owner_apps":[{"client_id":"https://default-owner.invalid/app.json","redirect_uris":["https://default-owner.invalid/callback"],"mcp_client_ids":["https://default-owner.invalid/mcp.json"]}]}));cfg.chmod(0o600)
        process=subprocess.Popen(command,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        print("OWN_RESOURCE started aa9 PTY gateway pid="+str(process.pid),flush=True)
        try:
            deadline=time.monotonic()+10
            while True:
                if process.poll() is not None:
                    # No owner/password exists yet: static startup error only.
                    print("GATEWAY_PRESETUP_DIAGNOSTIC "+process.stderr.read().decode(errors="replace"),flush=True)
                    raise RuntimeError("gateway exited during fixture startup")
                try:request("/setup",on_setup=True);break
                except (OSError,http.client.HTTPException):
                    if time.monotonic()>deadline:raise RuntimeError("gateway startup timed out") from None
                    time.sleep(0.02)
            password=secrets.token_urlsafe(32);_,_,page=request("/setup",on_setup=True)
            check(request("/setup","POST",{"challenge":hidden(page,"challenge"),"csrf":hidden(page,"csrf"),"password":password,"confirm":password},on_setup=True)[0]==201,"setup")
            _,headers,page=request("/owner/login");pre=cookie(headers,"__Host-ft_login")
            status,headers,_=request("/owner/login","POST",{"csrf":hidden(page,"csrf"),"password":password},pre);check(status==303,"TLS owner login");auth=cookie(headers,"__Host-ft_owner");_,_,page=request("/owner",cookie=auth);csrf=hidden(page,"csrf")
            def mint():
                status,_,page=request("/v1/enroll/mint","POST",{"csrf":csrf},auth);check(status==200,"fresh owner mint")
                return re.search(r"<strong>([0-9A-Z-]{19})</strong>",page).group(1)
            def devices():return request("/owner/devices",cookie=auth)[2]
            diagnostic_secrets=[password,auth,csrf]
            def run_pair(data,code,answer="yes",interrupt=False,extra_env=None,gateway_origin=None,rotation=None,trusted=True):
                diagnostic_secrets.append(code)
                master,slave=pty.openpty();before=termios.tcgetattr(slave);child=None;output=bytearray();sent=0
                child_env=env|({"FINTETHER_TLS_CA_FILE":str(cert)} if trusted else {})|(extra_env or {})
                try:
                    child=subprocess.Popen([str(args.daemon.resolve()),"pair","--data-dir",str(data)],stdin=slave,stdout=slave,stderr=slave,env=child_env,close_fds=True)
                    if args.default_grant_journey or args.owner_backend_startup or args.gateway_pending_restart: print("OWN_RESOURCE default pairing CLI pid="+str(child.pid),flush=True)
                    deadline=time.monotonic()+20
                    prompts=[b"Gateway address: ",b"Pairing code: ",b"Pair this device? [y/N]: "]
                    values=[(gateway_origin or origin).encode(),code.encode(),answer.encode()]
                    if rotation is not None:
                        prompts.insert(2,b"Rotate revoked device key? [y/N]: ");values.insert(2,rotation.encode())
                    while True:
                        if time.monotonic()>deadline:raise RuntimeError("daemon PTY interaction timeout at prompt "+str(sent))
                        if select.select([master],[],[],0.05)[0]:
                            try:chunk=os.read(master,4096)
                            except OSError as error:
                                if error.errno!=errno.EIO:raise
                                chunk=b""
                            output.extend(chunk)
                        if sent<len(prompts) and prompts[sent] in output:
                            if interrupt and sent==1:
                                check(not(termios.tcgetattr(slave)[3]&termios.ECHO),"code prompt hidden before SIGINT");os.kill(child.pid,signal.SIGINT);sent=99
                            else:os.write(master,values[sent]+b"\n");sent+=1
                        if child.poll() is not None:break
                    check(termios.tcgetattr(slave)==before,"terminal restored after exit")
                    check(code.encode() not in output,"pairing code never echoed")
                    return child.returncode,bytes(output)
                except BaseException:
                    if child:print("NATIVE_PAIR_FAILURE "+json.dumps(failure_record(child,output,diagnostic_secrets)),flush=True)
                    raise
                finally:
                    if child and child.poll() is None:child.kill();child.wait(timeout=5)
                    if child and (args.default_grant_journey or args.gateway_key_roster or args.gateway_successor_prepare or args.gateway_manual_rotation or args.gateway_repeated_rotation or args.gateway_emergency_revoke or args.owner_backend_startup or args.gateway_pending_restart): print("OWN_RESOURCE stopped default pairing CLI pid="+str(child.pid),flush=True)
                    os.close(master);os.close(slave)
            active_daemon={}
            def run_connect(data,heartbeat=False,during=None,read_config=None,write_root=None,control=None,expect_kill=False):
                extra=[] if read_config is None else ["--read-root",str(read_config[0]),"--policy-file",str(read_config[1])]
                if write_root is not None:extra += ["--write-root",str(write_root)]
                binary=args.daemon
                if control is not None:
                    binary=args.fault_daemon;extra += ["--test-execution-control-fd",str(control.fileno())]
                child=subprocess.Popen([str(binary.resolve()),"connect","--data-dir",str(data)]+extra,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env|{"FINTETHER_TLS_CA_FILE":str(cert)},pass_fds=(() if control is None else (control.fileno(),)))
                active_daemon["child"]=child
                print("OWN_RESOURCE started aa9 owner-WSS daemon pid="+str(child.pid),flush=True)
                output=bytearray();target=b"Owner-authenticated heartbeat verified" if heartbeat else b"Owner-authenticated WSS connected";deadline=time.monotonic()+(30 if heartbeat else 12)
                try:
                    while target not in output and time.monotonic()<deadline:
                        if select.select([child.stdout],[],[],0.1)[0]:output.extend(os.read(child.stdout.fileno(),4096))
                        if child.poll() is not None:break
                    check(target in output,"actual daemon pinned signed WSS"+(" heartbeat" if heartbeat else " connected"))
                    if during:during()
                    if expect_kill:check(child.poll()==-signal.SIGKILL,"actual owned daemon terminated by SIGKILL at owned fixture barrier")
                    else:child.send_signal(signal.SIGINT);child.wait(timeout=5);check(child.returncode==0,"own daemon graceful signal exit")
                except BaseException:
                    print("NATIVE_CONNECT_FAILURE "+json.dumps(failure_record(child,output,diagnostic_secrets)),flush=True)
                    raise
                finally:
                    if child.poll() is None:child.kill();child.wait(timeout=5)
                    child.stdout.close();child.stderr.close();print("OWN_RESOURCE stopped aa9 owner-WSS daemon pid="+str(child.pid),flush=True)
            def refuse_connect(data,trusted=True):
                result=subprocess.run([str(args.daemon.resolve()),"connect","--data-dir",str(data)],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15,env=env|({"FINTETHER_TLS_CA_FILE":str(cert)} if trusted else {}))
                check(result.returncode!=0 and b"Owner-authenticated WSS connected" not in result.stdout,"actual daemon refuses hostile or untrusted connection")
            first=root/"device-first";code=mint();status,output=run_pair(first,code)
            if status!=0:
                labels=[label for label in ("HTTPS pairing request failed","HTTPS client unavailable","pairing code invalid, expired, consumed or refused","confirmed pairing identity or pin mismatch","invalid pending pairing reply","private device identity storage unavailable","already paired","CryptoProvider") if label.encode() in output]
                print("PAIR_DIAGNOSTIC exit="+str(status)+" static_classes="+','.join(labels),flush=True)
            check(status==0,"real daemon pair success");check(b"Paired. Ready" in output,"does not falsely claim connected")
            state=json.loads((first/"pairing.json").read_text());check((first/"pairing.json").stat().st_mode&0o777==0o600,"private atomic pin file");check((first/"device.key").stat().st_mode&0o777==0o600,"private device key")
            check(state["gateway_origin"]==origin and state["owner"]["tenant_id"]=="default","bound origin and principal");check(len(state["gateway_public_key"])==64 and len(state["device_token"])==64,"actual gateway pin and lookup handle")
            check(state["device_id"] in devices(),"actual gateway paired record")
            if args.owner_backend_startup:
                from standard_owner_backend_startup import run
                run(locals())
                print(f"PASS original US-AC-2 owner backend STARTUP FLOOR: {checks} labelled checks; builtin only, NO optional backend execution/browser/fullStandard claim",flush=True);return
            if args.gateway_emergency_revoke:
                from standard_gateway_emergency_revoke import run
                run(locals())
                print(f"PASS normal emergency signing revocation seam: {checks} labelled checks; NO trust reset/re-enrollment/token cancellation/fullStandard claim",flush=True);return
            if args.gateway_successor_prepare or args.gateway_manual_rotation or args.gateway_repeated_rotation:
                from standard_gateway_successor_prepare import run
                run(locals())
                print((f"PASS normal repeated manual gateway rotation: {checks} labelled checks; TWO learned activation cycles/restarts; finite old deadlines, original trust history; NO elapsed expiry/browser/fullStandard claim" if args.gateway_repeated_rotation else f"PASS normal manual gateway activation: {checks} labelled checks; new current signer/restart and finite retired old metadata; NO elapsed expiry/subsequent rotation/browser/fullStandard claim" if args.gateway_manual_rotation else f"PASS normal owner-confirmed successor preparation: {checks} labelled checks; current key remains active; NO activation/retirement/full rotation/browser claim"),flush=True);return
            if args.gateway_key_roster:
                from standard_gateway_key_roster import run
                run(locals())
                print(f"PASS normal current gateway key roster discovery: {checks} labelled checks; no overlap/rotation/trust-reset/browser claim",flush=True);return
            if args.default_grant_journey:
                from standard_default_grants import run
                run(locals())
                scope="stage5 TEST-ONLY owner-shell contract/runtime proxy; NOT OS caller/secure-store/product integration" if args.owner_shell_contract else "independent authority/local re-enrollment/new production IPC/default broker read+approved write/restart; no browser or production broker storage" if args.default_emergency_reenroll else "emergency revoked-key independent owner UI unpair; real approved baseline ledger + actual cancelled pause; NO new trust/re-enrollment/post-reset write" if args.default_emergency_unpair else "actual UNBOUND direct enrollment/TLS pin adoption/default broker read+approved write" if args.default_unbound_enroll else ("UNBOUND proof prerequisite only; no enrollment/pin adoption" if args.default_unbound_proof else ("pending narrow/disable cancellation; zero effects" if args.default_pending_cancel else "actual OAuth/read/approved-write"))
                print(f"PASS server default grants through actual paired/connected daemon Bootstrap IPC: {checks} labelled checks; reference broker {scope}, no FinDesk/fullStandard claim",flush=True);return
            if args.device_lifecycle_journey:
                from standard_device_lifecycle import run
                run(locals())
                print(f"PASS DEFAULT owner device unpair/revoke/key rotation: {checks} labelled checks; no default-bootstrap/key-roster/browser acceptance claim",flush=True);return
            if args.owner_recovery_journey:
                from standard_owner_recovery import run
                run(locals())
                print(f"PASS normal-binary offline owner recovery: {checks} labelled checks; fixture credentials only; no fullStandard claim",flush=True);return
            if args.orbstack_journey:
                from standard_orbstack_journey import run
                run(locals())
                print(f"PASS composed OrbStack preregistered OAuth/MCP + normal native daemon: {checks} labelled checks; production private CIMD REFUSED, public CIMD/browser NOT proven",flush=True);return
            if args.hold_approval_dir:
                from standard_ac10_pending import run
                run(locals())
                print(f"PASS AC-10 pending hold released: {checks} labelled checks; no auto-decision by this fixture",flush=True);return
            if args.daemon_kill_replay or args.terminal_recovery_only or args.reconnect_only or args.cancel_only or args.ack_only or args.idempotency_only or args.gateway_pending_restart:
                from standard_result_recovery import run
                run(locals())
                if args.daemon_kill_replay:
                    print(f"PASS original R6 native L2: {checks} labelled checks; DEFAULT daemon SIGKILL while paused/restart/old-decision replay; NOT50iterations/fullOSmatrix/fullStandard",flush=True);return
                if args.gateway_pending_restart:
                    print(f"PASS original R7 native Mac L2: {checks} labelled checks; five real pauses/SIGKILL/decisions plus actual ten-minute signed expiry; NOT50iterations/fullOSmatrix/browser/fullStandard",flush=True);return
                mode="ALL DEFAULT binaries; offline owner window OS SIGSTOP/CONT only" if args.reconnect_only or args.cancel_only or args.ack_only or args.idempotency_only else "initial DEBUG-held daemon/restarts DEFAULT"
                print(f"PASS focused native {'request idempotency' if args.idempotency_only else 'terminal ACK fairness/confirmation' if args.ack_only else 'pending cancellation' if args.cancel_only else 'automatic reconnect' if args.reconnect_only else 'terminal recovery'}: {checks} labelled checks; real DEFAULT gateway process restarts; {mode}; no fullStandard claim",flush=True);return
            status,headers,grant_page=request("/owner/grants",cookie=auth)
            check(status==200,"protected owner grant-management page exists")
            check("Unverified" in grant_page and "not identity guarantees" in grant_page and "a grant is not a credential" in grant_page and "separate MCP authorization" in grant_page,"grant intent not credential or verified-client claim")
            client_id="https://client.example/metadata.json"
            status,_,created=request("/v1/grants","POST",{"csrf":csrf,"client_id":client_id,"device_id":state["device_id"],"scope":"fs_read fs_list"},auth)
            check(status==201,"fresh owner explicitly creates device/client grant")
            grant=json.loads(created);grant_id=grant["grant_id"]
            check(grant["device_ids"]==[state["device_id"]] and grant["scope"]==["fs_list","fs_read"] and grant["client_id"]==client_id and grant["grant_kind"]=="explicit","exact stored device/client/scope intent")
            check(not any(k in grant for k in ("access_token","refresh_token","device_token")),"grant is not a credential")
            check(request("/v1/grants")[0]==401,"anonymous cannot inspect grants")
            check(request("/v1/grants","POST",{"csrf":"wrong","client_id":client_id,"device_id":state["device_id"],"scope":"fs_read"},auth)[0]==403,"grant creation CSRF required")
            check(request("/v1/grants","POST",{"csrf":csrf,"client_id":client_id,"device_id":"unpaired-device","scope":"fs_read"},auth)[0]==403,"unpaired device cannot be granted")
            check(request("/v1/grants","POST",{"csrf":csrf,"client_id":client_id,"device_id":state["device_id"],"scope":"*"},auth)[0]==400,"unverified client cannot obtain wildcard scope")
            pin_before=(first/"pairing.json").read_bytes();key_before=(first/"device.key").read_bytes()
            def lease(data):
                with sqlite3.connect(root/"gateway-state"/"owner.sqlite3") as db:
                    check(db.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='pairing_token_leases'").fetchone()[0]==1,"durable opaque credential expiry present")
                    return db.execute("SELECT expires FROM pairing_token_leases WHERE device_id=?",(data["device_id"],)).fetchone()[0]
            initial_expiry=lease(state)
            check(abs(initial_expiry-int(time.time()*1000)-3600000)<15000,"initial lookup handle TTL one hour")
            with sqlite3.connect(root/"gateway-state"/"owner.sqlite3") as db:db.execute("UPDATE pairing_token_leases SET expires=0 WHERE device_id=?",(state["device_id"],))
            run_connect(first,heartbeat=True)
            check(lease(state)>int(time.time()*1000),"expired lookup handle refreshed only by actual daemon fresh key proof")
            run_connect(first)
            check((first/"pairing.json").read_bytes()==pin_before and (first/"device.key").read_bytes()==key_before,"WSS never rewrites owner/key pins")
            check((first/"connection.count").stat().st_mode&0o777==0o600,"private monotonic local connection counter")
            with sqlite3.connect(root/"gateway-state"/"owner.sqlite3") as db:
                check(db.execute("SELECT connection_count FROM pairing_devices WHERE device_id=?",(state["device_id"],)).fetchone()[0]==2,"actual daemon reconnect count durably authenticated")

            # Version admission is before proof/rate/code/pending mutation. These
            # requests use only an intentionally invalid fixture proof, no code.
            for declared in (None,"0.0.9","99.0.0"):
                body={"one_time_code":"0000-0000-0000-0000","public_key_hex":state["device_public_key"],"platform":"desktop","device_key_proof":"invalid-fixture-proof"}
                if declared is not None:body["daemon"]={"daemon_security_version":declared,"daemon_build_id":"fixture-not-attestation","capabilities":[]}
                connection=http.client.HTTPSConnection("localhost",public_port,context=tls,timeout=10)
                try:
                    connection.request("POST","/v1/enroll",json.dumps(body),{"Content-Type":"application/json","Connection":"close"});r=connection.getresponse();payload=r.read()
                    check(r.status==426 and b"upgrade_required" in payload,"real TLS version admission rejects unsupported/unversioned before proof")
                finally:connection.close()

            for mode in ("owner","gateway-key","device-key"):
                data=root/("bad-pin-"+mode);data.mkdir(mode=0o700);record=json.loads((first/"pairing.json").read_text());raw=(first/"device.key").read_bytes()
                if mode=="owner":record["owner"]["subject"]+="-not-the-owner"
                if mode=="gateway-key":record["gateway_public_key"]=record["device_public_key"]
                if mode=="device-key":raw=os.urandom(32)
                (data/"device.key").write_bytes(raw);(data/"device.key").chmod(0o600);(data/"pairing.json").write_text(json.dumps(record));(data/"pairing.json").chmod(0o600)
                prior=(data/"pairing.json").read_bytes();refuse_connect(data);check((data/"pairing.json").read_bytes()==prior and (data/"device.key").read_bytes()==raw,"rejected peer/state cannot repair or overwrite identity")
            refuse_connect(first,trusted=False)
            with sqlite3.connect(root/"gateway-state"/"owner.sqlite3") as db:check(db.execute("SELECT connection_count FROM pairing_devices WHERE device_id=?",(state["device_id"],)).fetchone()[0]==2,"bad contexts never authenticate or update server counter")
            before=(first/"pairing.json").read_bytes();raw_key=(first/"device.key").read_bytes()
            status,_=run_pair(first,"0000-0000-0000-0000");check(status!=0,"refuse silent confirmed-state overwrite");check((first/"pairing.json").read_bytes()==before and (first/"device.key").read_bytes()==raw_key,"prior identity untouched")
            second=root/"device-cancel";code=mint();status,_=run_pair(second,code,answer="n");check(status!=0 and not(second/"pairing.json").exists(),"decline leaves no owner pin")
            cancelled=second/"device.key";check(cancelled.exists(),"decline may retain only private unbound device key")
            interrupted=root/"device-interrupt";status,_=run_pair(interrupted,"0000-0000-0000-0000",interrupt=True);check(status!=0 and not interrupted.exists(),"SIGINT before secret completes leaves no identity")
            for label,argv,extras in [("nonTTY",[],{}),("code-env",[],{"FINTETHER_PAIRING_CODE":""}),("secret-positional",["fixture-positional-never-a-real-code"],{}),("code-flag",["--code","fixture-positional-never-a-real-code"],{})]:
                path=root/("refused-"+label);result=subprocess.run([str(args.daemon.resolve()),"pair","--data-dir",str(path)]+argv,input=b"",stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env|extras,timeout=10)
                check(result.returncode!=0 and not path.exists(),label+" refused before unsafe mutation");check(b"fixture-positional-never-a-real-code" not in result.stdout+result.stderr,label+" generic rejection does not echo input")
            bad=root/"device-http";status,_=run_pair(bad,"0000-0000-0000-0000",gateway_origin="http://localhost");check(status!=0 and not bad.exists(),"plaintext gateway rejected before identity")
            check(devices().count("<li>Paired:")==1,"decline never activates second device")
            bad_code=root/"device-invalid-code";status,_=run_pair(bad_code,"bad-input");check(status!=0 and not bad_code.exists(),"invalid code rejected before identity")
            no_trust=root/"device-untrusted";status,_=run_pair(no_trust,"0000-0000-0000-0000",trusted=False);check(status!=0 and not(no_trust/"pairing.json").exists(),"untrusted TLS cannot publish pins")
            for flag in ("FINTETHER_ALLOW_INSECURE_PLAINTEXT","FINTETHER_ALLOW_UNPINNED_GATEWAY"):
                refused=root/("refused-"+flag);status,_=run_pair(refused,"0000-0000-0000-0000",extra_env={flag:""});check(status!=0 and not refused.exists(),"escape flag presence refused before identity")
            # Seed only THIS temporary fixture's revoked-key state. This is NOT
            # public revoke-API or owner repair acceptance; those are separate work.
            with sqlite3.connect(root/"gateway-state"/"owner.sqlite3") as db:
                db.execute("INSERT INTO pairing_revoked(public_key,revoked) VALUES(?,?)",(state["device_public_key"],int(time.time()*1000)))
                db.execute("DELETE FROM pairing_devices WHERE public_key=?",(state["device_public_key"],))
            rotate=root/"device-rotate";rotate.mkdir(mode=0o700);(rotate/"device.key").write_bytes(raw_key);(rotate/"device.key").chmod(0o600)
            code=mint();status,_=run_pair(rotate,code,rotation="n");check(status!=0 and (rotate/"device.key").read_bytes()==raw_key and not(rotate/"pairing.json").exists(),"decline revoked-key rotation preserves identity")
            status,_=run_pair(rotate,code,rotation="yes");check(status==0,"separate revoked-key confirmation then owner confirmation succeeds")
            rotated=json.loads((rotate/"pairing.json").read_text());backups=list(rotate.glob("device.key.revoked-*"))
            check(len(backups)==1 and backups[0].read_bytes()==raw_key and backups[0].stat().st_mode&0o777==0o600,"revoked raw key preserved privately")
            check((rotate/"device.key").read_bytes()!=raw_key and rotated["device_public_key"]!=state["device_public_key"] and rotated["device_id"] in devices(),"new confirmed key bound on actual gateway")
            # Hostile HTTPS peer fixtures test transport refusal, not product compatibility.
            @contextlib.contextmanager
            def hostile(mode):
                hits=[]
                class Handler(http.server.BaseHTTPRequestHandler):
                    def log_message(self,*args):pass
                    def do_POST(self):
                        hits.append(self.path);self.rfile.read(int(self.headers.get("Content-Length","0")))
                        body=b"x"*8193 if mode=="large" else b"{}"
                        self.send_response(302 if mode=="redirect" else 200)
                        if mode=="redirect":self.send_header("Location","/must-not-follow")
                        self.send_header("Content-Length",str(len(body)));self.end_headers()
                        try:self.wfile.write(body)
                        except (BrokenPipeError,ConnectionResetError):pass
                server=http.server.ThreadingHTTPServer(("127.0.0.1",0),Handler);server.daemon_threads=True
                context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.load_cert_chain(cert,key);server.socket=context.wrap_socket(server.socket,server_side=True)
                thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start();print("OWN_RESOURCE started aa9 hostile TLS thread mode="+mode,flush=True)
                try:yield f"https://localhost:{server.server_port}",hits
                finally:server.shutdown();server.server_close();thread.join(timeout=5);print("OWN_RESOURCE stopped aa9 hostile TLS thread mode="+mode,flush=True)
            for mode in ("redirect","large","malformed"):
                with hostile(mode) as (address,hits):
                    data=root/("hostile-"+mode);status,_=run_pair(data,"0000-0000-0000-0000",gateway_origin=address)
                    check(status!=0 and not(data/"pairing.json").exists(),mode+" response cannot publish owner state")
                    check(hits==["/v1/enroll"],mode+" bounded single request, no redirect or resend")
            status,_,created=request("/v1/grants","POST",{"csrf":csrf,"client_id":client_id,"device_id":rotated["device_id"],"scope":"fs_read"},auth)
            check(status==201,"explicit owner creates separate grant for new device, no old-device widening")
            grant_id=json.loads(created)["grant_id"]
            # Actual native reference client: registered callback listener, S256,
            # explicit owner browser consent, token/refresh and protected resource.
            @contextlib.contextmanager
            def oauth_callback():
                responses=queue.Queue(maxsize=8)
                class Callback(http.server.BaseHTTPRequestHandler):
                    def log_message(self,*args):pass
                    def do_GET(self):
                        responses.put_nowait(urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query));self.send_response(200);self.end_headers();self.wfile.write(b"OAuth response received")
                server=http.server.ThreadingHTTPServer(("127.0.0.1",0),Callback);server.daemon_threads=True
                thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start();print("OWN_RESOURCE started aa9 OAuth callback thread",flush=True)
                try:yield server.server_port,responses
                finally:server.shutdown();server.server_close();thread.join(timeout=5);print("OWN_RESOURCE stopped aa9 OAuth callback thread",flush=True)
            def register_client(redirect):
                c=http.client.HTTPSConnection("localhost",public_port,context=tls,timeout=10)
                try:
                    c.request("POST","/v1/oauth/clients",json.dumps({"client_id":client_id,"client_name":"Native reference (not first-party)","redirect_uris":[redirect]}),{"Origin":origin,"Content-Type":"application/json","Cookie":auth,"X-CSRF-Token":csrf,"Connection":"close"});r=c.getresponse();r.read();return r.status
                finally:c.close()
            def resource(access=None):
                c=http.client.HTTPSConnection("localhost",public_port,context=tls,timeout=10)
                try:
                    h={"Connection":"close"}
                    if access:h["Authorization"]="Bearer "+access
                    c.request("GET","/mcp",headers=h);r=c.getresponse();body=r.read();return r.status,dict(r.getheaders()),body
                finally:c.close()
            def rpc(access,method,params):
                c=http.client.HTTPSConnection("localhost",public_port,context=tls,timeout=10)
                try:
                    c.request("POST","/mcp",json.dumps({"jsonrpc":"2.0","id":"native-reference","method":method,"params":params}),{"Authorization":"Bearer "+access,"Content-Type":"application/json","Connection":"close"});r=c.getresponse();return r.status,json.loads(r.read())
                finally:c.close()
            approval_persist={};lost_approvals=[]
            def live_mcp_snapshot(access,reading=False):
                status,body=rpc(access,"initialize",{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"native-reference","version":"test"}})
                check(status==200 and body["result"]["protocolVersion"]=="2024-11-05","actual TLS OAuth MCP initialize")
                status,body=rpc(access,"tools/list",{});check(status==200 and [x["name"] for x in body["result"]["tools"]]==["cancel_task","get_task","list_devices","call_device_tool"],"only implemented inventory and read-only call advertised")
                status,body=rpc(access,"tools/call",{"name":"list_devices","arguments":{}});listed=json.loads(body["result"]["content"][0]["text"])
                check(status==200 and len(listed)==1 and listed[0]["device_id"]==rotated["device_id"],"same-owner ungranted device filtered from actual MCP list")
                check(listed[0]["online"] is True and listed[0]["callable"] is reading,"actual authenticated signed daemon readiness matches explicit roots")
                if reading:
                    def read(path,device=None,tool="fs_read",intent="read"):
                        return rpc(access,"tools/call",{"name":"call_device_tool","arguments":{"device_id":device or rotated["device_id"],"tool":tool,"args":{"path":path},"intent":intent}})
                    def outcome(response):
                        status,body=response;check(status==200,"read response uses authenticated MCP boundary");return body["result"],json.loads(body["result"]["content"][0]["text"])
                    result,value=outcome(read("oracle.txt"));check(result["isError"] is False and value["content"]==oracle,"REAL OAuth-to-gateway-to-signed-daemon filesystem content oracle")
                    for path in ("../outside.txt","escape","/etc/passwd"):
                        result,value=outcome(read(path));check(result["isError"] is True and value["error_code"]=="read_refused","actual daemon refuses outside-root/symlink/absolute path")
                    result,value=outcome(read("oracle.txt",device=outside["device_id"]));check(result["isError"] is True and value["error_code"]=="grant_denied","actual selected-device grant dispatch gate")
                    for tool,intent in (("fs_write","read"),("fs_read","write"),("fs_list","read")):
                        status,body=read("oracle.txt",tool=tool,intent=intent);check(status==200 and body["error"]["code"]==-32602,"mutation/intent/unsupported tool denied before dispatch")
                    read_policy.write_text(json.dumps({"default":"deny","tiers":{"read":"deny"}}));result,value=outcome(read("oracle.txt"));check(result["isError"] is True and value["error_code"]=="policy_denied","actual daemon rechecks current policy")
                    read_policy.write_text(json.dumps({"default":"deny","tiers":{"read":"allow"}}));result,value=outcome(read("oracle.txt"));check(result["isError"] is False and value["content"]==oracle,"second signed command/result preserves correlation after refusals")
                    read_policy.write_text(json.dumps({"default":"deny","tiers":{"read":"prompt"}}))
                    result,need=outcome(read("oracle.txt"));check(result["isError"] is True and need["error_code"]=="needs_approval","ACTUAL daemon emits canonical prompt without execution")
                    approval_id=need["request_id"];path="/v1/approvals/"+approval_id
                    status,headers,detail=request(path,cookie=auth);detail=json.loads(detail);check(status==200 and detail["state"]=="pending" and detail["needs"]["args_digest"]==need["args_digest"],"real owner GET canonical durable approval detail")
                    status,headers,page=request("/approvals/"+approval_id,cookie=auth);check(status==200 and "Approve this exact call" in page and dict(headers).get("x-frame-options")=="DENY","real inert owner decision UI")
                    def decide(digest,decision="approve",cookie=auth):return request(path+"/decision","POST",{"csrf":csrf,"request_id":approval_id,"args_digest":digest,"decision":decision},cookie)
                    check(decide("sha256:"+"00"*32)[0]==409,"approval digest mismatch is inert")
                    status,_,decision=decide(need["args_digest"]);decision=json.loads(decision);check(status==200 and decision["state"]=="approved" and decision["execution_available"] is True,"fresh explicit approval dispatches only exact signed paused read")
                    approval_persist[approval_id]="succeeded"
                    check(decide(need["args_digest"])[0]==409,"owner decision single-use")
                    status,body=rpc(access,"tools/call",{"name":"get_task","arguments":{"request_id":approval_id}});poll=json.loads(body["result"]["content"][0]["text"]);check(status==200 and poll["state"]=="succeeded" and oracle in json.dumps(poll),"same-grant MCP polls durable approval without owner authority")
                    result,deny_need=outcome(read("oracle.txt"));approval_id=deny_need["request_id"];path="/v1/approvals/"+approval_id;check(decide(deny_need["args_digest"],"deny")[0]==200,"actual second native prompt explicitly denied");approval_persist[approval_id]="denied"
                    status,body=rpc(access,"tools/call",{"name":"get_task","arguments":{"request_id":approval_id}});denied=json.loads(body["result"]["content"][0]["text"]);check(status==200 and denied["state"]=="denied" and denied["result"]["error_code"]=="approval_denied","real signed deny finalizes without executing")
                    result,stale_need=outcome(read("oracle.txt"));approval_id=stale_need["request_id"];path="/v1/approvals/"+approval_id
                    read_policy.write_text(json.dumps({"default":"deny"}));check(decide(stale_need["args_digest"])[0]==200,"fresh owner decision does not bypass changed device policy")
                    status,body=rpc(access,"tools/call",{"name":"get_task","arguments":{"request_id":approval_id}});stale=json.loads(body["result"]["content"][0]["text"]);check(status==200 and stale["state"]=="approval_stale" and stale["result"]["result"] is None,"actual device current policy stale blocks result/effect")
                    read_policy.write_text(json.dumps({"default":"deny","tiers":{"read":"prompt"}}))
                    result,lost=outcome(read("oracle.txt"));lost_approvals.append(lost);approval_persist[lost["request_id"]]="cancelled"
                    check((read_root/"oracle.txt").read_text()==oracle and outside_file.read_text()==outside_oracle,"no forbidden filesystem effects")
                    gateway_events=[json.loads(line) for line in (root/"gateway-state/owner-audit.jsonl").read_text().splitlines()]
                    device_text=(rotate/"owner-wss-audit/events.jsonl").read_text();device_events=[json.loads(line) for line in device_text.splitlines()]
                    calls=[e["payload"] for e in device_events if e["kind"]=="tool_call"]
                    check(len(calls)==3,"exact three successful real reads including approved prompt, no denied-path tool_call audit")
                    ledger_dir=rotate/"execution-ledger";ledger_path=ledger_dir/"history.jsonl";ledger_text=ledger_path.read_text();records=[json.loads(line) for line in ledger_text.splitlines()[1:]]
                    check(ledger_text.startswith("fintether-execution-history-v1\n") and [r["kind"] for r in records]==["started","finished"] and records[1]["outcome"] is True,"actual daemon durably fences exactly one approved read before completion")
                    check(ledger_path.stat().st_mode&0o777==0o600 and ledger_dir.stat().st_mode&0o777==0o700,"actual daemon ledger private file/directory modes")
                    check(all(len(v)==64 and all(c in "0123456789abcdef" for c in v) for r in records for v in r["claim"].values()) and oracle not in ledger_text and access not in ledger_text and need["request_id"] not in ledger_text,"ledger persists only domain separated correlation fingerprints, not raw authorization or content")

                    for call in calls:
                        check(any(e["kind"]=="tool_read" and e["payload"]["call_id"]==call["call_id"] and e["payload"]["args_digest"]==call["args_digest"] and e["payload"]["result"]=="succeeded" for e in gateway_events),"gateway/device request/call/digest correlation")
                    check(oracle not in device_text and outside_oracle not in device_text,"audit never captures file contents")
                for name in ("call_device_tool","get_task","cancel_task","delegate_task"):
                    status,body=rpc(access,"tools/call",{"name":name,"arguments":{"device_id":outside["device_id"],"tool":"fs_write","args":{}}})
                    check(status==200 and body["error"]["code"]==-32602,"unimplemented execution/task cannot reach legacy authority")
            def token(fields):return request("/oauth/token","POST",fields,native=True)
            def refresh(value):return {"grant_type":"refresh_token","client_id":client_id,"resource":origin+"/mcp","refresh_token":value}
            check(resource()[0]==401 and "resource_metadata" in resource()[1].get("www-authenticate",""),"real resource 401 discovery challenge")
            for metadata in ("/.well-known/oauth-protected-resource","/.well-known/oauth-protected-resource/mcp","/.well-known/oauth-authorization-server"):
                status,_,body=request(metadata);check(status==200,"real OAuth discovery document exists")
                data=json.loads(body)
                if metadata.endswith("authorization-server"):check(data["issuer"]==origin and data["client_id_metadata_document_supported"] is True and "registration_endpoint" not in data,"honest implemented CIMD metadata")
                else:check(data["resource"]==origin+"/mcp","canonical protected resource")
            with oauth_callback() as (callback_port,responses):
                redirect="http://127.0.0.1:"+str(callback_port)+"/callback"
                check(register_client(redirect)==200,"fresh owner operator-registers exact native client")
                def authorize(negative=False,tools="fs_read"):
                    verifier=secrets.token_urlsafe(48);state_nonce=secrets.token_urlsafe(32)
                    fields={"response_type":"code","client_id":client_id,"redirect_uri":redirect,"resource":origin+"/mcp","scope":"fintether.device","code_challenge":base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("="),"code_challenge_method":"S256","state":state_nonce}
                    if negative:
                        for name,value in (("redirect_uri","http://127.0.0.1:1/wrong"),("resource",origin+"/owner"),("state",""),("scope","owner.grants"),("code_challenge_method","plain"),("client_id","https://127.0.0.1/client.json")):
                            altered=fields|{name:value};check(request("/oauth/authorize?"+urllib.parse.urlencode(altered),cookie=auth)[0] in (400,403),"invalid authorization binding refused before redirect")
                    status,headers,page=request("/oauth/authorize?"+urllib.parse.urlencode(fields),cookie=auth)
                    check(status==200 and not any(k.lower()=="location" for k,_ in headers) and "access_token" not in page,"existing grant intent still requires explicit consent")
                    pending=hidden(page,"request_id");decision={"csrf":csrf,"request_id":pending,"device_id":rotated["device_id"],"scope":tools,"decision":"approve"}
                    if negative:
                        check(request("/oauth/consent","POST",decision|{"csrf":"wrong"},auth)[0]==403,"OAuth consent CSRF denied")
                        check(request("/oauth/consent","POST",decision|{"device_id":"unpaired"},auth)[0]==403,"OAuth wrong-device consent denied")
                        check(request("/oauth/consent","POST",decision|{"state":"substituted"},auth)[0]==400,"consent cannot substitute immutable client state")
                    status,headers,_=request("/oauth/consent","POST",decision,auth);check(status==303,"explicit owner OAuth consent produces registered redirect")
                    location=next(v for k,v in headers if k.lower()=="location");u=urllib.parse.urlsplit(location)
                    c=http.client.HTTPConnection("127.0.0.1",callback_port,timeout=10)
                    try:c.request("GET",u.path+"?"+u.query);r=c.getresponse();r.read();check(r.status==200,"actual ephemeral native HTTP callback receives authorization response")
                    finally:c.close()
                    response=responses.get(timeout=5);check(response["state"]==[state_nonce] and response["iss"]==[origin],"reference client validates state and issuer")
                    code=response["code"][0];body={"grant_type":"authorization_code","client_id":client_id,"redirect_uri":redirect,"resource":origin+"/mcp","code":code,"code_verifier":verifier}
                    if negative:
                        check(request("/oauth/consent","POST",decision,auth)[0]==403,"consent request is single use")
                        for name,value in (("code_verifier","x"*64),("resource",origin+"/owner"),("redirect_uri",redirect+"-wrong")):
                            check(token(body|{name:value})[0]==400,"invalid token proof/binding cannot consume code")
                    status,_,payload=token(body);check(status==200,"actual native S256 code exchange succeeds")
                    credentials=json.loads(payload);check(credentials["expires_in"]==3600 and credentials["token_type"]=="Bearer","real access lifetime and bearer type")
                    check(resource(credentials["access_token"])[0]==503 and b"mcp_not_implemented" in resource(credentials["access_token"])[2],"valid OAuth reaches authorization-only resource boundary, never tool success")
                    return credentials,body
                credentials,used_code=authorize(negative=True)
                c=http.client.HTTPSConnection("localhost",public_port,context=tls,timeout=10)
                try:c.request("GET","/v1/grants",headers={"Authorization":"Bearer "+credentials["access_token"],"Connection":"close"});r=c.getresponse();r.read();check(r.status==401,"real MCP credential cannot authorize owner API")
                finally:c.close()
                status,_,payload=token(refresh(credentials["refresh_token"]));check(status==200,"refresh rotation succeeds over native HTTP");next_credentials=json.loads(payload)
                check(next_credentials["refresh_token"]!=credentials["refresh_token"] and next_credentials["access_token"]!=credentials["access_token"],"rotation creates fresh opaque handles")
                check(token(refresh(credentials["refresh_token"]))[0]==400 and resource(next_credentials["access_token"])[0]==401,"refresh reuse invalidates newer family access")
                check(token(refresh(next_credentials["refresh_token"]))[0]==400,"refresh reuse also invalidates descendant refresh")
                credentials,used_code=authorize();check(token(used_code)[0]==400 and resource(credentials["access_token"])[0]==401,"code replay denied and issued family invalidated")
                oauth_persist,_=authorize()
                write_credentials,_=authorize(tools="fs_write")
            outside_dir=root/"device-outside-grant";status,_=run_pair(outside_dir,mint());check(status==0,"extra same-owner device paired for real grant-filter oracle");outside=json.loads((outside_dir/"pairing.json").read_text())
            read_root=root/"read-fixture";read_root.mkdir(mode=0o700);oracle="OWNED_READ_ORACLE_"+secrets.token_hex(12);(read_root/"oracle.txt").write_text(oracle)
            outside_file=root/"outside.txt";outside_oracle="FORBIDDEN_OUTSIDE_"+secrets.token_hex(12);outside_file.write_text(outside_oracle);(read_root/"escape").symlink_to(outside_file)
            read_policy=root/"read-policy.json";read_policy.write_text(json.dumps({"default":"deny","tiers":{"read":"allow"}}));read_policy.chmod(0o600)
            run_connect(rotate,heartbeat=True,during=lambda:live_mcp_snapshot(oauth_persist["access_token"],reading=True),read_config=(read_root,read_policy))
            # A separate explicit OAuth scope/grant, actual rooted writer, no mock result.
            write_root=root/"write-fixture";write_root.mkdir(mode=0o700)
            write_oracle="APPROVED_WRITE_ORACLE_"+secrets.token_hex(12)
            def write_journey():
                access=write_credentials["access_token"]
                def write(token,path="approved.txt",content=write_oracle,**extra):
                    status,body=rpc(token,"tools/call",{"name":"call_device_tool","arguments":{"device_id":rotated["device_id"],"tool":"fs_write","args":{"path":path,"content":content},"intent":"write"}|extra})
                    check(status==200,"approved-write actual OAuth MCP response")
                    return body["result"],json.loads(body["result"]["content"][0]["text"])
                def decide(need,decision="approve"):
                    return request("/v1/approvals/"+need["request_id"]+"/decision","POST",{"csrf":csrf,"request_id":need["request_id"],"args_digest":need["args_digest"],"decision":decision},auth)
                def poll(need):
                    status,body=rpc(access,"tools/call",{"name":"get_task","arguments":{"request_id":need["request_id"]}});check(status==200,"same-live-write-grant result poll");return json.loads(body["result"]["content"][0]["text"])
                result,value=write(oauth_persist["access_token"]);check(result["isError"] and value["error_code"]=="grant_denied","read-only OAuth scope cannot write")
                for target in ("../outside.txt","escape","/etc/passwd","missing-parent/new.txt"):
                    result,value=write(access,target);check(result["isError"] and value.get("error_code")!="needs_approval","write outside-root/symlink/ambiguous/missing-parent refused without pause")
                check(outside_file.read_text()==outside_oracle,"forbidden write targets retain exact oracle")
                result,need=write(access);check(result["isError"] and need["error_code"]=="needs_approval" and not(write_root/"approved.txt").exists(),"real write always pauses without file effect even with local allow policy")
                status,_,body=decide(need);check(status==200 and json.loads(body)["execution_available"],"fresh owner HTTP approval dispatches signed canonical actual write")
                final=poll(need);check(final["state"]=="succeeded" and (write_root/"approved.txt").read_text()==write_oracle,"REAL OAuth/gateway/signed-daemon approved-write file oracle")
                approval_persist[need["request_id"]]="succeeded"
                write_state.setdefault("digests",set()).add(need["args_digest"])
                (write_root/"approved.txt").write_text("REPLAY_SENTINEL")
                check(decide(need)[0]==409 and (write_root/"approved.txt").read_text()=="REPLAY_SENTINEL","duplicate owner decision has no repeated write effect")
                result,need=write(access,"denied.txt");check(decide(need,"deny")[0]==200 and poll(need)["state"]=="denied" and not(write_root/"denied.txt").exists(),"signed explicit deny never writes")
                result,need=write(access,"changed.txt");(write_root/"changed.txt").symlink_to(outside_file)
                check(decide(need)[0]==200 and poll(need)["state"]=="approval_stale" and outside_file.read_text()==outside_oracle,"changed target symlink at approval cannot escape root")
                result,need=write(access,"policy.txt");read_policy.write_text(json.dumps({"default":"deny","tiers":{"read":"allow","write":"deny"}}))
                check(decide(need)[0]==200 and poll(need)["state"]=="approval_stale" and not(write_root/"policy.txt").exists(),"current write policy deny overrides old approval")
                read_policy.write_text(json.dumps({"default":"deny","tiers":{"read":"allow","write":"allow"}}))
                result,need=write(access,"lost-write.txt");lost_approvals.append(need);approval_persist[need["request_id"]]="cancelled"
                write_state["lost"]=need
            write_state={};(write_root/"escape").symlink_to(outside_file)
            read_policy.write_text(json.dumps({"default":"deny","tiers":{"read":"allow","write":"allow"}}))
            run_connect(rotate,during=write_journey,read_config=(read_root,read_policy),write_root=write_root)
            run_connect(rotate)
            check(not(write_root/"lost-write.txt").exists() and (write_root/"approved.txt").read_text()=="REPLAY_SENTINEL","actual daemon process restart never resumes prior write pause or repeats completed effect")
            no_hooks=subprocess.run([str(args.daemon.resolve()),"connect","--data-dir",str(rotate),"--test-execution-control-fd","3"],env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=5)
            check(no_hooks.returncode!=0,"default binary refuses test-only control surface")
            if args.fault_daemon:
                for boundary,expected_effect,extra_records in (("before_claim",False,0),("after_claim",False,1),("after_effect",True,1),("after_finish",True,2)):
                    target="crash-"+boundary+".txt";effect="REAL_DAEMON_WRITE_"+boundary
                    ledger_path=rotate/"execution-ledger"/"history.jsonl";before_records=len(ledger_path.read_text().splitlines())
                    controller,control=socket.socketpair()
                    with controller,control:
                        controller.settimeout(5)
                        def crash_journey():
                            status,body=rpc(write_credentials["access_token"],"tools/call",{"name":"call_device_tool","arguments":{"device_id":rotated["device_id"],"tool":"fs_write","args":{"path":target,"content":effect},"intent":"write"}})
                            need=json.loads(body["result"]["content"][0]["text"]);check(status==200 and need["error_code"]=="needs_approval" and not(write_root/target).exists(),"actual crash-fixture write paused before effect")
                            responses=queue.Queue()
                            def owner_decide():
                                try:responses.put(request("/v1/approvals/"+need["request_id"]+"/decision","POST",{"csrf":csrf,"request_id":need["request_id"],"args_digest":need["args_digest"],"decision":"approve"},auth))
                                except Exception:responses.put(None)
                            thread=threading.Thread(target=owner_decide);thread.start()
                            try:
                                stream=controller.makefile("rb")
                                for stage in ("before_claim","after_claim","after_effect","after_finish"):
                                    observed=stream.readline(64).decode().strip();check(observed==stage,"real daemon reached exact bounded "+stage+" barrier")
                                    if stage==boundary:
                                        active_daemon["child"].kill();active_daemon["child"].wait(timeout=5);break
                                    controller.sendall(b"G")
                            finally:thread.join(timeout=12)
                            check(not thread.is_alive() and responses.get_nowait() is not None,"owner HTTP completes without unbounded dispatch after actual daemon crash")
                            check((write_root/target).exists()==expected_effect and (not expected_effect or (write_root/target).read_text()==effect),"actual fs_write crash file effect oracle "+boundary)
                            records=[json.loads(line) for line in ledger_path.read_text().splitlines()[1:]]
                            check(len(ledger_path.read_text().splitlines())==before_records+extra_records,"durable real-write ledger boundary "+boundary)
                            if extra_records==1:check(records[-1]["kind"]=="started","crash leaves durable uncertainty, never a terminal success")
                            if extra_records==2:check(records[-1]["kind"]=="finished" and records[-1]["outcome"] is True,"completed real write terminal durable before crash")
                            if expected_effect:write_state.setdefault("digests",set()).add(need["args_digest"])
                            replay_status,_,_=request("/v1/approvals/"+need["request_id"]+"/decision","POST",{"csrf":csrf,"request_id":need["request_id"],"args_digest":need["args_digest"],"decision":"approve"},auth)
                            _,_,crashed_detail=request("/v1/approvals/"+need["request_id"] ,cookie=auth);crashed_state=json.loads(crashed_detail)["state"]
                            check((replay_status==410 and crashed_state=="cancelled") or (replay_status==409 and crashed_state in ("approved","executing","failed")),"crash decision replay cannot dispatch; terminal cancelled410 vs consumed409")
                            # after_finish: the write's terminal result was durable before the crash, so
                            # the restarted DEFAULT daemon's bounded terminal-data recovery (71f86b6) reports it.
                            approval_persist[need["request_id"]]="succeeded" if extra_records==2 else "cancelled"
                            print("EVIDENCE actual instrumented daemon SIGKILL boundary="+boundary+" effect="+str(int(expected_effect))+" ledger_records="+str(extra_records),flush=True)
                        run_connect(rotate,during=crash_journey,read_config=(read_root,read_policy),write_root=write_root,control=control,expect_kill=True)
                    if expected_effect:(write_root/target).write_text("CRASH_REPLAY_SENTINEL")
                    run_connect(rotate,read_config=(read_root,read_policy),write_root=write_root)
                    check((write_root/target).read_text()=="CRASH_REPLAY_SENTINEL" if expected_effect else not(write_root/target).exists(),"actual DEFAULT daemon process restart never auto-retries crashed write "+boundary)
            def revoke_paused_write():
                status,body=rpc(write_credentials["access_token"],"tools/call",{"name":"call_device_tool","arguments":{"device_id":rotated["device_id"],"tool":"fs_write","args":{"path":"revoked.txt","content":write_oracle},"intent":"write"}})
                need=json.loads(body["result"]["content"][0]["text"]);check(status==200 and need["error_code"]=="needs_approval","write grant revoke fixture has actual daemon pause")
                status,_,body=request("/v1/grants",cookie=auth);write_grant=next(g["grant_id"] for g in json.loads(body) if g["client_id"]==client_id and g["device_ids"]==[rotated["device_id"]] and g["scope"]==["fs_write"] and g["revoked_at"] is None)
                check(request("/v1/grants/revoke","POST",{"csrf":csrf,"grant_id":write_grant},auth)[0]==200,"fresh owner revokes exact explicit write grant")
                status,_,body=request("/v1/approvals/"+need["request_id"]+"/decision","POST",{"csrf":csrf,"request_id":need["request_id"],"args_digest":need["args_digest"],"decision":"approve"},auth)
                check(status in (403,409,410) or (status==200 and json.loads(body)["execution_available"] is False),"revoked write grant cannot deliver owner-approved decision")
                check(resource(write_credentials["access_token"])[0]==401 and not(write_root/"revoked.txt").exists(),"current revocation rejects write credentials with exact zero file effect")
                approval_persist[need["request_id"]]="cancelled"
            run_connect(rotate,during=revoke_paused_write,read_config=(read_root,read_policy),write_root=write_root)
            for lost in lost_approvals:
                status,_,body=request("/v1/approvals/"+lost["request_id"]+"/decision","POST",{"csrf":csrf,"request_id":lost["request_id"],"args_digest":lost["args_digest"],"decision":"approve"},auth)
                _,_,lost_detail=request("/v1/approvals/"+lost["request_id"],cookie=auth)
                check((status==410 and json.loads(lost_detail)["state"]=="cancelled") or (status==200 and json.loads(body)["execution_available"] is False),"durable approval cannot resurrect disconnected daemon pause; reconciled cancellation is HTTP410")
            with sqlite3.connect(root/"gateway-state"/"owner.sqlite3") as db:
                proof_count_before_restart=db.execute("SELECT connection_count FROM pairing_devices WHERE device_id=?",(rotated["device_id"],)).fetchone()[0]
                db.execute("UPDATE pairing_token_leases SET expires=0 WHERE device_id=?",(rotated["device_id"],))
            process.terminate();process.wait(timeout=5);print("OWN_RESOURCE stopped aa9 PTY gateway pid="+str(process.pid),flush=True)
            process=subprocess.Popen(command,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);print("OWN_RESOURCE restarted aa9 isolated gateway pid="+str(process.pid),flush=True)
            deadline=time.monotonic()+10
            while True:
                try:request("/owner/login");break
                except (OSError,http.client.HTTPException):
                    if time.monotonic()>deadline:raise RuntimeError("own gateway restart timed out") from None
                    time.sleep(0.02)
            check(lease(rotated)==0,"expired lookup handle persisted across actual gateway restart")
            run_connect(rotate)
            check(lease(rotated)>int(time.time()*1000),"post-restart actual daemon key proof refreshes expired handle")
            check(resource(oauth_persist["access_token"])[0]==503,"OAuth access survives actual gateway process restart")
            status,_,payload=token(refresh(oauth_persist["refresh_token"]));check(status==200,"refresh state survives actual gateway process restart");oauth_persist=json.loads(payload)
            check(request("/v1/grants",cookie=auth)[0]==401,"restart invalidates owner session, not grants")
            _,headers,login_page=request("/owner/login");pre=cookie(headers,"__Host-ft_login")
            status,headers,_=request("/owner/login","POST",{"csrf":hidden(login_page,"csrf"),"password":password},pre);check(status==303,"fresh owner signs in after grant persistence restart")
            auth=cookie(headers,"__Host-ft_owner");_,_,account=request("/owner",cookie=auth);csrf=hidden(account,"csrf")
            status,_,listed=request("/v1/grants",cookie=auth);check(status==200 and any(g["grant_id"]==grant_id and g["revoked_at"] is None for g in json.loads(listed)),"grant survives real gateway process restart")
            for pending_id,expected in approval_persist.items():
                status,_,record=request("/v1/approvals/"+pending_id,cookie=auth);check(status==200 and json.loads(record)["state"]==expected,"approval state and canonical binding survive ACTUAL gateway process restart")
            check(request("/v1/grants/revoke","POST",{"csrf":csrf,"grant_id":grant_id},auth)[0]==200,"fresh owner revokes exact grant")
            _,_,listed=request("/v1/grants",cookie=auth);check(next(g for g in json.loads(listed) if g["grant_id"]==grant_id)["revoked_at"] is not None,"grant revocation durable state visible")
            check(resource(oauth_persist["access_token"])[0]==401 and token(refresh(oauth_persist["refresh_token"]))[0]==400,"owner grant revoke immediately rejects real access and refresh credentials")
            with sqlite3.connect(root/"gateway-state"/"owner.sqlite3") as db:check(db.execute("SELECT connection_count FROM pairing_devices WHERE device_id=?",(rotated["device_id"],)).fetchone()[0]==proof_count_before_restart+1,"actual daemon refreshes exactly one key proof after gateway restart without new code")
            check(rpc(oauth_persist["access_token"],"tools/list",{})[0]==401,"real MCP adapter rechecks revoked grant")
            check(rpc(oauth_persist["access_token"],"tools/call",{"name":"call_device_tool","arguments":{"device_id":rotated["device_id"],"tool":"fs_read","args":{"path":"oracle.txt"}}})[0]==401,"revoked read credential refused")
            final_device_text=(rotate/"owner-wss-audit/events.jsonl").read_text();final_device_events=[json.loads(line) for line in final_device_text.splitlines()]
            final_gateway_events=[json.loads(line) for line in (root/"gateway-state/owner-audit.jsonl").read_text().splitlines()]
            write_calls=[e["payload"] for e in final_device_events if e["kind"]=="tool_call" and e["payload"]["tool"]=="fs_write"]
            check(len(write_calls)==len(write_state["digests"]) and {e["args_digest"] for e in write_calls}==write_state["digests"],"exact successful actual write audit count/digests; no denied/replayed/crashed-before-effect executor")
            for call in write_calls:
                check(any(e["kind"]=="tool_read" and e["payload"]["call_id"]==call["call_id"] and e["payload"]["args_digest"]==call["args_digest"] and e["payload"]["result"]=="dispatched" for e in final_gateway_events),"actual gateway/device approved-write call/digest dispatch audit correlation")
            check(write_oracle not in final_device_text and write_credentials["access_token"] not in final_device_text and outside_file.read_text()==outside_oracle,"write audit contains no file content/token; forbidden outside file unchanged")
            print(f"PASS actual Mac daemon PTY+TLS pair+owner-WSS+OAuth+signed-read: {checks} labelled checks; real owned filesystem oracle; actual signed approved-write file oracle; fault binaries explicitly labelled; no full-Standard/Windows/named-product compatibility claim",flush=True)
        finally:
            dest=getattr(args,"copy_audit_dir",None)
            if dest:
                dest.mkdir(parents=True,exist_ok=True)
                copied=0
                for path in root.rglob("*.jsonl"):
                    name=path.name
                    if name in {"owner-audit.jsonl","events.jsonl","history.jsonl"} or "audit" in path.as_posix():
                        target=dest/(path.parent.name+"-"+name)
                        n=1
                        while target.exists():
                            n+=1
                            target=dest/(path.parent.name+"-"+path.stem+"-"+str(n)+path.suffix)
                        target.write_bytes(path.read_bytes())
                        copied+=1
                print("COPIED_AUDIT_FILES "+str(copied)+" dest="+str(dest),flush=True)
            if "process" in locals() and process.poll() is None:process.terminate()
            if "process" in locals():
                try:process.wait(timeout=5)
                except subprocess.TimeoutExpired:process.kill();process.wait(timeout=5)
                print("OWN_RESOURCE stopped aa9 PTY gateway pid="+str(process.pid),flush=True)
if __name__=="__main__":main()
