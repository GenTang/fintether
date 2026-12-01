"""Focused owned native-process fixture; initial daemon has explicitly isolated debug barriers."""
import base64,hashlib,http.client,json,os,queue,secrets,select,signal,socket,sqlite3,subprocess,threading,time,urllib.parse

def run(c):
    root,args,env,origin,tls,public_port,request,hidden,cookie,check,device,pins,command=[c[k] for k in ("root","args","env","origin","tls","public_port","request","hidden","cookie","check","first","state","command")]
    auth,csrf,password=c["auth"],c["csrf"],c["password"]
    assert args.daemon_kill_replay or args.reconnect_only or args.cancel_only or args.ack_only or args.idempotency_only or args.gateway_pending_restart or args.fault_daemon,"isolated test-terminal-ack-loss binary required"
    gateway=c["process"];children=[];threads=[]
    original_pins=(device/"pairing.json").read_bytes()
    client="https://reference.example/metadata.json";redirect="http://127.0.0.1:54672/callback"
    def raw(path,body,headers):
        x=http.client.HTTPSConnection("localhost",public_port,context=tls,timeout=12)
        try:x.request("POST",path,json.dumps(body),headers|{"Connection":"close"});r=x.getresponse();return r.status,r.read()
        finally:x.close()
    from standard_result_recovery_rpc import rpc_call
    def rpc(access,name,arguments):
        return rpc_call(raw,access,name,arguments)
    def authorize(scope="fs_write"):
        status,_=raw("/v1/oauth/clients",{"client_id":client,"client_name":"Unverified native reference","redirect_uris":[redirect]},{"Content-Type":"application/json","Origin":origin,"Cookie":auth,"X-CSRF-Token":csrf})
        check(status==200,"fresh owner registers exact reference client")
        verifier=secrets.token_urlsafe(48);state=secrets.token_urlsafe(24)
        fields={"response_type":"code","client_id":client,"redirect_uri":redirect,"resource":origin+"/mcp","scope":"fintether.device","code_challenge":base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("="),"code_challenge_method":"S256","state":state}
        status,_,page=request("/oauth/authorize?"+urllib.parse.urlencode(fields),cookie=auth);check(status==200,"explicit OAuth consent required")
        status,headers,_=request("/oauth/consent","POST",{"csrf":csrf,"request_id":hidden(page,"request_id"),"device_id":pins["device_id"],"scope":scope,"decision":"approve"},auth);check(status==303,"fresh owner explicitly consents fs_write for paired device")
        response=urllib.parse.parse_qs(urllib.parse.urlsplit(next(v for k,v in headers if k.lower()=="location")).query)
        check(response["state"]==[state] and response["iss"]==[origin],"reference validates returned state/issuer")
        status,_,body=request("/oauth/token","POST",{"grant_type":"authorization_code","client_id":client,"redirect_uri":redirect,"resource":origin+"/mcp","code":response["code"][0],"code_verifier":verifier},native=True);check(status==200,"S256 reference obtains actual resource credential")
        return json.loads(body)["access_token"]
    def await_value(fn,label,seconds=4):
        end=time.monotonic()+seconds
        while time.monotonic()<end:
            if fn():check(True,label);return
            time.sleep(.02)
        raise RuntimeError("check failed: "+label)
    def stop(p,kill=False):
        if p.poll() is None:p.kill() if kill else p.terminate()
        try:p.wait(timeout=5)
        except subprocess.TimeoutExpired:p.kill();p.wait(timeout=5)
    def restart_gateway():
        nonlocal gateway,auth,csrf
        stop(gateway,True);gateway=subprocess.Popen(command,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);children.append(gateway);print("OWN_RESOURCE started recovery DEFAULT gateway pid="+str(gateway.pid),flush=True)
        end=time.monotonic()+10
        while True:
            try:request("/owner/login");break
            except (OSError,http.client.HTTPException):
                if time.monotonic()>end:raise RuntimeError("owned gateway restart unavailable") from None
                time.sleep(.03)
        _,headers,page=request("/owner/login");pre=cookie(headers,"__Host-ft_login")
        status,headers,_=request("/owner/login","POST",{"csrf":hidden(page,"csrf"),"password":password},pre);check(status==303,"fresh owner reauthenticates after real gateway restart")
        auth=cookie(headers,"__Host-ft_owner");_,_,page=request("/owner",cookie=auth);csrf=hidden(page,"csrf")
    read=root/"recovery-read";write=root/"recovery-write";read.mkdir(mode=0o700);write.mkdir(mode=0o700)
    policy=root/"recovery-policy.json";policy.write_text('{"default":"deny","tiers":{"read":"allow","write":"allow"}}');policy.chmod(0o600)
    def daemon(binary,control=None):
        extra=[] if control is None else ["--test-execution-control-fd",str(control.fileno())]
        p=subprocess.Popen([str(binary.resolve()),"connect","--data-dir",str(device),"--read-root",str(read),"--write-root",str(write),"--policy-file",str(policy)]+extra,env=env|{"FINTETHER_TLS_CA_FILE":str(c["cert"])},stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=(subprocess.PIPE if args.gateway_pending_restart else subprocess.DEVNULL),pass_fds=() if control is None else (control.fileno(),));children.append(p);print("OWN_RESOURCE started recovery "+("DEBUG-held" if control else "DEFAULT")+" daemon pid="+str(p.pid),flush=True)
        output=b"";end=time.monotonic()+10
        while b"Owner-authenticated WSS connected" not in output:
            if p.poll() is not None or time.monotonic()>end:raise RuntimeError("owned daemon failed pinned connection")
            if select.select([p.stdout],[],[],.05)[0]:output+=os.read(p.stdout.fileno(),4096)
        check(True,"actual pinned daemon connects");return p
    snapshot=device/"terminal-results/results.json";ledger=device/"execution-ledger/history.jsonl"
    def row(need):
        with sqlite3.connect(root/"gateway-state/owner.sqlite3") as db:
            return db.execute("SELECT state,record FROM standard_approvals WHERE request_id=?",(need["request_id"],)).fetchone()
    def barrier(sock,expected):
        sock.settimeout(6);line=b""
        while not line.endswith(b"\n"):line+=sock.recv(1)
        check(line.strip()==expected.encode(),"DEBUG exact "+expected+" synchronization")
    try:
        if args.gateway_pending_restart:
            from standard_gateway_pending_restart import run
            run(locals())
            return
        if args.idempotency_only:
            import uuid
            alive=daemon(args.daemon);pid=alive.pid
            def connected():
                with sqlite3.connect(root/"gateway-state/owner.sqlite3") as db:return db.execute("SELECT connection_count FROM pairing_devices WHERE device_id=?",(pins["device_id"],)).fetchone()[0]>=1
            await_value(connected,"fresh signed device proof before concurrent idempotency burst",seconds=12)
            access=authorize();call_id=str(uuid.uuid4());target={"device_id":pins["device_id"],"tool":"fs_write","intent":"write","call_id":call_id,"args":{"path":"idempotent.txt","content":"IDEMPOTENT_REAL_ORACLE"}}
            def body(response):
                try:return json.loads(response["result"]["content"][0]["text"])
                except (KeyError,ValueError):return {}
            replies=queue.Queue()
            def issue():
                status,data=raw("/mcp",{"jsonrpc":"2.0","id":"concurrent-reference","method":"tools/call","params":{"name":"call_device_tool","arguments":target}},{"Content-Type":"application/json","Authorization":"Bearer "+access})
                try:response=json.loads(data)
                except ValueError:response={"non_json_status":status}
                replies.put((status,response))
            workers=[threading.Thread(target=issue) for _ in range(8)]
            for worker in workers:worker.start()
            for worker in workers:worker.join(timeout=12)
            check(all(not w.is_alive() for w in workers) and replies.qsize()==8,"all8 actual concurrent duplicate HTTP requests bounded")
            results=[replies.get() for _ in workers];print("IDEMPOTENCY_HTTP_STATUS_COUNTS "+json.dumps({str(v):sum(status==v for status,_ in results) for v in {status for status,_ in results}}),flush=True)
            print("IDEMPOTENCY_STATIC_OUTCOMES "+json.dumps([{"status":status,"error_code":body(r).get("error_code")} for status,r in results]),flush=True)
            needs=[body(r) for status,r in results if status==200 and body(r).get("error_code")=="needs_approval"]
            check(bool(needs),"explicit stable call identity creates actual default-daemon pause")
            need=needs[0];check(need["call_id"]==call_id and all(n==need for n in needs),"concurrent duplicate approvals retain same exact request identity")
            check(all((status==503) or (status==200 and r.get("result",{}).get("isError") is True and body(r).get("error_code") in ("needs_approval","request_in_progress","authorization_ended","request_conflict_or_refused")) for status,r in results),"concurrent duplicates pending or fail-closed under existing2slot store admission;503/refusals NOT success")
            with sqlite3.connect(root/"gateway-state/owner.sqlite3") as db:check(db.execute("SELECT count(*) FROM standard_approvals WHERE call_id=?",(call_id,)).fetchone()[0]==1,"independent durable exactly1 canonical pause/approval row")
            original=json.loads(row(need)[1]);check(body(rpc(access,"call_device_tool",target)[1])==need,"pending redelivery returns same needs_approval from live durable state, not terminal cache")
            changed=json.loads(json.dumps(target));changed["args"]["content"]="FORBIDDEN_CONFLICT_EFFECT"
            check(rpc(access,"call_device_tool",changed)[1]["result"]["isError"] is True,"same scoped call identity conflicting argument digest refused")
            check(not(write/"idempotent.txt").exists() and json.loads(row(need)[1])["needs"]==original["needs"],"duplicates/conflict create no effect or fresh nonce/expiry")
            check(request("/v1/approvals/"+need["request_id"]+"/decision","POST",{"csrf":csrf,"request_id":need["request_id"],"args_digest":need["args_digest"],"decision":"approve"},auth)[0]==200,"fresh owner approves exact single real operation")
            await_value(lambda:row(need)[0]=="succeeded","real authorized write finishes once")
            check((write/"idempotent.txt").read_text()=="IDEMPOTENT_REAL_ORACLE","actual unique owned-file write oracle")
            terminal=json.loads(row(need)[1])["result"]["result"];before=ledger.read_bytes();(write/"idempotent.txt").write_text("IDEMPOTENCY_NO_REPEAT_SENTINEL")
            check(body(rpc(access,"call_device_tool",target)[1])==terminal,"completed duplicate returns exact original terminal DATA only")
            stop(gateway,True);time.sleep(.2);os.kill(alive.pid,signal.SIGSTOP)
            try:restart_gateway()
            finally:os.kill(alive.pid,signal.SIGCONT)
            check(body(rpc(access,"call_device_tool",target)[1])==terminal,"same identity after actual gateway restart returns original DATA without dispatch")
            check(alive.poll() is None and alive.pid==pid and ledger.read_bytes()==before and (write/"idempotent.txt").read_text()=="IDEMPOTENCY_NO_REPEAT_SENTINEL","real restart/duplicate has zero repeated effect or ledger append")
            cancelled=json.loads(json.dumps(target));cancelled["call_id"]=str(uuid.uuid4());cancelled["args"]["path"]="cancelled-idem.txt"
            # Explicit connection proof before issuing NEW work after restart.
            def connected():
                with sqlite3.connect(root/"gateway-state/owner.sqlite3") as db:return db.execute("SELECT connection_count FROM pairing_devices WHERE device_id=?",(pins["device_id"],)).fetchone()[0]>=2
            await_value(connected,"fresh signed device proof before new post-restart work",seconds=12)
            # connection_count is not a tool-path ready signal. claim_mcp_request
            # inserts a durable fence before signed_read looks up read_channels.
            # A too-early Dispatch that gets device_unavailable or timed_out leaves
            # that call_id as request_in_progress; retries return Existing and do
            # not redispatch (request_redelivered is store-only). Wait until
            # list_devices reports callable (the device is in read_channels), then
            # issue the write. If that attempt is still not a pause, mint a fresh
            # call_id — a claimed fence cannot be redispatched.
            def device_callable():
                status,response=rpc(access,"list_devices",{})
                try:rows=json.loads(response["result"]["content"][0]["text"])
                except (KeyError,TypeError,ValueError,IndexError):return False
                return any(r.get("device_id")==pins["device_id"] and r.get("callable") is True for r in rows)
            await_value(device_callable,"device signed reader registered after gateway restart",seconds=15)
            n={}; end=time.monotonic()+12; attempts=[]
            while time.monotonic()<end:
                if not device_callable():
                    time.sleep(.05);continue
                status,response=rpc(access,"call_device_tool",cancelled)
                n=body(response)
                attempts.append({"status":status,"error_code":n.get("error_code"),"empty_body":isinstance(response,dict) and response.get("empty_body") is True})
                if n.get("error_code")=="needs_approval":break
                cancelled=json.loads(json.dumps(cancelled));cancelled["call_id"]=str(uuid.uuid4())
                time.sleep(.05)
            print("IDEMPOTENCY_POST_RESTART_NEW_IDENTITY "+json.dumps(attempts),flush=True)
            check(n.get("error_code")=="needs_approval","new identity may create independent paused request")
            check(rpc(access,"cancel_task",{"request_id":n["request_id"]})[1]["result"]["isError"] is False,"own cancellation durable")
            check(body(rpc(access,"call_device_tool",cancelled)[1]).get("error_code")=="cancelled" and not(write/"cancelled-idem.txt").exists(),"same cancelled identity never reconstructs pause or retries mutation")
            read_access=authorize("fs_read");(read/"oracle.txt").write_text("IDEMPOTENT_READ_ORACLE");read_target={"device_id":pins["device_id"],"tool":"fs_read","intent":"read","call_id":str(uuid.uuid4()),"args":{"path":"oracle.txt"}}
            first_read=body(rpc(read_access,"call_device_tool",read_target)[1]);check("IDEMPOTENT_READ_ORACLE" in json.dumps(first_read),"actual default unprompted read control")
            (read/"oracle.txt").write_text("READ_MUST_NOT_REEXECUTE")
            check(body(rpc(read_access,"call_device_tool",read_target)[1])==first_read,"read duplicate returns original cached DATA, not another executor read")
            with sqlite3.connect(root/"gateway-state/owner.sqlite3") as db:expires=db.execute("SELECT expires FROM standard_mcp_requests WHERE call_id=?",(read_target["call_id"],)).fetchone()[0]
            # Product TTL is now_s*1000+10000 (10s). 20s leaves slack for the whole-second clock under load.
            await_value(lambda:int(time.time())*1000>expires,"original read-cache expiry passes on existing gateway whole-second clock without extension",seconds=20)
            expired=rpc(read_access,"call_device_tool",read_target)[1];check(expired["result"]["isError"] is True and "IDEMPOTENT_READ_ORACLE" not in json.dumps(expired) and "READ_MUST_NOT_REEXECUTE" not in json.dumps(expired),"expired duplicate returns no old or newly-read content")
            check(request("/v1/grants/revoke","POST",{"csrf":csrf,"grant_id":original["grant_id"]},auth)[0]==200,"fresh owner revokes exact original write grant")
            check(rpc(access,"call_device_tool",target)[0]==401,"revoked completed duplicate cannot reexpose terminal content")
            events=[json.loads(v) for v in (device/"owner-wss-audit/events.jsonl").read_text().splitlines()]
            check(sum(e["kind"]=="tool_call" for e in events)==2 and ledger.read_bytes()==before and (write/"idempotent.txt").read_text()=="IDEMPOTENCY_NO_REPEAT_SENTINEL","independent device audit exactly1 actual write+1read, unchanged durable effect ledger")
            check(sum(e["kind"]=="needs_approval" and e["payload"].get("call_id")==call_id for e in events)==1,"independent actual daemon exactly1 original pause, not only1 gateway row")
            gateway_text=(root/"gateway-state/owner-audit.jsonl").read_text();gateway_events=[json.loads(v) for v in gateway_text.splitlines()]
            check(sum(e["kind"]=="tool_read" and e["payload"].get("call_id")==call_id and e["payload"].get("result")=="request_claimed" for e in gateway_events)==1 and sum(e["kind"]=="tool_read" and e["payload"].get("call_id")==call_id and e["payload"].get("result")=="request_redelivered" for e in gateway_events)>=3,"independent gateway claim once/data-only redelivery audit correlates stable call identity")
            check("IDEMPOTENT_REAL_ORACLE" not in gateway_text and access not in gateway_text and (device/"pairing.json").read_bytes()==original_pins,"idempotency audit excludes content/credential and preserves pins")
            print("PASS ALLDEFAULT actual8concurrent scoped duplicate/pendingnonce/approvedwrite/restart/readcache/expiry/revoke/cancel, exactly1write+1read; NOstoreinjection; SIGSTOP scheduling only",flush=True);return
        if args.ack_only:
            import uuid
            alive=daemon(args.daemon);pid=alive.pid;access=authorize()
            status,response=rpc(access,"call_device_tool",{"device_id":pins["device_id"],"tool":"fs_write","intent":"write","args":{"path":"ack-control.txt","content":"ACK_REAL_EFFECT_ORACLE"}})
            need=json.loads(response["result"]["content"][0]["text"]);check(status==200 and need["error_code"]=="needs_approval","actual default daemon approval required before ACK control effect")
            check(request("/v1/approvals/"+need["request_id"]+"/decision","POST",{"csrf":csrf,"request_id":need["request_id"],"args_digest":need["args_digest"],"decision":"approve"},auth)[0]==200,"fresh owner approves exact real ACK control")
            def receipts():
                with sqlite3.connect(root/"gateway-state/owner.sqlite3") as db:return {r[0] for r in db.execute("SELECT request_id FROM standard_terminal_ack_receipts")}
            await_value(lambda:need["request_id"] in receipts(),"normal daemon durably deletes terminal data before signed receipt commits at gateway")
            check((write/"ack-control.txt").read_text()=="ACK_REAL_EFFECT_ORACLE" and not json.loads(snapshot.read_text())["entries"],"actual effect oracle and private terminal cache empty after confirmed ACK")
            (write/"ack-control.txt").write_text("ACK_NO_REPEAT_SENTINEL");before=ledger.read_bytes();original=json.loads(row(need)[1])
            client_saved=client;client="https://ack-revoked-reference.example/metadata.json";revoked_access=authorize();client=client_saved
            with sqlite3.connect(root/"gateway-state/owner.sqlite3") as db:
                foreign_grant=db.execute("SELECT grant_id FROM agent_grants WHERE client_id=?",("https://ack-revoked-reference.example/metadata.json",)).fetchone()[0]
                saved_owner=db.execute("SELECT owner FROM standard_approvals WHERE request_id=?",(need["request_id"],)).fetchone()[0]
            stop(gateway,True);time.sleep(.2);check(alive.poll() is None,"default daemon stays alive through ACK gateway loss");os.kill(alive.pid,signal.SIGSTOP)
            try:
                # Owned STORE-ONLY backlog, NOT301executions or returned tool results.
                generated=[];denied=[];jcs=lambda v:json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
                check("sha256:"+hashlib.sha256(jcs(original["call"])).hexdigest()==original["result"]["request_digest"],"fixture JCS matches actual canonical Rust digest")
                with sqlite3.connect(root/"gateway-state/owner.sqlite3") as db:
                    for i in range(303):
                        r=json.loads(json.dumps(original));r["needs"]["request_id"]=str(i).zfill(26);r["call"]["call_id"]=str(uuid.uuid4());r["needs"]["call_id"]=r["call"]["call_id"]
                        if i==301:r["needs"]["expires_at"]=int(time.time()*1000)-1
                        if i==302:r["client_id"]=r["call"]["client_id"]="https://ack-revoked-reference.example/metadata.json";r["grant_id"]=r["call"]["grant_id"]=foreign_grant
                        r["result"]["call_id"]=r["call"]["call_id"];r["result"]["request_digest"]="sha256:"+hashlib.sha256(jcs(r["call"])).hexdigest()
                        db.execute("INSERT INTO standard_approvals VALUES(?,?,?,?,?,'succeeded',?,?)",(r["needs"]["request_id"],saved_owner,r["grant_id"],pins["device_id"],r["call"]["call_id"],r["needs"]["expires_at"],json.dumps(r,separators=(",",":"))))
                        (generated if i<301 else denied).append(r)
                restart_gateway();check(request("/v1/grants/revoke","POST",{"csrf":csrf,"grant_id":foreign_grant},auth)[0]==200,"fresh owner revokes exact backlog grant before reconnect")
            finally:os.kill(alive.pid,signal.SIGCONT)
            await_value(lambda:all(r["needs"]["request_id"] in receipts() for r in generated),"all301 store-only backlog digests confirmed on actual signed wire beyond newest256",seconds=20)
            check(all(r["needs"]["request_id"] not in receipts() for r in denied),"expired and revoked backlog rows never ACK-confirmed")
            check(rpc(revoked_access,"get_task",{"request_id":denied[1]["needs"]["request_id"]})[0]==401,"revoked result access denied")
            check(rpc(access,"get_task",{"request_id":denied[0]["needs"]["request_id"]})[1]["result"]["isError"] is True,"original expired content not reexposed")
            duplicate=generated[0]
            with sqlite3.connect(root/"gateway-state/owner.sqlite3") as db:db.execute("DELETE FROM standard_terminal_ack_receipts WHERE request_id=?",(duplicate["needs"]["request_id"],))
            # Product AckInflight suppresses a resend for ACK_RETRY (5s). The default
            # await_value budget of 4s races that floor and was the soak flake at f48e619.
            await_value(lambda:duplicate["needs"]["request_id"] in receipts(),"lost gateway receipt safely redelivers deletion-only ACK",seconds=15)
            def events():return [json.loads(v) for v in (device/"owner-wss-audit/events.jsonl").read_text().splitlines()]
            check(sum(e["kind"]=="terminal_data_acked" and e["payload"].get("call_id")==duplicate["call"]["call_id"] for e in events())>=2,"actual daemon duplicate ACK data-only/idempotent")
            stop(gateway,True);time.sleep(.2);os.kill(alive.pid,signal.SIGSTOP)
            try:
                restart_gateway()
                with sqlite3.connect(root/"gateway-state/owner.sqlite3") as db:old_count=db.execute("SELECT connection_count FROM pairing_devices WHERE device_id=?",(pins["device_id"],)).fetchone()[0]
            finally:os.kill(alive.pid,signal.SIGCONT)
            def reconnected():
                with sqlite3.connect(root/"gateway-state/owner.sqlite3") as db:return db.execute("SELECT connection_count FROM pairing_devices WHERE device_id=?",(pins["device_id"],)).fetchone()[0]>old_count
            await_value(reconnected,"actual default daemon fresh proof across second ACK gateway restart",seconds=12)
            check(len(receipts())==302 and alive.poll() is None and alive.pid==pid,"durable receipt set survives restart with same actual daemon PID")
            check((write/"ack-control.txt").read_text()=="ACK_NO_REPEAT_SENTINEL" and ledger.read_bytes()==before and len(list(write.iterdir()))==1,"batch/restart/duplicate/authority negatives zero extra file or ledger effects")
            check(sum(e["kind"]=="tool_call" for e in events())==1 and not json.loads(snapshot.read_text())["entries"],"independent actual audit exactly1 tool effect and no terminal data reintroduced")
            text=(root/"gateway-state/owner-audit.jsonl").read_text();gateway_events=[json.loads(v) for v in text.splitlines()]
            check(any(e["kind"]=="tool_read" and e["payload"].get("result")=="terminal_ack_confirmed" and e["payload"].get("call_id")==need["call_id"] for e in gateway_events),"independent signed ACK receipt audit correlates real effect call")
            check("ACK_REAL_EFFECT_ORACLE" not in text and access not in text and (device/"pairing.json").read_bytes()==original_pins,"ACK audits exclude content/credential and preserve pins")
            print("PASS ALLDEFAULT signed ACK receipts/fair301 STORE-INJECTED backlog/restarts/duplicate/expired+revoked; exactly1 actual approved-write control, NOT301execution claim; OS SIGSTOP scheduling only",flush=True);return
        if args.cancel_only:
            alive=daemon(args.daemon);pid=alive.pid;access=authorize()
            def pause(target):
                status,response=rpc(access,"call_device_tool",{"device_id":pins["device_id"],"tool":"fs_write","intent":"write","args":{"path":target,"content":"CANCEL_FORBIDDEN_EFFECT"}})
                need=json.loads(response["result"]["content"][0]["text"]);check(status==200 and need["error_code"]=="needs_approval" and not(write/target).exists(),"actual default daemon pauses cancellable operation")
                return need
            def owner_decide(need):return request("/v1/approvals/"+need["request_id"]+"/decision","POST",{"csrf":csrf,"request_id":need["request_id"],"args_digest":need["args_digest"],"decision":"approve"},auth)
            def cancel(token,need,**extra):return rpc(token,"cancel_task",{"request_id":need["request_id"]}|extra)
            def accepted(response):return "result" in response and response["result"].get("isError") is False
            def events():return [json.loads(v) for v in (device/"owner-wss-audit/events.jsonl").read_text().splitlines()]
            def cleaned(need):return any(e["kind"]=="paused_cancelled" and e["payload"].get("request_id")==need["request_id"] for e in events())
            control=pause("positive-control.txt");check(owner_decide(control)[0]==200,"fresh owner approves one independent real executor control")
            await_value(lambda:row(control)[0]=="succeeded","positive control actually executes before cancellation tests")
            check((write/"positive-control.txt").read_text()=="CANCEL_FORBIDDEN_EFFECT","positive actual filesystem content oracle")
            (write/"positive-control.txt").write_text("CANCEL_CONTROL_SENTINEL");before=ledger.read_bytes()
            need=pause("cancel-own.txt")
            original_client=client;client="https://foreign-reference.example/metadata.json";foreign=authorize();client=original_client
            status,body=cancel(foreign,need);check(status==200 and not accepted(body) and row(need)[0]=="pending","same Principal different client/grant cannot cancel own-client pause")
            status,body=cancel(access,need)
            check(status==200 and accepted(body),"own pending MCP cancellation succeeds over actual protected HTTP")
            check(row(need)[0]=="cancelled" and json.loads(body["result"]["content"][0]["text"])["state"]=="cancelled","cancelled state durable before API success")
            await_value(lambda:cleaned(need),"actual signed scoped cancellation removes daemon pause")
            check(not accepted(cancel(access,need)[1]) and row(need)[0]=="cancelled","replayed MCP cancellation is refused")
            check(not accepted(cancel(access,{"request_id":"01J00000000000000000000000"})[1]),"unknown request cancellation refused")
            check(not accepted(cancel(access,control)[1]),"terminal completed operation cannot be cancelled or rolled back")
            check(not accepted(cancel(access,need,client_id=original_client)[1]),"caller cannot inject authority into strict cancellation arguments")
            check(owner_decide(need)[0] in (409,410),"owner approval cannot resurrect cancelled request")
            check(not(write/"cancel-own.txt").exists() and ledger.read_bytes()==before,"cancellation does not call executor or append replay fence")
            status,_=raw("/mcp",{"jsonrpc":"2.0","id":"owner-not-agent","method":"tools/call","params":{"name":"cancel_task","arguments":{"request_id":need["request_id"]}}},{"Cookie":auth,"Content-Type":"application/json"})
            check(status==401,"owner cookie is not agent cancellation authority")
            # Respect existing per-grant5 cap; do not confuse it with device16 cap.
            batch=[pause("slot-"+str(i)+".txt") for i in range(5)]
            for item in batch:check(accepted(cancel(access,item)[1]),"own pending cap entry cancellation accepted")
            await_value(lambda:all(cleaned(item) for item in batch),"all5 actual grant pause slots reclaimed by signed controls",seconds=8)
            need=pause("reclaimed-slot.txt");check(accepted(cancel(access,need)[1]),"new pause works after cap reclamation");await_value(lambda:cleaned(need),"reclaimed slot cleaned")
            for mode in ("offline-own","offline-revoked"):
                need=pause(mode+".txt")
                with sqlite3.connect(root/"gateway-state/owner.sqlite3") as db:old_count=db.execute("SELECT connection_count FROM pairing_devices WHERE device_id=?",(pins["device_id"],)).fetchone()[0]
                stop(gateway,True);time.sleep(.2);check(alive.poll() is None,"same default daemon survives cancellation transport interruption");os.kill(alive.pid,signal.SIGSTOP)
                try:
                    restart_gateway()
                    if mode=="offline-own":check(accepted(cancel(access,need)[1]),"own cancellation durably accepted while device transport offline")
                    else:
                        grant_id=json.loads(row(need)[1])["grant_id"]
                        check(request("/v1/grants/revoke","POST",{"csrf":csrf,"grant_id":grant_id},auth)[0]==200,"fresh owner revokes exact paused grant while transport offline")
                        check(cancel(access,need)[0]==401,"revoked credential cannot cancel as agent")
                finally:os.kill(alive.pid,signal.SIGCONT)
                await_value(lambda:cleaned(need),"fresh-session signed reconnect cleanup removes "+mode+" pause",seconds=12)
                with sqlite3.connect(root/"gateway-state/owner.sqlite3") as db:count=db.execute("SELECT connection_count FROM pairing_devices WHERE device_id=?",(pins["device_id"],)).fetchone()[0]
                check(count>old_count and alive.poll() is None and alive.pid==pid,"fresh monotonic proof/session cleanup keeps same actual daemon PID")
                check(not(write/(mode+".txt")).exists() and ledger.read_bytes()==before,"offline cancelled/revoked pause never executes after reconnect")
            gateway_text=(root/"gateway-state/owner-audit.jsonl").read_text();gateway_events=[json.loads(v) for v in gateway_text.splitlines()]
            check(any(e["kind"]=="approval" and e["payload"].get("request_id")==batch[0]["request_id"] and e["payload"].get("state")=="cancelled" for e in gateway_events),"independent gateway cancellation audit matches durable request/state")
            check(any(e["kind"]=="tool_read" and e["payload"].get("call_id")==need["call_id"] and e["payload"].get("result")=="paused_cancel_dispatched" for e in gateway_events),"independent fresh-session revoked-pause signed dispatch audit correlates exact call")
            check("CANCEL_FORBIDDEN_EFFECT" not in gateway_text and access not in gateway_text and "CANCEL_FORBIDDEN_EFFECT" not in (device/"owner-wss-audit/events.jsonl").read_text(),"independent gateway/device audits exclude effect content and access credential")
            check((write/"positive-control.txt").read_text()=="CANCEL_CONTROL_SENTINEL","all cancellation/reconnect paths leave previous effect unchanged")
            check(sum(e["kind"]=="tool_call" for e in events())==1,"independent audit exactly one intentional executor control")
            check((device/"pairing.json").read_bytes()==original_pins,"cancellation does not alter owner/device/gateway pins")
            print("PASS actual ALLDEFAULT own-pending cancellation/5slot reclamation/offline cancel+revoke fresh-session cleanup; OS SIGSTOP scheduling only",flush=True)
            return
        if args.daemon_kill_replay:
            # R-6 (design:1100): OS SIGKILL of the DEFAULT daemon while paused, fresh-process restart,
            # replay of the old decision. ALL DEFAULT binaries; no debug hook, no store injection.
            alive=daemon(args.daemon);access=authorize()
            def poll(need):
                status,response=rpc(access,"get_task",{"request_id":need["request_id"]})
                return status,(json.loads(response["result"]["content"][0]["text"]) if status==200 else response)
            def pause(target,oracle):
                status,response=rpc(access,"call_device_tool",{"device_id":pins["device_id"],"tool":"fs_write","intent":"write","args":{"path":target,"content":oracle}})
                need=json.loads(response["result"]["content"][0]["text"]);check(status==200 and need["error_code"]=="needs_approval" and not(write/target).exists(),"DEFAULT daemon pauses exact write "+target)
                return need
            def decide(need,decision="approve"):
                return request("/v1/approvals/"+need["request_id"]+"/decision","POST",{"csrf":csrf,"request_id":need["request_id"],"args_digest":need["args_digest"],"decision":decision},auth)
            def audit_writes(need):
                p=device/"owner-wss-audit/events.jsonl";events=[json.loads(v) for v in (p.read_text().splitlines() if p.exists() else [])]
                return sum(e["kind"]=="tool_call" and e["payload"].get("args_digest")==need["args_digest"] for e in events)
            def ledger_bytes():return ledger.read_bytes() if ledger.exists() else b""
            def enrolled():
                with sqlite3.connect(root/"gateway-state/owner.sqlite3") as db:return db.execute("SELECT count(*) FROM pairing_devices WHERE device_id=?",(pins["device_id"],)).fetchone()[0]==1
            def kill_and_restart(label):
                nonlocal alive
                old=alive.pid;stop(alive,True);check(alive.returncode==-signal.SIGKILL,"actual DEFAULT daemon SIGKILLed while paused "+label)
                return old
            baseline=ledger_bytes()
            # Case A: SIGKILL while paused with no decision; restart; the owner's late decision is refused.
            oracle_a="R6_KILLED_PAUSE_"+secrets.token_hex(12);need_a=pause("r6-killed-pause.txt",oracle_a)
            old=kill_and_restart("(no decision)");alive=daemon(args.daemon);check(alive.pid!=old,"fresh daemon OS process after SIGKILL")
            await_value(lambda:row(need_a)[0]=="cancelled","killed pause cancelled on reconnect via empty paused_request_ids",seconds=12)
            check(decide(need_a)[0] in (409,410),"late owner approve of SIGKILL-lost pause refused")
            check(poll(need_a)[1].get("state")=="cancelled","agent get_task reports killed pause cancelled")
            # Case B: SIGKILL while paused, owner approves while the daemon is dead, then restart:
            # the stored decision must NOT be replayed into the fresh process.
            oracle_b="R6_OFFLINE_APPROVE_"+secrets.token_hex(12);need_b=pause("r6-offline-approve.txt",oracle_b)
            old=kill_and_restart("(then offline approve)")
            status,_,body=decide(need_b)
            print("R6_OFFLINE_DECISION status="+str(status)+" state="+str(row(need_b)[0]),flush=True)
            check(status in (200,409,410),"owner decision while daemon dead is either durable-not-executable or refused")
            if status==200:check(not json.loads(body)["execution_available"],"offline approval reports no execution available")
            alive=daemon(args.daemon);check(alive.pid!=old,"fresh daemon OS process after second SIGKILL")
            await_value(lambda:row(need_b)[0]=="cancelled","approved-but-undelivered decision for killed pause cancelled on reconnect, not replayed",seconds=12)
            check(decide(need_b)[0] in (409,410),"replay of old approve decision refused after restart")
            time.sleep(1.0)
            check(not(write/"r6-killed-pause.txt").exists() and not(write/"r6-offline-approve.txt").exists(),"no file effect from either killed pause")
            check(audit_writes(need_a)==0 and audit_writes(need_b)==0,"independent device audit: zero writes for killed pauses")
            check(ledger_bytes()==baseline,"execution ledger unchanged by killed pauses and replayed decisions")
            # Case C: a new request works on the restarted process and executes exactly once.
            oracle_c="R6_NEW_REQUEST_"+secrets.token_hex(12);need_c=pause("r6-new-request.txt",oracle_c)
            status,_,body=decide(need_c);check(status==200,"fresh owner approves new request on restarted daemon")
            await_value(lambda:row(need_c)[0]=="succeeded","new request succeeds after SIGKILL/restart",seconds=12)
            check((write/"r6-new-request.txt").read_text()==oracle_c and poll(need_c)[1].get("state")=="succeeded","new request real effect and get_task succeeded")
            check(decide(need_c)[0] in (409,410),"replay of completed decision refused")
            time.sleep(.5);check(audit_writes(need_c)==1,"independent device audit: new request executed exactly once")
            check(enrolled() and (device/"pairing.json").read_bytes()==original_pins,"enrollment and pins survive daemon SIGKILL/restarts")
            stop(alive);print("PASS R6 daemon SIGKILL while paused: killed pauses cancelled on reconnect, offline-approved decision never replayed, replays refused, new request exactly once, enrollment survives; ALL DEFAULT binaries",flush=True)
            return
        if args.reconnect_only:
            alive=daemon(args.daemon);original_pid=alive.pid;completed=None
            def count():
                with sqlite3.connect(root/"gateway-state/owner.sqlite3") as db:return db.execute("SELECT connection_count FROM pairing_devices WHERE device_id=?",(pins["device_id"],)).fetchone()[0]
            def poll(access,need):
                status,response=rpc(access,"get_task",{"request_id":need["request_id"]})
                return status,json.loads(response["result"]["content"][0]["text"]) if status==200 else response
            for case in ("preserved","denied","policy-stale","revoked"):
                access=authorize();target="reconnect-"+case+".txt";oracle="OWNED_RECONNECT_"+secrets.token_hex(12)
                status,response=rpc(access,"call_device_tool",{"device_id":pins["device_id"],"tool":"fs_write","intent":"write","args":{"path":target,"content":oracle}})
                need=json.loads(response["result"]["content"][0]["text"]);check(status==200 and need["error_code"]=="needs_approval" and not(write/target).exists(),"default daemon pauses exact operation before transport loss")
                prior_count=count();before=ledger.read_bytes() if ledger.exists() else b""
                stop(gateway,True);time.sleep(.25)
                check(alive.poll() is None,"DEFAULT daemon remains alive after actual gateway disconnect")
                # OS scheduling only: preserve an actual offline-owner decision window.
                # The binary is DEFAULT, no debug hook or synthesized tool result.
                os.kill(alive.pid,signal.SIGSTOP)
                try:
                    restart_gateway()
                    if case=="policy-stale":policy.write_text('{"default":"deny","tiers":{"read":"allow","write":"deny"}}')
                    if case=="revoked":
                        grant_id=json.loads(row(need)[1])["grant_id"]
                        check(request("/v1/grants/revoke","POST",{"csrf":csrf,"grant_id":grant_id},auth)[0]==200,"fresh owner revokes exact grant while daemon transport offline")
                    else:
                        status,_,body=request("/v1/approvals/"+need["request_id"]+"/decision","POST",{"csrf":csrf,"request_id":need["request_id"],"args_digest":need["args_digest"],"decision":"deny" if case=="denied" else "approve"},auth)
                        check(status==200 and not json.loads(body)["execution_available"] and row(need)[0]==("denied" if case=="denied" else "approved"),"fresh owner decision is durable but cannot execute while transport offline")
                        check(not(write/target).exists(),"offline decision has zero device effect")
                finally:os.kill(alive.pid,signal.SIGCONT)
                await_value(lambda:count()>prior_count,"same DEFAULT process reauthenticates with fresh monotonic proof/counter",seconds=12)
                check(alive.poll() is None and alive.pid==original_pid,"same actual default daemon PID survives gateway restart")
                if case=="revoked":
                    check(poll(access,need)[0]==401 and row(need)[0]=="cancelled","revoked paused grant is cancelled and result inaccessible")
                    time.sleep(.15);check(not(write/target).exists() and (ledger.read_bytes() if ledger.exists() else b"")==before,"revoked reconnect cannot create effect or durable execution claim")
                elif case=="denied":
                    await_value(lambda:row(need)[0]=="denied" and json.loads(row(need)[1])["result"] is not None,"offline owner denial reaches surviving exact daemon pause")
                    check(poll(access,need)[1]["result"]["error_code"]=="approval_denied" and not(write/target).exists() and (ledger.read_bytes() if ledger.exists() else b"")==before,"denied resumed pause has no effect or execution ledger claim")
                elif case=="policy-stale":
                    await_value(lambda:row(need)[0]=="approval_stale","reconnected signed decision rechecks current device policy")
                    check(poll(access,need)[1]["result"]["result"] is None and not(write/target).exists() and ledger.read_bytes()==before,"stale resumed decision has no result/effect/ledger append")
                    check((write/completed[0]).read_text()=="AUTO_RECONNECT_SENTINEL","completed result/ACK reconnect is data-only and never repeats old write")
                    check(poll(completed[2],completed[1])[1]["result"]==json.loads(row(completed[1])[1])["result"],"existing terminal API data redelivers exactly over new process-authenticated session")
                    policy.write_text('{"default":"deny","tiers":{"read":"allow","write":"allow"}}')
                else:
                    await_value(lambda:row(need)[0]=="succeeded","surviving exact pause resumes approved once over fresh signed session")
                    check((write/target).read_text()==oracle and poll(access,need)[1]["state"]=="succeeded","real file effect and same-grant API result match resumed authorization")
                    (write/target).write_text("AUTO_RECONNECT_SENTINEL");completed=(target,need,access)
                    check(request("/v1/approvals/"+need["request_id"]+"/decision","POST",{"csrf":csrf,"request_id":need["request_id"],"args_digest":need["args_digest"],"decision":"approve"},auth)[0] in (409,410),"completed approval cannot execute twice")
                events=[json.loads(v) for v in (device/"owner-wss-audit/events.jsonl").read_text().splitlines()]
                writes=[e for e in events if e["kind"]=="tool_call" and e["payload"].get("args_digest")==need["args_digest"]]
                check(len(writes)==(1 if case=="preserved" else 0),"independent private audit exact resumed-effect count")
                check(any(e["kind"]=="transport_retry" for e in events),"private audit records bounded transport-only retry")
                print("PASS actual DEFAULT same-process auto reconnect case="+case+"; offline owner window OS SIGSTOP/CONT only",flush=True)
            # OS process loss MUST lose the pause, unlike transport loss above.
            access=authorize();target="lost-memory.txt"
            status,response=rpc(access,"call_device_tool",{"device_id":pins["device_id"],"tool":"fs_write","intent":"write","args":{"path":target,"content":"LOST_PAUSE_MUST_NOT_WRITE"}})
            need=json.loads(response["result"]["content"][0]["text"]);check(status==200 and need["error_code"]=="needs_approval","lost-memory control has real paused operation")
            before=ledger.read_bytes();stop(alive,True);alive=daemon(args.daemon)
            await_value(lambda:row(need)[0]=="cancelled","fresh OS process advertises no reconstructed pause")
            check(request("/v1/approvals/"+need["request_id"]+"/decision","POST",{"csrf":csrf,"request_id":need["request_id"],"args_digest":need["args_digest"],"decision":"approve"},auth)[0] in (409,410),"lost-pause owner decision is refused")
            check(not(write/target).exists() and ledger.read_bytes()==before,"OS-lost pause never causes effect or replay claim")
            check((device/"pairing.json").read_bytes()==original_pins,"auto reconnect and OS restart preserve original owner/device/gateway pins")
            print("PASS focused DEFAULT automatic reconnect and OS-lost-pause control; no generic MCP idempotency/fullStandard claim",flush=True)
            return
        for case in ("gateway-before-store","ack-lost","revoked-ack"):
            access=authorize();target=case+".txt";oracle="OWNED_RECOVERY_"+secrets.token_hex(16)
            control,child_control=socket.socketpair()
            try:
                initial=daemon(args.fault_daemon,child_control);child_control.close()
                status,response=rpc(access,"call_device_tool",{"device_id":pins["device_id"],"tool":"fs_write","intent":"write","args":{"path":target,"content":oracle}})
                need=json.loads(response["result"]["content"][0]["text"]);check(status==200 and need["error_code"]=="needs_approval" and not(write/target).exists(),"normal gateway pauses exact write without effect")
                replies=queue.Queue()
                def approve():
                    try:replies.put(request("/v1/approvals/"+need["request_id"]+"/decision","POST",{"csrf":csrf,"request_id":need["request_id"],"args_digest":need["args_digest"],"decision":"approve"},auth))
                    except (OSError,http.client.HTTPException):replies.put(None)
                thread=threading.Thread(target=approve);threads.append(thread);thread.start()
                for stage in ("before_claim","after_claim","after_effect","after_finish"):
                    barrier(control,stage)
                    if stage!="after_finish" or case!="gateway-before-store":control.sendall(b"G")
                if case=="gateway-before-store":
                    check(row(need)[0]=="executing","real gateway lacks terminal data before forced restart")
                    stop(gateway,True)
                else:
                    barrier(control,"after_terminal_send")
                    await_value(lambda:row(need)[0]=="succeeded","normal gateway stores terminal data before ACK can be consumed")
                stop(initial,True);thread.join(timeout=12);check(not thread.is_alive(),"exact owner HTTP thread completes")
                check((write/target).read_text()==oracle,"one actual owned file effect before crash")
                saved=json.loads(snapshot.read_text());entries=saved["entries"];check(len(entries)==1,"unconsumed ACK leaves one private durable terminal entry")
                call_id=next(iter(entries));expiry=entries[call_id]["expires_at"];digest=entries[call_id]["result"]["request_digest"]
                before=ledger.read_bytes();(write/target).write_text("RECOVERY_EFFECT_SENTINEL")
                if case=="revoked-ack":
                    grant_id=json.loads(row(need)[1])["grant_id"]
                    check(request("/v1/grants/revoke","POST",{"csrf":csrf,"grant_id":grant_id},auth)[0]==200,"fresh owner revokes exact executing grant before recovery restart")
                restart_gateway();restarted=daemon(args.daemon)
                status,response=rpc(access,"get_task",{"request_id":need["request_id"]})
                if case=="revoked-ack":
                    check(status==401,"revoked client cannot recover persisted terminal data")
                    time.sleep(.15);check(call_id in json.loads(snapshot.read_text())["entries"],"revoked context gets no deletion ACK")
                else:
                    await_value(lambda:not json.loads(snapshot.read_text())["entries"],"terminal ACK-loss replay drained cached data")
                    status,response=rpc(access,"get_task",{"request_id":need["request_id"]})
                    check(status==200 and json.loads(response["result"]["content"][0]["text"])["state"]=="succeeded","same-live-grant gets durable terminal result after real gateway+daemon restart")
                    check(json.loads(response["result"]["content"][0]["text"])["result"]==entries[call_id]["result"],"API redelivery equals exact original terminal result")
                    check(row(need)[0]=="succeeded" and json.loads(row(need)[1])["needs"]["expires_at"]==expiry,"durable original expiry unchanged after ACK")
                    stop(restarted);restarted=daemon(args.daemon)
                    check(rpc(access,"get_task",{"request_id":need["request_id"]})[0]==200,"duplicate fresh-session ACK is data-only/idempotent")
                check(ledger.read_bytes()==before and (write/target).read_text()=="RECOVERY_EFFECT_SENTINEL","restarts/redelivery never repeat effect or append execution ledger")
                check(snapshot.stat().st_mode&0o777==0o600 and ledger.stat().st_mode&0o777==0o600,"private durable cache and ledger")
                if case=="revoked-ack":
                    entry=json.loads(snapshot.read_text())["entries"][call_id];check(entry["expires_at"]==expiry and entry["result"]["request_digest"]==digest,"retained data original expiry/digest never renewed")
                audit=(device/"owner-wss-audit/events.jsonl").read_text();events=[json.loads(v) for v in audit.splitlines()]
                check(sum(e["kind"]=="tool_call" and e["payload"].get("call_id")==call_id for e in events)==1,"independent private audit exactly one real write")
                check(oracle not in audit and access not in audit,"audit excludes content and access credential")
                acked=any(e["kind"]=="terminal_data_acked" and e["payload"].get("call_id")==call_id for e in events)
                check(acked==(case!="revoked-ack"),"independent device ACK receipt only under live authority")
                gateway_audit=(root/"gateway-state/owner-audit.jsonl").read_text();gateway_events=[json.loads(v) for v in gateway_audit.splitlines()]
                if case=="ack-lost":check(any(e["kind"]=="tool_read" and e["payload"].get("call_id")==call_id and e["payload"].get("result")=="terminal_ack_replayed" for e in gateway_events),"independent signed gateway ACK replay audit correlates exact call")
                check(oracle not in gateway_audit and access not in gateway_audit,"gateway audit excludes content and access credential")
                stop(restarted);print("PASS native gateway/daemon restart case="+case+"; initial daemon DEBUG synchronization only; all gateways and restarts DEFAULT",flush=True)
            finally:
                control.close();child_control.close()
        check((device/"pairing.json").read_bytes()==original_pins,"real restarts/recovery leave original owner/device/gateway pins unchanged")
        print("PASS focused native terminal recovery; no generic reconnect/idempotency/fullStandard claim",flush=True)
    finally:
        for thread in threads:thread.join(timeout=12)
        for p in reversed(children):
            stop(p)
            if p.stdout:p.stdout.close()
            print("OWN_RESOURCE stopped recovery child pid="+str(p.pid),flush=True)
