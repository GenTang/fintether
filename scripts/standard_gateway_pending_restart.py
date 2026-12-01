"""Original R-7: real NORMAL binaries, five durable live pauses, no SQL writes.
One native run only; expiry waits the real ten-minute signed deadline (NOT soak).
"""
import hashlib,http.client,json,os,subprocess,threading,time,uuid
from standard_native_process import failure_record
from standard_execution_ledger_oracle import parse_completed,expected_claims,expired_replay_refused

def run(c):
    check=c['check'];root=c['root'];device=c['device'];write=c['write'];ledger=c['ledger'];request=c['request'];rpc=c['rpc'];row=c['row'];await_value=c['await_value'];pins=c['pins'];gateway=c['gateway'];auth=c['auth'];csrf=c['csrf'];children=c['children'];gate=None
    before={n:(device/n).read_bytes() for n in ('pairing.json','device.key') if (device/n).exists()}
    access=c['authorize']();secrets=[access,auth,c['password'],pins['device_token']];capture=[]
    alive=c['daemon'](c['args'].daemon)
    def drain():
        while True:
            b=alive.stdout.read(4096)
            if not b:return
            if sum(map(len,capture))<65536:capture.append(b)
    reader=threading.Thread(target=drain,daemon=True);reader.start()
    def sql(q,a=()):
        import sqlite3
        with sqlite3.connect(root/'gateway-state/owner.sqlite3') as db:return db.execute(q,a).fetchall()
    def value(response):
        status,data=response;check(status==200,'actual resource-authorized MCP response');return json.loads(data['result']['content'][0]['text'])
    def ledger_bytes():return ledger.read_bytes() if ledger.exists() else b''
    def events():return [json.loads(x) for x in (device/'owner-wss-audit/events.jsonl').read_text().splitlines()]
    def pause(i):
        call={'device_id':pins['device_id'],'tool':'fs_write','intent':'write','call_id':str(uuid.uuid4()),'args':{'path':'r7-'+str(i)+'.txt','content':'R7_EXACT_APPROVED_'+str(i)}}
        need=value(rpc(access,'call_device_tool',call));check('sha256:'+hashlib.sha256(json.dumps(call['args'],sort_keys=True,separators=(',',':')).encode()).hexdigest()==need.get('args_digest'),'exact real-call argument digest matches signed pause');check(need.get('error_code')=='needs_approval','real distinct normal-daemon pause '+str(i));check(not(write/call['args']['path']).exists(),'no unauthorized file before owner decision');return call,need
    def decide(need):return request('/v1/approvals/'+need['request_id']+'/decision','POST',{'csrf':csrf,'request_id':need['request_id'],'args_digest':need['args_digest'],'decision':'approve'},auth)[0]
    def kill():
        nonlocal gateway
        gateway.kill();gateway.wait(timeout=5);check(gateway.returncode==-9,'exact owned gateway SIGKILL, not graceful shutdown');print('OWN_RESOURCE stopped SIGKILL R7 gateway pid='+str(gateway.pid),flush=True)
    def restart():
        nonlocal gate,gateway,auth,csrf
        gate=subprocess.Popen(c['command'],env=c['env'],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE);gateway=gate;children.append(gate);print('OWN_RESOURCE started NORMAL R7 gateway pid='+str(gate.pid),flush=True)
        end=time.monotonic()+10
        while True:
            if gate.poll() is not None:raise AssertionError('R7 normal gateway exited')
            try:request('/owner/login');break
            except (OSError,http.client.HTTPException):
                if time.monotonic()>end:raise AssertionError('R7 normal gateway unavailable') from None
                threading.Event().wait(.03)
        _,headers,page=request('/owner/login');pre=c['cookie'](headers,'__Host-ft_login');status,headers,_=request('/owner/login','POST',{'csrf':c['hidden'](page,'csrf'),'password':c['password']},pre);check(status==303,'fresh independent owner authentication after real restart');auth=c['cookie'](headers,'__Host-ft_owner');secrets.append(auth);_,_,page=request('/owner',cookie=auth);csrf=c['hidden'](page,'csrf')
    try:
        paused=[pause(i) for i in range(5)];check(len({n['request_id'] for _,n in paused})==5,'five distinct actual paused identities, not duplicate redelivery')
        check(sql('SELECT state,count(*) FROM standard_approvals GROUP BY state')==[('pending',5)],'independent exactly five durable real pending rows');check(ledger_bytes()==b'' and list(write.iterdir())==[],'private execution ledger and file tree effect-free before crash');check(sum(e['kind']=='needs_approval' for e in events())==5,'independent daemon audit proves five real live pauses')
        authority=sql('SELECT * FROM agent_grants');families=sql('SELECT * FROM oauth_families');connections=sql('SELECT connection_count FROM pairing_devices WHERE device_id=?',(pins['device_id'],))[0][0];kill();restart()
        await_value(lambda:sql('SELECT connection_count FROM pairing_devices WHERE device_id=?',(pins['device_id'],))[0][0]>connections,'same daemon authenticated reconnect after SIGKILL',12)
        check(alive.poll() is None and all(row(n)[0]=='pending' for _,n in paused),'same live daemon retains all five pauses; gateway loses none');check(sql('SELECT * FROM agent_grants')==authority and sql('SELECT * FROM oauth_families')==families,'independent grant/family authority unchanged by restart')
        for call,need in paused:
            check(value(rpc(access,'get_task',{'request_id':need['request_id']}))['state']=='pending_approval','API reports durable pending without implicit continuation');check(decide(need)==200,'fresh owner decides original pending identity before its signed TTL');await_value(lambda:row(need)[0]=='succeeded','exact approved operation completes once');check((write/call['args']['path']).read_text()==call['args']['content'],'independent exact approved file effect')
        saved=ledger_bytes();device_key=sql('SELECT public_key FROM pairing_devices WHERE device_id=?',(pins['device_id'],))[0][0];expected=expected_claims(device_key,[(call,need,json.loads(row(need)[1])) for call,need in paused]);check(len(parse_completed(saved,expected))==5,'strict header/hash-chain/matched successful claims prove exactly five expected call/request/nonce identities');check(sum(e['kind']=='tool_call' for e in events())==5 and sum(e['kind']=='needs_approval' for e in events())==5,'daemon audit five executions and no reconstructed pauses')
        for call,need in paused:
            (write/call['args']['path']).write_text('CONTROLLED_NO_DUPLICATE_SENTINEL');terminal=value(rpc(access,'get_task',{'request_id':need['request_id']}))['result']['result'];check(value(rpc(access,'call_device_tool',call))==terminal,'duplicate after restart returns exact cached result, not execution');check(decide(need) in (409,410),'repeat owner decision refused')
        check(ledger_bytes()==saved and all(p.read_text()=='CONTROLLED_NO_DUPLICATE_SENTINEL' for p in write.iterdir()),'controlled sentinels and ledger show zero duplicate effect')
        print('R7_PHASE five real pauses survived SIGKILL; all five fresh owner approvals executed exactly once; duplicate sentinels unchanged',flush=True)
        expired_call,expired=pause(5);check(ledger_bytes()==saved,'sixth actual pause has no effect');kill();restart();check(row(expired)[0]=='pending','sixth real pause also survives bounded gateway restart');deadline=expired['expires_at'];print('R7_REAL_EXPIRY_WAIT signed_remaining_seconds='+str(round((deadline-int(time.time()*1000))/1000,2)),flush=True)
        # pairing_work uses clock.now()*1000; cross that canonical strict
        # greater-than cutoff too, not only the subsecond local wall clock.
        while int(time.time())*1000<=deadline:
            remaining=(deadline-int(time.time()*1000))/1000;threading.Event().wait(min(60,max(.01,remaining+.05)));check(alive.poll() is None,'same owned daemon alive during exact signed-TTL observation');print('R7_REAL_EXPIRY_PROGRESS remaining_seconds='+str(max(0,round((deadline-int(time.time()*1000))/1000,2))),flush=True)
        kill();restart();status,_,payload=request('/v1/approvals/'+expired['request_id'],cookie=auth);check(status==200 and json.loads(payload)['state']=='expired','owner API reports terminal expired after real signed TTL');task=value(rpc(access,'get_task',{'request_id':expired['request_id']}));check(task.get('error_code')=='timed_out' and task.get('state')=='expired','agent get_task reports timed_out/expired after signed TTL per design §5.4');check(decide(expired)==410,'fresh owner cannot approve expired original request');check(row(expired)[0]=='expired','independent durable expired row');replayed=value(rpc(access,'call_device_tool',expired_call));print('R7_EXPIRED_REPLAY '+json.dumps({'error_code':replayed.get('error_code')}),flush=True);check(expired_replay_refused(replayed),'expired original claim gets existing static dispatch denial, never replacement pause/terminal execution')
        check(not(write/expired_call['args']['path']).exists() and ledger_bytes()==saved,'expired call has zero file or ledger effect');check(all((device/n).read_bytes()==v for n,v in before.items()),'original private trust/key/pins preserved across both crashes');check(sum(e['kind']=='tool_call' for e in events())==5 and sum(e['kind']=='needs_approval' for e in events())==6,'final audit five approved effects, six real pauses, no reconstructed lost work')
        audit=(root/'gateway-state/owner-audit.jsonl').read_text()+(device/'owner-wss-audit/events.jsonl').read_text();check(all(v not in audit for v in secrets) and 'R7_EXACT_APPROVED_' not in audit,'gateway/device audit excludes credentials and write content')
        if c['args'].default_evidence:c['args'].default_evidence.write_text(json.dumps({'kind':'R-7 normal native Mac L2 single iteration','real_pending_before_SIGKILL':5,'approved_effects':5,'expired_effects':0,'real_signed_expiry_elapsed':True,'ledger_records':10,'approved_effects_in_ledger':5,'ledger_sha256':hashlib.sha256(saved).hexdigest(),'synthetic_rows':0,'limits':'NOT50iterations/AC7/fullOSmatrix/browser/fullStandard; private reference OAuth client, not actual embedding OS store'},indent=2)+'\n')
        print('PASS R7 normal five-pending SIGKILL/restart plus real signed expiry; independent authority/pins/API/file/nonempty ledger/audit',flush=True)
    finally:
        natural_status=alive.poll();c['stop'](alive);reader.join(timeout=2)
        diagnostic=failure_record(alive,secrets=secrets);print('R7_DAEMON_FINAL_STATUS '+json.dumps({'natural_status_before_cleanup':natural_status,'returncode':diagnostic['returncode'],'stderr':diagnostic['stderr']}),flush=True)
        if c['args'].default_evidence:
            out=c['args'].default_evidence;out.with_suffix('.ledger').write_bytes(ledger_bytes());out.with_suffix('.observations.json').write_text(json.dumps({'daemon_audit_kinds':[e['kind'] for e in events()],'approval_states':sql('SELECT request_id,state FROM standard_approvals'),'ledger_sha256':hashlib.sha256(ledger_bytes()).hexdigest(),'gateway_audit_sha256':hashlib.sha256((root/'gateway-state/owner-audit.jsonl').read_bytes()).hexdigest()},indent=2)+'\n')
        if gate:
            record=failure_record(gate,secrets=secrets);print('R7_GATEWAY_FINAL_STATUS '+json.dumps({k:record[k] for k in ('returncode','forced_cleanup','stderr')}),flush=True)
