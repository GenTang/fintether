"""Owned normal pair/WSS -> production daemon Bootstrap IPC -> default API.
Actual reference broker/tool execution; hostile helper/storage probes labelled."""
import base64,hashlib,http.client,json,os,re,secrets,select,socket,sqlite3,stat,subprocess,time,urllib.parse
from pathlib import Path

def run(c):
    root=c['root'];state=c['state'];first=c['first'];origin=c['origin'];check=c['check'];request=c['request'];env=c['env'];auth=c['auth'];csrf=c['csrf'];process=c['process'];pids=[];sensitive=c['diagnostic_secrets'];sensitive.extend([state['device_token'],auth,auth.split('=',1)[1]])
    client='https://default-owner.invalid/app.json';mcp='https://default-owner.invalid/mcp.json';redirect='https://default-owner.invalid/callback';signer=c['args'].gateway.resolve().parent/'examples/owner-bootstrap-proof';dbpath=root/'gateway-state/owner.sqlite3'
    def api(path,body,token=None,owner=False,extra=None):
        conn=http.client.HTTPSConnection('localhost',c['public_port'],context=c['tls'],timeout=10);h={'Content-Type':'application/json','Connection':'close'}
        if token:h['Authorization']='Bearer '+token
        if owner:h.update({'Cookie':auth,'Origin':origin,'X-CSRF-Token':csrf})
        h.update(extra or {})
        try:conn.request('POST',path,json.dumps(body),h);r=conn.getresponse();return r.status,r.read().decode()
        finally:conn.close()
    check(api('/v1/oauth/clients',{'client_id':mcp,'client_name':'owned default MCP client','redirect_uris':[redirect,'http://127.0.0.1:54673/callback']},owner=True)[0]==200,'MCP client separately preregistered by fresh owner')
    def login():
        nonlocal auth,csrf
        _,headers,page=request('/owner/login');pre=c['cookie'](headers,'__Host-ft_login');status,headers,_=request('/owner/login','POST',{'csrf':c['hidden'](page,'csrf'),'password':c['password']},pre);check(status==303,'fresh owner sign-in after gateway restart');auth=c['cookie'](headers,'__Host-ft_owner');_,_,page=request('/owner',cookie=auth);csrf=c['hidden'](page,'csrf');sensitive.extend([auth,auth.split('=',1)[1]])
    def access():
        q={'response_type':'code','client_id':client,'redirect_uri':redirect,'resource':origin+'/v1','scope':'owner.enroll owner.grants','code_challenge':base64.urlsafe_b64encode(hashlib.sha256(b'x'*43).digest()).decode().rstrip('='),'code_challenge_method':'S256','state':'owned-default-state-12345'}
        status,_,page=request('/oauth/authorize?'+urllib.parse.urlencode(q),cookie=auth);check(status==200,'actual owner-app authorization')
        status,headers,_=request('/oauth/owner-consent','POST',{'csrf':c['hidden'](page,'csrf'),'request_id':c['hidden'](page,'request_id'),'decision':'approve'},auth);check(status==303,'fresh explicit owner-app consent')
        code=dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(next(v for k,v in headers if k.lower()=='location')).query))['code'];sensitive.append(code)
        status,_,body=request('/oauth/token','POST',{'grant_type':'authorization_code','client_id':client,'redirect_uri':redirect,'resource':origin+'/v1','code':code,'code_verifier':'x'*43},native=True);check(status==200,'owner-only S256 token exchange');token=json.loads(body)['access_token'];sensitive.append(token);return token
    token=access()
    def ipc(data,payload):
        directory=first if data['device_id']==state['device_id'] else second
        endpoint=directory/'proof.sock'
        check(endpoint.is_socket(),'production daemon exposes purpose-limited private IPC (behavioral RED if absent)')
        m=endpoint.stat();check(stat.S_IMODE(m.st_mode)==0o600 and m.st_uid==os.geteuid(),'IPC endpoint exact OS owner and0600')
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as sock:
            sock.settimeout(3);sock.connect(str(endpoint));sock.sendall(json.dumps(payload).encode());sock.shutdown(socket.SHUT_WR);raw=b''
            while True:
                block=sock.recv(4096)
                if not block:break
                raw+=block
                assert len(raw)<=8192
        return json.loads(raw)
    ipc_negatives=[]
    def body(data,scope=('fs_read','fs_write'),alter=None,seed=None):
        status,raw=api('/v1/devices/challenge',{},token);check(status==200,'fresh owner nonce');challenge=json.loads(raw);nonce=challenge['nonce'];sensitive.append(nonce)
        payload={'purpose':'bootstrap','gateway_origin':origin,'public_key_hex':'','binding':{'nonce':nonce,**{k:data['owner'][k] for k in ('tenant_id','issuer','subject')},'mcp_client_id':mcp,'grant_mode':'current_device_default'},'iat':int(time.time()*1000)}
        if alter:payload.update(alter)
        if seed is None and alter is None:
            request_body={'purpose':'bootstrap','audience':origin+'/v1','gateway_origin':origin,'gateway_public_key':data['gateway_public_key'],'device_id':data['device_id'],'owner':data['owner'],'mcp_client_id':mcp,'nonce':nonce,'expires_at':challenge['expires_at']}
            if not ipc_negatives:
                for field,value in [('purpose','enroll'),('gateway_origin','https://wrong.invalid'),('gateway_public_key','00'*32),('device_id','wrong-device'),('audience',origin+'/mcp'),('owner',{**data['owner'],'subject':'wrong-owner'}),('mcp_client_id','http://wrong.invalid'),('nonce',''),('expires_at',int(time.time()*1000)-1),('expires_at',int(time.time()*1000)+240000),('arbitrary_bytes','do not sign')]:
                    denied=ipc(data,{**request_body,field:value});check(denied=={'error':'proof_refused'},'IPC wrong purpose/context/expiry/unknown-field denied: '+field)
                ipc_negatives.append(True)
            proof=ipc(data,request_body);check('device_key_proof' in proof and set(proof)=={'device_key_proof','device_public_key_hex'},'actual daemon signs only Bootstrap proof; no key/token export')
            check(ipc(data,request_body)=={'error':'proof_refused'},'same live daemon refuses duplicate nonce signing')
        else:
            # Hostile wire-only signatures are explicitly fixture-generated, not IPC positives.
            seed=seed or (first/'device.key').read_bytes().hex();sensitive.append(seed)
            signed=subprocess.run([str(signer)],input=json.dumps({'seed_hex':seed,'payload':payload}),capture_output=True,text=True,env=env,check=True);proof=json.loads(signed.stdout)
        sensitive.append(proof['device_key_proof']);proof.update({'platform':'server','display_name':'owned default fixture','mcp_client_id':mcp,'scope':list(scope),'grant_mode':'current_device_default'});return proof
    read=root/'default-read';write=root/'default-write';read.mkdir(mode=0o700);write.mkdir(mode=0o700);(read/'oracle.txt').write_bytes(b'UNCHANGED_DEFAULT_FILE\n');policy=root/'default-policy.json';policy.write_text('{"default":"deny","tiers":{"read":"allow","write":"allow"}}');policy.chmod(0o600)
    pin_before=(first/'pairing.json').read_bytes();key_before=(first/'device.key').read_bytes();sensitive.append(key_before.hex());second=root/'device-default-second';status,_=c['run_pair'](second,c['mint']());check(status==0,'second actual owned daemon paired');other=json.loads((second/'pairing.json').read_text());oldproof=[];saved={};newgate=[]
    def sql(query,args=()):
        with sqlite3.connect(dbpath) as db:return db.execute(query,args).fetchall()
    def write_sql(query,args=()):
        with sqlite3.connect(dbpath) as db:db.execute(query,args)
    # Storage-only synthetic family rows: NOT broker-issued credentials or a
    # real default-token execution claim. They test atomic revocation effects.
    family_narrow='aa9-default-family-narrow';family_disable='aa9-default-family-disable'
    def during_both():
        if c['args'].default_unbound_proof or c['args'].default_unbound_enroll:
            from standard_unbound_proof import run
            run(c,api,token,mcp,sensitive)
            return
        proof=body(state);oldproof.append(proof);status,raw=api('/v1/integrations/bootstrap',proof,token)
        check(status==200,'normal gateway creates default from actual enrolled current daemon key (old501 RED)')
        a=json.loads(raw);saved['a']=a;
        from standard_default_broker import Broker,execute
        def fresh(grant):
            status,raw=api('/v1/integrations/bootstrap',body(state),token);check(status==200 and json.loads(raw)['grant_id']==grant,'fresh actual IPC bootstrap for exact broker grant receipt')
        broker=Broker(c,mcp,lambda path:request(path,cookie=auth),fresh,check,sensitive);saved['broker']=broker
        if c['args'].owner_shell_contract:
            from standard_owner_shell_journey import run
            run(c,api,body,token,mcp,broker,a,read,write,sql,sensitive)
            return
        if c['args'].default_emergency_unpair:
            from standard_emergency_unpair import run
            run(c,api,token,mcp,broker,a,read,write,sql,sensitive)
            return
        if c['args'].default_pending_cancel:
            from standard_default_pending import run
            run(c,api,body,token,mcp,broker,a,other,read,write,sql,sensitive)
            return
        broker.issue(a['grant_id'],fresh=False,probe=True)
        saved['broker_pair']=broker.issue(a['grant_id'])
        saved['ledger']=execute(broker,c,read,write,token)
        saved['broker_pair']=broker.rotate()
        broker.issue(a['grant_id'],expire=True)
        check(a['device_id']==state['device_id'] and a['grant_kind']=='current_device_default' and a['scope']==['fs_read','fs_write'],'exact current device singleton and advertised safe tool scope')
        check(not any(k in a for k in ('access_token','refresh_token','device_token')),'default grant is not a credential')
        check(api('/v1/integrations/bootstrap',proof,token)[0]==401,'consumed proof cannot recreate default')
        status,raw=api('/v1/integrations/bootstrap',body(state),token);check(status==200 and json.loads(raw)['grant_id']==a['grant_id'],'duplicate fresh proof reuses one default ID')
        write_sql('INSERT INTO oauth_families VALUES(?,?,?,?,0)',(family_narrow,a['grant_id'],mcp,int(time.time()*1000)+600000))
        write_sql("CREATE TRIGGER aa9_default_fault BEFORE INSERT ON default_grant_events WHEN NEW.kind='default_narrowed' BEGIN SELECT RAISE(ABORT,'owned default rollback probe'); END")
        check(api('/v1/integrations/bootstrap',body(state,('fs_read',)),token)[0]==503,'owned deterministic SQL fault fails closed after attempted narrowing')
        check(json.loads(sql('SELECT scope FROM agent_grants WHERE grant_id=?',(a['grant_id'],))[0][0])==['fs_read','fs_write'] and sql('SELECT revoked FROM oauth_families WHERE id=?',(family_narrow,))==[(0,)],'transaction rolls back grant scope and synthetic family revocation together')
        write_sql('DROP TRIGGER aa9_default_fault')
        status,raw=api('/v1/integrations/bootstrap',body(state,('fs_read',)),token);check(status==200 and json.loads(raw)['scope']==['fs_read'],'fresh explicit request narrows after independently proven rollback');broker.denied(saved['broker_pair'],'narrowed default');saved['disable_pair']=broker.issue(a['grant_id']);check(broker.rpc('list_devices',{})[0]==200,'fresh narrowed default credential works before disable')
        check(sql('SELECT revoked FROM oauth_families WHERE id=?',(family_narrow,))==[(1,)],'scope narrowing atomically revokes synthetic family (not broker credential proof)')
        status,raw=api('/v1/integrations/bootstrap',body(state),token);check(status==200 and json.loads(raw)['scope']==['fs_read'],'bootstrap never widens narrowed default')
        check(api('/v1/integrations/bootstrap',body(state,seed=secrets.token_hex(32)),token)[0]==403,'different unpaired key cannot name current device')
        check(api('/v1/integrations/bootstrap',body(state,alter={'gateway_origin':'https://wrong.invalid'}),token)[0]==401,'wrong signed origin denied')
        status,raw=api('/v1/integrations/bootstrap',body(other),token);check(status==200,'second current daemon default created');b=json.loads(raw);saved['b']=b;check(b['grant_id']!=a['grant_id'] and b['device_id']==other['device_id'],'defaults separate per device')
        status,raw=api('/v1/grants',{'client_id':mcp,'device_ids':[state['device_id']],'scope':['fs_read']},owner=True);check(status==201,'explicit grant remains separately creatable');explicit=json.loads(raw);check(explicit['grant_id']!=a['grant_id'] and explicit['grant_kind']=='explicit','explicit grant never aliases default')
        write_sql('INSERT INTO oauth_families VALUES(?,?,?,?,0)',(family_disable,a['grant_id'],mcp,int(time.time()*1000)+600000))
        check(api('/v1/grants/revoke',{'grant_id':a['grant_id']},owner=True)[0]==200,'fresh owner explicitly disables default')
        check(sql('SELECT revoked FROM oauth_families WHERE id=?',(family_disable,))==[(1,)],'disable atomically revokes synthetic family; no actual default token issued')
        status,raw=api('/v1/integrations/bootstrap',body(state),token);check(status==409 and json.loads(raw)['error']=='default_grant_disabled','tombstone prevents automatic re-enable');broker.denied(saved['disable_pair'],'disabled default')
        status,raw=api('/v1/integrations/bootstrap',body(other),token);check(status==200 and json.loads(raw)['grant_id']==b['grant_id'],'other device default unaffected by disable')
        check(sql('SELECT disabled FROM device_defaults WHERE device_id=?',(state['device_id'],))==[(1,)],'independent durable disabled row')
        check(sql('SELECT revoked FROM agent_grants WHERE grant_id=?',(a['grant_id'],))[0][0] is not None,'independent old default grant revoked')
        check(sql('SELECT revoked FROM agent_grants WHERE grant_id=?',(explicit['grant_id'],))==[(None,)],'explicit grant unaffected by default disable')
    def during_a():
        if c['args'].default_emergency_unpair:during_both()
        else:c['run_connect'](second,during=during_both,read_config=(read,policy),write_root=write)
    try:
        c['run_connect'](first,during=during_a,read_config=(read,policy),write_root=write)
        if c['args'].owner_shell_contract or c['args'].default_emergency_unpair or c['args'].default_pending_cancel or c['args'].default_unbound_proof or c['args'].default_unbound_enroll:return
        process.terminate();process.wait(timeout=5);check(process.poll() is not None,'owned original gateway stopped before restart')
        gate=subprocess.Popen(c['command'],env=env,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE);newgate.append(gate);pids.append(gate.pid);print('OWN_RESOURCE restarted default gateway pid='+str(gate.pid),flush=True)
        deadline=time.monotonic()+10
        while True:
            if gate.poll() is not None:raise RuntimeError('owned restarted gateway exited')
            try:request('/owner/login');break
            except (OSError,http.client.HTTPException):
                if time.monotonic()>deadline:raise RuntimeError('owned restart timeout') from None
                time.sleep(.02)
        check(api('/v1/integrations/bootstrap',oldproof[0],token)[0]==401,'restart never revives old token/proof');login();token=access()
        def after_restart():
            a=saved['a'];status,raw=api('/v1/integrations/bootstrap',body(state),token);check(status==409 and json.loads(raw)['error']=='default_grant_disabled','disabled tombstone persists across actual gateway restart')
            proof=body(state);request_body={'grant_id':a['grant_id'],'confirm':'reenable_default','proof':proof}
            check(api('/v1/grants/default/reenable',request_body,token)[0]==401,'owner-app bearer cannot self-reenable disabled default')
            check(api('/v1/grants/default/reenable',request_body,owner=True,extra={'X-CSRF-Token':'wrong'})[0]==403,'re-enable requires fresh owner CSRF, no caller approved boolean')
            if c['args'].default_reenable_ui:
                from standard_default_reenable_ui import reenable
                status,raw=reenable(c,api,body,state,a,token,auth,csrf,sql,check,proof)
            else:status,raw=api('/v1/grants/default/reenable',request_body,owner=True)
            check(status==200,'fresh explicit owner cookie CSRF plus current device proof reenables')
            new=json.loads(raw);check(new['grant_id']!=a['grant_id'] and new['scope']==['fs_read'],'reenable creates fresh grant without widening ceiling')
            check(api('/v1/grants/default/reenable',request_body,owner=True)[0]==401,'reenable proof nonce single use')
            check(sql('SELECT revoked FROM agent_grants WHERE grant_id=?',(a['grant_id'],))[0][0] is not None,'reenable never unrevokes old grant')
            check(sql('SELECT COUNT(*) FROM agent_grants WHERE grant_id=? AND revoked IS NULL',(new['grant_id'],))==[(1,)],'exact one new active default grant')
            check((first/'pairing.json').read_bytes()==pin_before and (first/'device.key').read_bytes()==key_before,'actual device owner/gateway pins and key unchanged')
            saved['broker'].denied(saved['disable_pair'],'re-enabled default keeps old authority dead')
            saved['broker'].issue(new['grant_id'],fresh=False)
            check(saved['broker'].rpc('list_devices',{})[0]==200,'new explicit re-enabled default receives fresh broker authority')
            saved['reenabled']=new
        c['run_connect'](first,during=after_restart,read_config=(read,policy),write_root=write)
        crash_proof=[]
        def crash_after_proof():
            proof=body(state,('fs_read',));status,raw=api('/v1/integrations/bootstrap',proof,token)
            check(status==200 and json.loads(raw)['grant_id']==saved['reenabled']['grant_id'],'real daemon IPC before SIGKILL only reuses exact default')
            crash_proof.append(proof);child=c['active_daemon']['child'];child.kill();child.wait(timeout=5)
            check((first/'proof.sock').is_socket(),'SIGKILL leaves owned socket; restart must safely recover it')
        c['run_connect'](first,during=crash_after_proof,read_config=(read,policy),write_root=write,expect_kill=True)
        def after_daemon_crash():
            check(api('/v1/integrations/bootstrap',crash_proof[0],token)[0]==401,'consumed gateway nonce/proof remains refused after daemon crash')
            status,raw=api('/v1/integrations/bootstrap',body(state,('fs_read',)),token)
            check(status==200 and json.loads(raw)['grant_id']==saved['reenabled']['grant_id'],'normal daemon restarts through crash-left socket and fresh IPC proof reuses default')
        c['run_connect'](first,during=after_daemon_crash,read_config=(read,policy),write_root=write)
        check(not (first/'proof.sock').exists() and not (second/'proof.sock').exists(),'graceful daemon exit removes only its own IPC endpoint')
        daemon_logs=[]
        for directory,data in [(first,state),(second,other)]:
            raw=(directory/'owner-wss-audit/events.jsonl').read_text();daemon_logs.append(raw)
            records=[json.loads(line) for line in raw.splitlines() if line]
            signed=[r for r in records if r['kind']=='keyproof_signed']
            context={'audience':origin+'/v1','device_id':data['device_id'],'device_public_key':data['device_public_key'],'gateway_origin':origin,'gateway_public_key':data['gateway_public_key'],**data['owner'],'mcp_client_id':mcp}
            digest='sha256:'+hashlib.sha256(b'fintether-bootstrap-ipc-context-v1\0'+json.dumps(context,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()
            check(bool(signed) and all(r['payload']['purpose']=='bootstrap' and r['payload']['device_id']==data['device_id'] and r['payload']['context_digest']==digest and r['payload']['mcp_client_id']==mcp for r in signed),'independent daemon audit hashed full-context binding; §10 correlation device_id is kept')
        check((read/'oracle.txt').read_bytes()==b'UNCHANGED_DEFAULT_FILE\n' and (write/'broker-effect.txt').read_text()=='DO_NOT_REPEAT_DEFAULT_EFFECT' and list(write.iterdir())==[write/'broker-effect.txt'],'independent default read oracle and single broker-write sentinel unchanged through lifecycle')
        check((first/'execution-ledger/history.jsonl').read_bytes()==saved['ledger'],'independent approved-write ledger unchanged through default narrow/disable/re-enable/restarts')
        check(sql("SELECT count(DISTINCT id) FROM oauth_families WHERE id NOT LIKE 'aa9-%'")[0][0]==4,'independent four real gateway-issued broker families, separate from two synthetic storage probes')
        check(sql('SELECT count(*) FROM standard_approvals')[0][0]==1,'independent durable approval oracle exactly one actual default write pause')
        tool_events=[json.loads(line)['kind'] for line in (first/'owner-wss-audit/events.jsonl').read_text().splitlines()]
        check(tool_events.count('tool_call')==2 and tool_events.count('needs_approval')==1,'independent daemon audit exactly one default read/write and one canonical pause')
        audit=(root/'gateway-state/owner-audit.jsonl').read_text();check('default_grant' in audit,'independent default API audit events');check('OWNED_DEFAULT_BROKER_WRITE' not in audit+''.join(daemon_logs) and 'UNCHANGED_DEFAULT_FILE' not in audit+''.join(daemon_logs),'independent owner/daemon audit excludes actual file contents')
        check(all(v not in audit+''.join(daemon_logs) for v in sensitive),'no collected credentials/proof/key seed/raw nonce in owner or daemon audit')
        if c['args'].default_evidence:c['args'].default_evidence.write_text(json.dumps({'kind':'normal gateway+real daemon pairing/WSS+production per-user Bootstrap IPC; actual daemon SIGKILL/stale-socket restart; reference broker real OAuth and actual default read/approved write; no production FinDesk/secure-store claim','defaults':{k:{x:v[x] for x in ('device_id','grant_id','scope','grant_kind')} for k,v in saved.items() if k in ('a','b','reenabled')},'gateway_pids':[c['process'].pid]+pids,'mutation_effects':1,'trusted_owner_reenable_html_http':c['args'].default_reenable_ui,'browser_proof':False,'storage_probe':'two synthetic oauth_families rows/owned abort trigger separately labelled; four additional real token-endpoint-issued broker families and one actual default pause/write','proof_limits':'production IPC positives actual; fixture helper only hostile wire signatures; actual loopback reference broker OAuth/default read/write; synthetic family probes separate; no FinDesk/OS secure-store claim'},indent=2)+'\n')
    finally:
        if 'broker' in saved:saved['broker'].close()
        for gate in newgate:
            if gate.poll() is None:gate.terminate()
            try:gate.wait(timeout=5)
            except subprocess.TimeoutExpired:gate.kill();gate.wait(timeout=5)
            if gate.stderr:gate.stderr.close()
            print('OWN_RESOURCE stopped default gateway pid='+str(gate.pid),flush=True)
