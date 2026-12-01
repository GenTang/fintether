"""Real direct primitive -> private daemon pin -> WSS/default/broker execution."""
import json,sqlite3,time,subprocess
from standard_default_broker import Broker,execute

def finish(c,directory,api,token,mcp,sensitive):
    check=c['check'];pins=directory/'pairing.json';before=pins.read_bytes();key_before=(directory/'device.key').read_bytes();state=json.loads(before);sensitive.append(state['device_token']);check(pins.stat().st_mode&0o777==0o600,'actual daemon publishes private0600 pins')
    check(state['owner']==c['state']['owner'] and state['gateway_origin']==c['origin'] and state['gateway_public_key']==c['state']['gateway_public_key'],'authenticated direct TLS response pins exact confirmed owner/origin/key')
    def sql(q,args=()):
        with sqlite3.connect(c['root']/'gateway-state/owner.sqlite3') as db:return db.execute(q,args).fetchall()
    check(sql('SELECT count(*) FROM pairing_devices WHERE device_id=?',(state['device_id'],))==[(1,)],'independent actual direct enrollment durable row')
    check(sql('SELECT count(*) FROM agent_grants')==[(0,)],'direct primitive alone creates no default grant before live admission')
    read=c['root']/'default-read';write=c['root']/'default-write';policy=c['root']/'default-policy.json'
    def ipc(request):
        import socket
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
            s.settimeout(3);s.connect(str(directory/'proof.sock'));s.sendall(json.dumps(request).encode());s.shutdown(socket.SHUT_WR);data=b''
            while True:
                b=s.recv(4096)
                if not b:break
                data+=b;assert len(data)<=8192
        return json.loads(data)
    def proof():
        status,raw=api('/v1/devices/challenge',{},token);check(status==200,'fresh owner-app nonce after direct enrollment');n=json.loads(raw);sensitive.append(n['nonce'])
        r={'purpose':'bootstrap','audience':c['origin']+'/v1','gateway_origin':c['origin'],'gateway_public_key':state['gateway_public_key'],'device_id':state['device_id'],'owner':state['owner'],'mcp_client_id':mcp,'nonce':n['nonce'],'expires_at':n['expires_at']}
        signed=ipc(r);check('device_key_proof' in signed,'fresh normal paired WSS daemon proof after pin adoption');sensitive.append(signed['device_key_proof'])
        return signed|{'platform':'server','display_name':'real direct enrolled device','mcp_client_id':mcp,'scope':['fs_read','fs_write'],'grant_mode':'current_device_default'}
    def connected():
        p=proof();status,raw=api('/v1/integrations/bootstrap',p,token);check(status==200,'actual previously unbound device receives default only after real signed WSS');g=json.loads(raw)
        check(g['device_id']==state['device_id'] and g['scope']==['fs_read','fs_write'],'exact singleton actual direct-enrolled default')
        def fresh(grant):
            status,raw=api('/v1/integrations/bootstrap',proof(),token);check(status==200 and json.loads(raw)['grant_id']==grant,'fresh current direct-enrolled broker receipt')
        b=Broker(c,mcp,lambda path:c['request'](path,cookie=c['auth']),fresh,check,sensitive)
        try:
            b.issue(g['grant_id'],fresh=False)
            bc=c|{'state':state,'first':directory};ledger=execute(b,bc,read,write,token)
            build=json.loads(sql('SELECT build FROM pairing_session_builds WHERE device_id=?',(state['device_id'],))[0][0])
            old_hash=sql('SELECT token_hash FROM pairing_devices WHERE device_id=?',(state['device_id'],))
            check(api('/v1/enroll/direct',{'proof':proof(),'daemon':build},token)[0] in (403,409),'already-bound direct request cannot rotate or replace current session')
            check(sql('SELECT token_hash FROM pairing_devices WHERE device_id=?',(state['device_id'],))==old_hash and pins.read_bytes()==before,'independent existing device credential/pins unchanged by duplicate direct attempt')
            denied={'proof':proof(),'daemon':build}
            check(api('/v1/devices/revoke',{'device_id':state['device_id']},owner=True)[0]==400,'actual compromise revoke refuses missing explicit confirmation')
            revoked_at=time.monotonic()
            check(api('/v1/devices/revoke',{'device_id':state['device_id'],'confirm':'revoke'},owner=True)[0]==200,'actual owner explicitly revokes compromised direct-enrolled key')
            check(api('/v1/enroll/direct',denied,token)[0]==403,'current compromise denylist blocks direct reenrollment with actual fresh key proof')
            b.denied(b.pair,'compromised direct-enrolled device')
            check((directory/'execution-ledger/history.jsonl').read_bytes()==ledger and (write/'broker-effect.txt').read_text()=='DO_NOT_REPEAT_DEFAULT_EFFECT','independent real file/ledger unchanged through direct duplicate/revoke refusal')
            child=c['active_daemon']['child']
            def snapshot():
                try:current_pin=pins.read_bytes()
                except FileNotFoundError:current_pin=None
                kinds=[json.loads(line)['kind'] for line in (directory/'owner-wss-audit/events.jsonl').read_text().splitlines()]
                return {'elapsed_s':round(time.monotonic()-revoked_at,3),'pid':child.pid,'pid_is_expected_directory':str(directory) in child.args,'exit':child.poll(),'pins_exist':current_pin is not None,'pins_match_before':current_pin==before,'device_rows':sql('SELECT count(*) FROM pairing_devices WHERE device_id=?',(state['device_id'],))[0][0],'denylist_rows':sql('SELECT count(*) FROM pairing_revoked WHERE public_key=?',(state['device_public_key'],))[0][0],'terminal_reason':sql('SELECT reason FROM pairing_terminal WHERE device_id=?',(state['device_id'],)),'audit_kinds':{k:kinds.count(k) for k in set(kinds)}}
            early_timeout=False;diagnostic={'before':snapshot()}
            try:
                terminal,errors=child.communicate(timeout=8)
            except subprocess.TimeoutExpired:
                early_timeout=True;diagnostic['after_drained_8s']=snapshot()
                # Observation ONLY of this same process; no second request/mutation.
                try:terminal,errors=child.communicate(timeout=10)
                except subprocess.TimeoutExpired:
                    diagnostic['observation_deadline']=snapshot()
                    evidence=c['args'].default_evidence or (c['root']/'direct-terminal-diagnostic.json')
                    evidence.write_text(json.dumps(diagnostic,indent=2)+'\n')
                    print('DIRECT_TERMINAL_DIAGNOSTIC '+json.dumps(diagnostic),flush=True)
                    raise
            diagnostic['after']=snapshot();diagnostic.update({'early_timeout':early_timeout,'stdout_bytes':len(terminal),'stderr_bytes':len(errors),'signed_clear':b'Authenticated enrollment ended; pairing credentials cleared' in terminal})
            evidence=c['args'].default_evidence or (c['root']/'direct-terminal-diagnostic.json');evidence.write_text(json.dumps(diagnostic,indent=2)+'\n')
            print('DIRECT_TERMINAL_DIAGNOSTIC '+json.dumps(diagnostic),flush=True)
            check(not early_timeout,'signed compromise terminal meets existing8s check even while output pipes are drained')
            check(child.returncode==0 and diagnostic['signed_clear'] and not pins.exists(),'actual signed compromise terminal completes before generic fixture teardown')
            check((directory/'device.key').read_bytes()==key_before and not (directory/'proof.sock').exists(),'signed compromise cleanup retains denylisted device identity and removes its owned signing endpoint')
        finally:b.close()
    c['run_connect'](directory,during=connected,read_config=(read,policy),write_root=write)
    audit=(directory/'owner-wss-audit/events.jsonl').read_text();check('direct_enrollment_adoption' in audit and 'OWNED_DEFAULT_BROKER_WRITE' not in audit and all(x not in audit for x in sensitive),'independent adoption audit excludes all collected credentials/content')
    if c['args'].default_evidence:c['args'].default_evidence.write_text(json.dumps({'kind':'actual normal unbound daemon productionIPC authenticatedTLS direct-enroll+privatepins/WSS/default/referencebroker/read+approvedwrite','effects':1,'fixture_signer':False,'synthetic_rows':0,'partial_failure':'server enrollment and local pin publication are not a distributed transaction; no grant before WSS/fresh default, uncertain enrollment never retried','limits':'reference owner HTTP/broker, not browser/FinDesk/OSsecurestore; broader fault/crossowner/retention gates open'},indent=2)+'\n')
