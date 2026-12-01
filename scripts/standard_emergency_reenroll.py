"""Continuation of actual emergency unpair: independent operator authority + ordinary
explicit pair into NEW owned private state. Reference broker memory-only, no browser.
No synthetic credential rows or old-key signature can authorize the new authority.
"""
import base64,errno,hashlib,http.client,json,os,pty,re,select,signal,socket,stat,subprocess,termios,time,urllib.parse,uuid
from standard_default_broker import Broker
from standard_native_process import recovery_directory,proof_exchange

def run(c,gateway,start,login,late,old_broker,mcp,old_grant,creds,read,write,sql,sensitive,old_pins,old_ledger,sentinel,principal,old_key):
    check=c['check'];request=c['request'];base=c['root']/'gateway-state';origin=c['origin'];old=c['first'];receipt=base/'gateway-signing.recovery';new=recovery_directory(c['root']);broker=None;success=False
    def stop(p):
        if p.poll() is None:p.terminate()
        try:p.wait(timeout=5)
        except subprocess.TimeoutExpired:p.kill();p.wait(timeout=5)
        print('OWN_RESOURCE stopped independent-recovery gateway pid='+str(p.pid),flush=True)
    def console(password=None,confirm='REKEY'):
        master,slave=pty.openpty();tty=termios.tcgetattr(slave);p=subprocess.Popen([str(c['args'].gateway.resolve()),'--gateway-key-recover','--data-dir',str(base),'--owner-origin',origin],stdin=slave,stdout=slave,stderr=slave,env=c['env'],close_fds=True);print('OWN_RESOURCE started independent-recovery console pid='+str(p.pid),flush=True)
        data=bytearray();i=0;prompts=[b'Current owner password: ',b'Type REKEY to create independent gateway authority: '];values=[(password if password is not None else c['password']).encode(),confirm.encode()]
        try:
            end=time.monotonic()+12
            while p.poll() is None:
                if time.monotonic()>end:raise RuntimeError('independent recovery terminal timed out')
                if select.select([master],[],[],.03)[0]:
                    try:data.extend(os.read(master,4096))
                    except OSError as e:
                        if e.errno!=errno.EIO:raise
                if i<2 and prompts[i] in data:
                    if i==0:check(not(termios.tcgetattr(slave)[3]&termios.ECHO),'new authority independently authenticates owner with hidden password')
                    os.write(master,values[i]+b'\n');i+=1
            check(values[0] not in data and termios.tcgetattr(slave)==tty,'independent recovery hides password and restores terminal on every exit')
            return p.returncode
        finally:
            if p.poll() is None:p.kill();p.wait(timeout=5)
            os.close(master);os.close(slave);print('OWN_RESOURCE stopped independent-recovery console pid='+str(p.pid),flush=True)
    def untouched():
        check(all((old/n).read_bytes()==v for n,v in old_pins.items()),'original immutable trust context/private device key/proof never overwritten by independent recovery')
        check((old/'execution-ledger/history.jsonl').read_bytes()==old_ledger and (write/'broker-effect.txt').read_bytes()==sentinel and not(write/'emergency-pending.txt').exists(),'old nonempty execution ledger/baseline effect retained; cancelled old write never resurrects')
        check((base/'gateway-signing.key').read_bytes()==old_key and sql('SELECT tenant_id,issuer,subject FROM local_owner')==principal,'original gateway private material and exact full owner retained')
        check(sql('SELECT disabled FROM device_defaults WHERE grant_id=?',(old_grant['grant_id'],))==[(1,)] and sql('SELECT count(*) FROM oauth_families WHERE grant_id=? AND revoked=0',(old_grant['grant_id'],))==[(0,)],'old default tombstone/real credential family remain durably disabled/revoked')
    def old_refused():
        p=subprocess.Popen([str(c['args'].daemon.resolve()),'connect','--data-dir',str(old),'--read-root',str(read),'--policy-file',str(c['root']/'default-policy.json'),'--write-root',str(write)],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=c['env']|{'FINTETHER_TLS_CA_FILE':str(c['cert'])});print('OWN_RESOURCE started independent-recovery stale-context daemon pid='+str(p.pid),flush=True)
        try:
            out,_=p.communicate(timeout=10);check(p.returncode!=0 and b'Owner-authenticated WSS connected' not in out,'old compromised anchor cannot bless or TOFU-connect to independent new authority')
        finally:
            if p.poll() is None:p.kill();p.wait(timeout=5)
            print('OWN_RESOURCE stopped independent-recovery stale-context daemon pid='+str(p.pid),flush=True)
    try:
        auth,csrf=login();remaining=sql('SELECT device_id FROM pairing_devices');check(len(remaining)>0,'fixture retains second real enrollment to prove unpair-all recovery guard')
        stop(gateway);check(console()!=0 and not receipt.exists(),'explicit fresh owner cannot recover while any existing enrollment remains')
        gateway=start();auth,csrf=login()
        for (device_id,) in remaining:check(request('/v1/devices/unpair','POST',{'csrf':csrf,'device_id':device_id,'confirm':'unpair'},auth)[0]==200,'fresh independent owner explicitly unpairs remaining fixture enrollment')
        check(sql('SELECT count(*) FROM pairing_devices')==[(0,)],'all prior enrollments durably ended before new authority')
        stop(gateway);check(console(password='wrong-recovery-fixture-password')!=0 and not receipt.exists(),'wrong independent owner password cannot publish new authority');check(console(confirm='no')!=0 and not receipt.exists(),'no explicit REKEY confirmation cannot publish new authority')
        check(console()==0 and receipt.is_file(),'normal offline binary provisions independent private authority with fresh owner proof and explicit confirmation')
        receipt_bytes=receipt.read_bytes();rec=json.loads(receipt_bytes);new_material=base/('gateway-recovery-'+rec['generation']+'.key');sensitive.append(new_material.read_bytes().hex());check(stat.S_IMODE(receipt.stat().st_mode)==0o600 and stat.S_IMODE(new_material.stat().st_mode)==0o600,'new authority receipt and key private0600')
        check('signature' not in rec and rec['owner']==dict(zip(('tenant_id','issuer','subject'),principal[0])),'recovery receipt full owner binding uses independent local operator proof, no compromised-key signature')
        check(console()!=0 and receipt.read_bytes()==receipt_bytes,'active recovered authority cannot silently rekey again or overwrite immutable emergency history')
        gateway=start();auth,csrf=login();metadata=json.loads(request('/.well-known/fintether-gateway-keys')[2]);check(metadata['keys'][0]['signing_key_id']==rec['next_key_id'] and metadata['keys'][0]['status']=='active','normal gateway selects independent authority after restart, public discovery is observation only');old_refused();untouched();old_broker.denied(creds,'new independent authority before new enrollment');late(auth,csrf)
        def mint():
            status,_,page=request('/v1/enroll/mint','POST',{'csrf':csrf},auth);check(status==200,'fresh independently authenticated owner mints one-time local re-enrollment code');return re.search(r'<strong>([0-9A-Z-]{19})</strong>',page).group(1)
        code=mint();check(c['run_pair'](old,code)[0]!=0,'ordinary pair refuses overwriting original trust context even with fresh code');untouched()
        declined=c['root']/'device-declined-independent-recovery';check(c['run_pair'](declined,mint(),answer='no')[0]!=0 and not(declined/'pairing.json').exists(),'independent new anchor requires explicit local human confirmation')
        check(c['run_pair'](new,mint())[0]==0,'actual normal pair explicitly accepts fresh owner code/new authority into NEW private context');data=json.loads((new/'pairing.json').read_text());sensitive.extend([data['device_token'],(new/'device.key').read_bytes().hex()]);check(data['owner']==json.loads((old/'pairing.json').read_text())['owner'] and data['device_id']!=c['state']['device_id'] and data['device_public_key']!=c['state']['device_public_key'],'new device key/ID with unchanged full owner; never revive prior enrollment');check(data['gateway_public_key']==rec['next_public_key'] and data['gateway_public_key']!=c['state']['gateway_public_key'],'new context explicitly pins independent new root, not old signature/public discovery')
        for name in ('pairing.json','device.key'):check(stat.S_IMODE((new/name).stat().st_mode)==0o600,'new private local confirmation artifact0600: '+name)
        client='https://default-owner.invalid/app.json';redirect='https://default-owner.invalid/callback'
        def access():
            q={'response_type':'code','client_id':client,'redirect_uri':redirect,'resource':origin+'/v1','scope':'owner.enroll owner.grants','code_challenge':base64.urlsafe_b64encode(hashlib.sha256(b'x'*43).digest()).decode().rstrip('='),'code_challenge_method':'S256','state':'owned-independent-recovery-state'}
            status,_,page=request('/oauth/authorize?'+urllib.parse.urlencode(q),cookie=auth);check(status==200,'new independent session actual owner-app authorization');status,headers,_=request('/oauth/owner-consent','POST',{'csrf':c['hidden'](page,'csrf'),'request_id':c['hidden'](page,'request_id'),'decision':'approve'},auth);check(status==303,'fresh explicit owner-app consent after independent authority')
            code=dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(next(v for k,v in headers if k.lower()=='location')).query))['code'];sensitive.append(code);status,_,raw=request('/oauth/token','POST',{'grant_type':'authorization_code','client_id':client,'redirect_uri':redirect,'resource':origin+'/v1','code':code,'code_verifier':'x'*43},native=True);check(status==200,'real owner-app S256 credential for independent new context');token=json.loads(raw)['access_token'];sensitive.append(token);return token
        owner_token=access()
        def api(path,body):
            conn=http.client.HTTPSConnection('localhost',c['public_port'],context=c['tls'],timeout=12)
            try:conn.request('POST',path,json.dumps(body),{'Content-Type':'application/json','Authorization':'Bearer '+owner_token});r=conn.getresponse();return r.status,json.loads(r.read())
            finally:conn.close()
        def bootstrap():
            status,ch=api('/v1/devices/challenge',{});check(status==200,'fresh post-recovery owner nonce for production daemon IPC');sensitive.append(ch['nonce']);payload={'purpose':'bootstrap','audience':origin+'/v1','gateway_origin':origin,'gateway_public_key':data['gateway_public_key'],'device_id':data['device_id'],'owner':data['owner'],'mcp_client_id':mcp,'nonce':ch['nonce'],'expires_at':ch['expires_at']};endpoint=new/'proof.sock';check(endpoint.is_socket() and stat.S_IMODE(endpoint.stat().st_mode)==0o600,'actual independently re-enrolled daemon private production signing IPC')
            proof=proof_exchange(endpoint,payload);check(set(proof)=={'device_key_proof','device_public_key_hex'},'new key signs purpose-limited production Bootstrap proof, no key export');sensitive.append(proof['device_key_proof']);proof.update({'platform':'server','display_name':'owned independent recovery','mcp_client_id':mcp,'scope':['fs_read','fs_write'],'grant_mode':'current_device_default'});status,grant=api('/v1/integrations/bootstrap',proof);check(status==200,'new independently enrolled device obtains fresh current-device default');return grant
        new_call={'device_id':data['device_id'],'tool':'fs_write','intent':'write','call_id':str(uuid.uuid4()),'args':{'path':'independent-recovery-effect.txt','content':'FRESH_INDEPENDENT_APPROVED_EFFECT'}};new_ledger=new/'execution-ledger/history.jsonl';saved={}
        def first_connected():
            nonlocal broker
            grant=bootstrap();check(grant['grant_id']!=old_grant['grant_id'],'new independent default is not resurrected old grant');saved['grant']=grant
            def fresh(expected):check(bootstrap()['grant_id']==expected,'same live new context only refreshes its own default receipt')
            nc=c|{'state':data,'first':new};broker=Broker(nc,mcp,lambda path:request(path,cookie=auth),fresh,check,sensitive);broker.issue(grant['grant_id'],fresh=False);check('UNCHANGED_DEFAULT_FILE' in json.dumps(broker.value(broker.rpc('call_device_tool',{'device_id':data['device_id'],'tool':'fs_read','intent':'read','args':{'path':'oracle.txt'}}))),'actual fresh broker credential reads through new authority WSS/daemon')
            old_broker.denied(creds,'new default active');check(broker.begin(old_grant['grant_id'])[0]==403,'fresh owner/new broker cannot authorize revoked old default')
            pause=broker.value(broker.rpc('call_device_tool',new_call));check(pause.get('error_code')=='needs_approval' and not(write/'independent-recovery-effect.txt').exists(),'fresh write remains paused with zero new effects until explicit new approval');untouched();late(auth,csrf)
            check(request('/v1/approvals/'+pause['request_id']+'/decision','POST',{'csrf':csrf,'request_id':pause['request_id'],'args_digest':pause['args_digest'],'decision':'approve'},auth)[0]==200,'fresh owner approves only canonical new-context write');result=broker.value(broker.rpc('get_task',{'request_id':pause['request_id']}));check(result.get('execution_available') is True and (write/'independent-recovery-effect.txt').read_bytes()==b'FRESH_INDEPENDENT_APPROVED_EFFECT','actual normal new daemon executes exactly fresh approved effect');saved.update(pause=pause,ledger=new_ledger.read_bytes(),result=result);(write/'independent-recovery-effect.txt').write_bytes(b'DO_NOT_REPEAT_INDEPENDENT_EFFECT');check(bool(saved['ledger']),'fresh independent execution ledger nonempty');untouched()
        c['run_connect'](new,during=first_connected,read_config=(read,c['root']/'default-policy.json'),write_root=write);new_pins={n:(new/n).read_bytes() for n in ('pairing.json','device.key','trusted-gateway-roster.json')};stop(gateway);gateway=start();auth,csrf=login();owner_token=access();old_refused();old_broker.denied(creds,'independent recovery second restart');late(auth,csrf)
        def reconnected():
            check(broker.rpc('list_devices',{})[0]==200,'actually issued fresh broker credential usable after new authority/daemon persistent restart');check('UNCHANGED_DEFAULT_FILE' in json.dumps(broker.value(broker.rpc('call_device_tool',{'device_id':data['device_id'],'tool':'fs_read','intent':'read','args':{'path':'oracle.txt'}}))),'persistent independently enrolled daemon reconnects and reads normally');result=broker.value(broker.rpc('get_task',{'request_id':saved['pause']['request_id']}));check(result==saved['result'],'completed get_task retains exactly the cached result; execution_available means result exists, not permission to execute');check(broker.value(broker.rpc('call_device_tool',new_call))==saved['result']['result']['result'],'completed duplicate call returns original data only after restart');check(new_ledger.read_bytes()==saved['ledger'] and (write/'independent-recovery-effect.txt').read_bytes()==b'DO_NOT_REPEAT_INDEPENDENT_EFFECT','controlled fresh-effect sentinel and nonempty ledger unchanged by cached result and duplicate call after reconnect');check(all((new/n).read_bytes()==new_pins[n] for n in ('pairing.json','device.key')),'new independently confirmed root/owner/device pins survive restart exactly');cached=json.loads((new/'trusted-gateway-roster.json').read_text());previous=json.loads(new_pins['trusted-gateway-roster.json']);check(cached['context']==previous['context'] and cached['welcome']['envelope']['call_id']!=previous['welcome']['envelope']['call_id'] and cached['welcome']['envelope']['ts_unix_ms']>=previous['welcome']['envelope']['ts_unix_ms'],'durable new-context roster refresh uses fresh authenticated session and monotonic high-water');untouched();late(auth,csrf)
        c['run_connect'](new,during=reconnected,read_config=(read,c['root']/'default-policy.json'),write_root=write)
        events=[json.loads(x) for x in (base/'owner-audit.jsonl').read_text().splitlines()];check(sum(e['kind']=='gateway_emergency_new_authority' for e in events)>=2,'independent chained owner new-authority attempt/result audit');check(sql("SELECT count(*) FROM oauth_events WHERE kind='gateway_independent_recovery'")==[(1,)],'one durable recovery invalidation event, no successful active-authority rekey replay');check(receipt.read_bytes()==receipt_bytes,'immutable recovery receipt survives restarts unchanged')
        if c['args'].default_evidence:c['args'].default_evidence.write_text(json.dumps({'kind':'actual normal full emergency: issued broker + baseline approved nonempty ledger + real pending -> independent revocation/UI unpair-all -> fresh owner offline REKEY -> explicit local new private pair -> production IPC/default broker/read/approved write -> gateway/daemon restart','baseline_approved_effects':1,'effects_during_reset':0,'fresh_post_reset_approved_effects':1,'synthetic_families':0,'old_ledger_sha256':hashlib.sha256(old_ledger).hexdigest(),'new_ledger_sha256':hashlib.sha256(saved['ledger']).hexdigest(),'old_pins_sha256':{n:hashlib.sha256(v).hexdigest() for n,v in old_pins.items()},'new_pins_sha256':{n:hashlib.sha256(v).hexdigest() for n,v in new_pins.items()},'private_recovery_receipt_sha256':hashlib.sha256(receipt_bytes).hexdigest(),'old_key_access_refresh_default_pending_late_approval_refused':True,'limits':'Standard OS-operator TCB; no hardened anti-OS-owner rollback; reference memory-only broker NOT production secure-store integration; HTTP owner flow NOT browser proof; fullStandard OPEN'},indent=2)+'\n')
        success=True;return gateway
    finally:
        if broker:broker.close()
        if not success:stop(gateway)
