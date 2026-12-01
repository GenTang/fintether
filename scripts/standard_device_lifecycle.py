"""Normal signed device termination driven by fresh owner HTTP, not store injection."""
import base64,hashlib,http.client,json,os,secrets,select,sqlite3,subprocess,time,urllib.parse

def run(c):
    root,args,request,check,origin,device=[c[k] for k in ('root','args','request','check','origin','first')]
    auth,csrf=c['auth'],c['csrf'];client='https://reference.example/device-lifecycle.json';redirect='http://127.0.0.1:54672/callback';children=[]
    def raw(path,value,access=None):
        x=http.client.HTTPSConnection('localhost',c['public_port'],context=c['tls'],timeout=12);h={'Content-Type':'application/json','Connection':'close'}
        if access:h['Authorization']='Bearer '+access
        else:h|={'Origin':origin,'Cookie':auth,'X-CSRF-Token':csrf}
        try:x.request('POST',path,json.dumps(value),h);r=x.getresponse();data=r.read();return r.status,json.loads(data) if r.status==200 else None
        finally:x.close()
    def rpc(access,name,arguments):return raw('/mcp',{'jsonrpc':'2.0','id':'lifecycle-reference','method':'tools/call','params':{'name':name,'arguments':arguments}},access)
    def body(r):return json.loads(r[1]['result']['content'][0]['text'])
    def authorize(pins):
        check(raw('/v1/oauth/clients',{'client_id':client,'client_name':'Unverified lifecycle reference','redirect_uris':[redirect]})[0]==200,'fresh owner registers exact client')
        verifier=secrets.token_urlsafe(48);state=secrets.token_urlsafe(24);fields={'response_type':'code','client_id':client,'redirect_uri':redirect,'resource':origin+'/mcp','scope':'fintether.device','state':state,'code_challenge':base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('='),'code_challenge_method':'S256'}
        status,_,page=request('/oauth/authorize?'+urllib.parse.urlencode(fields),cookie=auth);check(status==200,'explicit OAuth consent before or after re-pair')
        status,headers,_=request('/oauth/consent','POST',{'csrf':csrf,'request_id':c['hidden'](page,'request_id'),'device_id':pins['device_id'],'scope':'fs_read fs_write','decision':'approve'},auth);check(status==303,'owner explicitly consents new exact enrollment grant')
        q=urllib.parse.parse_qs(urllib.parse.urlsplit(next(v for k,v in headers if k.lower()=='location')).query);check(q['state']==[state] and q['iss']==[origin],'reference callback binding')
        status,_,payload=request('/oauth/token','POST',{'grant_type':'authorization_code','client_id':client,'redirect_uri':redirect,'resource':origin+'/mcp','code':q['code'][0],'code_verifier':verifier},native=True);check(status==200,'real PKCE access/refresh credential');return json.loads(payload)
    read=root/'lifecycle-read';write=root/'lifecycle-write';read.mkdir(mode=0o700);write.mkdir(mode=0o700);(read/'oracle.txt').write_text('OWNER_DEVICE_LIFECYCLE_READ');policy=root/'lifecycle-policy.json';policy.write_text('{"default":"deny","tiers":{"read":"allow","write":"allow"}}');policy.chmod(0o600)
    def connect():
        p=subprocess.Popen([str(args.daemon.resolve()),'connect','--data-dir',str(device),'--read-root',str(read),'--write-root',str(write),'--policy-file',str(policy)],env=c['env']|{'FINTETHER_TLS_CA_FILE':str(c['cert'])},stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL);children.append(p);print('OWN_RESOURCE lifecycle DEFAULT daemon pid='+str(p.pid),flush=True)
        data=b'';end=time.monotonic()+10
        while b'Owner-authenticated WSS connected' not in data:
            if p.poll() is not None or time.monotonic()>end:raise RuntimeError('actual lifecycle daemon did not connect')
            if select.select([p.stdout],[],[],.05)[0]:data+=os.read(p.stdout.fileno(),4096)
        check(True,'actual signed pinned daemon connected');return p
    def sql(query,values=()):
        with sqlite3.connect(root/'gateway-state/owner.sqlite3') as db:return db.execute(query,values).fetchone()[0]
    original_key=(device/'device.key').read_bytes()
    try:
        for action in ('unpair','revoke'):
            pins=json.loads((device/'pairing.json').read_text());creds=authorize(pins);p=connect()
            check('OWNER_DEVICE_LIFECYCLE_READ' in json.dumps(body(rpc(creds['access_token'],'call_device_tool',{'device_id':pins['device_id'],'tool':'fs_read','intent':'read','args':{'path':'oracle.txt'}}))),'real owned read control before owner removal')
            target=action+'-must-not-execute.txt';need=body(rpc(creds['access_token'],'call_device_tool',{'device_id':pins['device_id'],'tool':'fs_write','intent':'write','args':{'path':target,'content':'FORBIDDEN_LIFECYCLE_EFFECT'}}));check(need.get('error_code')=='needs_approval' and not(write/target).exists(),'actual canonical write pause before owner removal')
            path='/v1/devices/'+action;fields={'csrf':csrf,'device_id':pins['device_id'],'confirm':action}
            check(request(path,'POST',fields)[0]==401,'anonymous cannot change enrollment')
            check(raw(path,{'device_id':pins['device_id'],'confirm':action},creds['access_token'])[0]==401,'agent token cannot remove device')
            check(request(path,'POST',fields|{'csrf':'wrong'},auth)[0]==403,'owner device action CSRF enforced')
            check(request(path,'POST',fields|{'confirm':'not-confirmed'},auth)[0]==400,'explicit correct action confirmation required')
            check(request(path,'POST',fields,auth)[0]==200,'actual fresh owner confirmed '+action+' HTTP commits')
            check(rpc(creds['access_token'],'get_task',{'request_id':need['request_id']})[0]==401,'old device grant access immediately refused')
            check(request('/oauth/token','POST',{'grant_type':'refresh_token','client_id':client,'resource':origin+'/mcp','refresh_token':creds['refresh_token']},native=True)[0]==400,'old refresh family revoked')
            out,_=p.communicate(timeout=10)
            from collections import Counter
            from pathlib import Path
            audit_path=device/'owner-wss-audit/events.jsonl'
            kinds=Counter(json.loads(line)['kind'] for line in audit_path.read_text().splitlines())
            diagnostic={'action':action,'exit':p.returncode,'signed_clear_message':b'Authenticated enrollment ended; pairing credentials cleared' in out,'pins_absent':not(device/'pairing.json').exists(),'daemon_audit_kinds':dict(kinds),'durable_terminal_reason':sql('SELECT reason FROM pairing_terminal WHERE device_id=?',(pins['device_id'],)),'mutation_ledger_absent':not(device/'execution-ledger/history.jsonl').exists(),'pending_effect_absent':not(write/target).exists()}
            evidence_dir=Path(os.environ['FINTETHER_LIFECYCLE_EVIDENCE']) if os.environ.get('FINTETHER_LIFECYCLE_EVIDENCE') else root/'lifecycle-evidence'
            evidence_dir.mkdir(parents=True,exist_ok=True)
            evidence=evidence_dir/('terminal-'+str(p.pid)+'.json');evidence.write_text(json.dumps(diagnostic,indent=2))
            print('LIFECYCLE_TERMINAL '+json.dumps({'action':action,'exit':p.returncode,'signed_clear_message':b'Authenticated enrollment ended; pairing credentials cleared' in out,'pins_absent':not(device/'pairing.json').exists()}),flush=True)
            check(p.returncode==0 and b'Authenticated enrollment ended; pairing credentials cleared' in out and not(device/'pairing.json').exists(),'actual signed '+action+' stops daemon and clears pins/token')
            check((device/'device.key').read_bytes()==original_key,'authenticated removal retains device private key')
            check(sql('SELECT state=\'cancelled\' FROM standard_approvals WHERE request_id=?',(need['request_id'],))==1 and not(write/target).exists(),'independent canonical cancellation and zero pending effect')
            check(sql('SELECT count(*) FROM pairing_devices')==0 and sql('SELECT count(*) FROM pairing_revoked')==(1 if action=='revoke' else 0),'durable enrollment removed; only compromise permanently denylists key')
            check(request('/v1/approvals/'+need['request_id']+'/decision','POST',{'csrf':csrf,'request_id':need['request_id'],'args_digest':need['args_digest'],'decision':'approve'},auth)[0]==410,'fresh owner cannot revive removed device pending call')
            if action=='unpair':
                status,_=c['run_pair'](device,c['mint']());check(status==0 and (device/'device.key').read_bytes()==original_key,'benign unpair same key re-pairs ONLY with fresh owner code and local confirmation')
                check(rpc(creds['access_token'],'list_devices',{})[0]==401,'re-pair cannot resurrect old token/grant')
        # Compromised key cannot re-enroll; decline rotation preserves identity.
        status,_=c['run_pair'](device,c['mint'](),rotation='n');check(status!=0 and not(device/'pairing.json').exists() and (device/'device.key').read_bytes()==original_key,'revoked old key refused; declined rotation cannot create new enrollment')
        status,_=c['run_pair'](device,c['mint'](),rotation='yes');check(status==0 and (device/'device.key').read_bytes()!=original_key,'explicit revoked-key rotation creates new device key before confirmed re-pair')
        check(sql("SELECT count(*) FROM pairing_events WHERE kind='device_unpaired'")==1 and sql("SELECT count(*) FROM pairing_events WHERE kind='device_revoked'")==1,'independent durable lifecycle audit exactly once each')
        events=[json.loads(line) for line in (device/'owner-wss-audit/events.jsonl').read_text().splitlines()]
        check(sum(e['kind']=='tool_call' for e in events)==2 and sum(e['kind']=='needs_approval' for e in events)==2,'independent daemon exactly2read controls/2actual pauses/no forbidden write')
        check(not list(write.iterdir()) and not(device/'execution-ledger/history.jsonl').exists(),'owned write directory and durable mutation ledger have zero forbidden effects')
    finally:
        for p in children:
            if p.poll() is None:p.terminate()
            p.wait(timeout=5);p.stdout.close();print('OWN_RESOURCE stopped lifecycle daemon pid='+str(p.pid),flush=True)
