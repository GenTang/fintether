"""Second real owned activation cycle; original pairing trust never changes."""
import json,hashlib,subprocess,time,http.client

def run_second(c,gateway,public,learned):
    request,check=c['request'],c['check'];device=c['first'];cache=device/'trusted-gateway-roster.json';stale=cache.read_bytes()
    _,headers,page=request('/owner/login');pre=c['cookie'](headers,'__Host-ft_login')
    status,headers,_=request('/owner/login','POST',{'csrf':c['hidden'](page,'csrf'),'password':c['password']},pre)
    check(status==303,'fresh real owner login after first gateway restart')
    auth=c['cookie'](headers,'__Host-ft_owner');_,_,page=request('/owner',cookie=auth);csrf=c['hidden'](page,'csrf')
    base=c['root']/'gateway-state';first_activation=(base/'gateway-signing.activation').read_bytes();old_deadlines={k['signing_key_id']:k['not_after'] for k in public[1:]}
    status,_,body=request('/v1/gateway-keys/prepare','POST',{'csrf':csrf,'confirm':'prepare'},auth)
    check(status==200,'second successor explicitly prepared under current authenticated authority')
    preparation=json.loads(body)['keys'];pending=next(k for k in preparation if k['status']=='overlapping')
    check(len(preparation)==3 and preparation[0]==public[0],'current and previous retirement survive second preparation')
    for k in preparation[1:]:
        if k['signing_key_id'] in old_deadlines:check(k['not_after']==old_deadlines[k['signing_key_id']],'older retirement deadline never widened during preparation')
    c['run_connect'](device,during=lambda:learned(preparation))
    status,_,body=request('/v1/gateway-keys/activate','POST',{'csrf':csrf,'confirm':'activate','successor_id':pending['signing_key_id']},auth)
    check(status==200,'fresh owner activates second previously learned successor')
    active=json.loads(body)['keys'];check(active[0]['signing_key_id']==pending['signing_key_id'] and len(active)==3,'second current signer and both finite retired keys')
    for k in active[1:]:
        if k['signing_key_id'] in old_deadlines:check(k['not_after']==old_deadlines[k['signing_key_id']],'original seven-day retirement deadline unchanged across second activation')
        else:check(k['not_after']==active[0]['not_before']+604800000,'second previous key has exact finite seven-day retirement')
    check(request('/v1/gateway-keys/activate','POST',{'csrf':csrf,'confirm':'activate','successor_id':public[0]['signing_key_id']},auth)[0]==403,'stale activation cannot resurrect retired first successor')
    record=base/('gateway-signing.activation-'+public[0]['signing_key_id']);private=base/('gateway-signing.successor-'+public[0]['signing_key_id']);record_hash=hashlib.sha256(record.read_bytes()).hexdigest();private_hash=hashlib.sha256(private.read_bytes()).hexdigest()
    check(all(p.stat().st_mode&0o777==0o600 and p.stat().st_nlink==1 for p in [record,private]),'second activation and successor material remain private single-link files')
    check((base/'gateway-signing.activation').read_bytes()==first_activation,'first signed activation record immutable')
    events=[json.loads(l) for l in (base/'owner-audit.jsonl').read_text().splitlines()];check(sum(e['kind']=='gateway_successor_activated' for e in events)==3,'independent actual audit records two first confirmations and one second activation')
    gateway.terminate();gateway.wait(timeout=5);print('OWN_RESOURCE stopped first-cycle NORMAL gateway pid='+str(gateway.pid),flush=True)
    next_gateway=subprocess.Popen(c['command'],env=c['env'],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);print('OWN_RESOURCE started second-cycle NORMAL gateway pid='+str(next_gateway.pid),flush=True)
    try:
        deadline=time.monotonic()+10
        while True:
            if next_gateway.poll() is not None:raise RuntimeError('second-cycle gateway startup refused')
            try:
                if request('/.well-known/fintether-gateway-keys')[0]==200:break
            except(OSError,http.client.HTTPException):pass
            if time.monotonic()>deadline:raise RuntimeError('second-cycle gateway startup timeout')
            time.sleep(.02)
        check(json.loads(request('/.well-known/fintether-gateway-keys')[2])['keys']==active,'second gateway restart preserves current and both exact retirement deadlines')
        c['run_connect'](device,during=lambda:learned(active));latest=cache.read_bytes();snapshot=json.loads(latest)
        check(len(snapshot['history'])>=3 and snapshot['anchor_welcome'] is None,'durable authenticated multi-cycle history retains original proof')
        def refused(data):
            cache.write_bytes(data)
            child=subprocess.Popen([str(c['args'].daemon.resolve()),'connect','--data-dir',str(device)],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=c['env']|{'FINTETHER_TLS_CA_FILE':str(c['cert'])});print('OWN_RESOURCE started history-negative daemon pid='+str(child.pid),flush=True)
            try:
                out,_=child.communicate(timeout=8);check(child.returncode!=0 and b'Owner-authenticated WSS connected' not in out,'tampered chain or stale unknown-successor snapshot refused without TOFU')
            finally:
                if child.poll() is None:child.kill();child.wait(timeout=5)
                cache.write_bytes(latest);cache.chmod(0o600);print('OWN_RESOURCE stopped history-negative daemon pid='+str(child.pid),flush=True)
        bad=json.loads(latest);bad['history'][0]['signature']='00'*64;refused(json.dumps(bad).encode());refused(stale)
        check(hashlib.sha256(record.read_bytes()).hexdigest()==record_hash and hashlib.sha256(private.read_bytes()).hexdigest()==private_hash and (base/'gateway-signing.activation').read_bytes()==first_activation,'all private generation records stable across restart and negative probes')
        return next_gateway,active
    except BaseException:
        if next_gateway.poll() is None:next_gateway.terminate()
        try:next_gateway.wait(timeout=5)
        except subprocess.TimeoutExpired:next_gateway.kill();next_gateway.wait(timeout=5)
        print('OWN_RESOURCE stopped failed second-cycle NORMAL gateway pid='+str(next_gateway.pid),flush=True);raise
