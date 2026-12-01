"""Normal-binary preparation/learning only: never successor activation."""
import json,subprocess,time,http.client,hashlib

def run(c):
    check,request,device,state=[c[k] for k in ('check','request','first','state')]
    action='/v1/gateway-keys/prepare';discovery='/.well-known/fintether-gateway-keys'
    original=(device/'pairing.json').read_bytes();identity=(device/'device.key').read_bytes()
    keyfile=c['root']/'gateway-state/gateway-signing.key';oldsecret=keyfile.read_bytes()
    prepared=c['root']/'gateway-state/gateway-signing.successor'
    check(request(action,'POST',{'csrf':c['csrf'],'confirm':'prepare'},c['auth'])[0]==200,'fresh explicit owner successor preparation exists (behavioral RED if absent)')
    check(prepared.is_file() and prepared.stat().st_mode&0o777==0o600 and prepared.stat().st_nlink==1,'private regular single-link prepared material')
    secret_hash=hashlib.sha256(prepared.read_bytes()).hexdigest()
    public=json.loads(request(discovery)[2])['keys'];check(len(public)==2,'prepared public metadata has current and distinct successor')
    check(public[0]['public_key']==state['gateway_public_key'] and public[0]['status']=='active' and public[1]['status']=='overlapping' and public[1]['public_key']!=public[0]['public_key'],'only original current key active; prepared successor distinct')
    check(not(device/'trusted-gateway-roster.json').exists(),'TLS discovery does not install successor trust')
    check(request(action,'POST',{'csrf':c['csrf'],'confirm':'no'},c['auth'])[0]==400,'explicit confirmation required')
    check(request(action,'POST',{'csrf':'bad','confirm':'prepare'},c['auth'])[0]==403,'CSRF required')
    check(request(action,'POST',{'csrf':c['csrf'],'confirm':'prepare'})[0]==401,'owner cookie required')
    check(request(action,'POST',{'csrf':c['csrf'],'confirm':'prepare'},c['auth'],native=True)[0]==403,'exact origin required')
    check(request(action,'POST',{'csrf':c['csrf'],'confirm':'prepare','owner':'injected'},c['auth'])[0]==400,'owner injection refused')
    check(request(action,'POST',{'csrf':c['csrf'],'confirm':'prepare'},c['auth'])[0]==200 and hashlib.sha256(prepared.read_bytes()).hexdigest()==secret_hash,'repeat explicit preparation idempotent; never silent replacement')
    cache=device/'trusted-gateway-roster.json'
    def learned(expected=None):
        expected=public if expected is None else expected
        snapshot=json.loads(cache.read_text());welcome=snapshot['welcome'];check(welcome['envelope']['payload']['gateway_keys']==expected,'successor durably learned only from actual pinned signed Welcome before online')
        check(welcome['signing_key_id']==expected[0]['signing_key_id'],'expected current key signs learning/reconnect')
        if expected[0]['public_key']!=state['gateway_public_key']:
            import socket,secrets
            def ipc(key):
                query={'purpose':'bootstrap','audience':state['gateway_origin']+'/v1','gateway_origin':state['gateway_origin'],'gateway_public_key':key,'device_id':state['device_id'],'owner':state['owner'],'mcp_client_id':'https://rotation-owned.invalid/mcp','nonce':secrets.token_urlsafe(32),'expires_at':int(time.time()*1000)+10000}
                with socket.socket(socket.AF_UNIX) as sock:
                    sock.settimeout(3);sock.connect(str(device/'proof.sock'));sock.sendall(json.dumps(query).encode());sock.shutdown(socket.SHUT_WR);data=b''
                    while True:
                        chunk=sock.recv(8192)
                        if not chunk:break
                        data+=chunk
                return json.loads(data)
            check('device_key_proof' in ipc(expected[0]['public_key']),'actual production IPC signs bounded Bootstrap only for learned activated current authority')
            for retired in expected[1:]:
                if retired['status']=='retired':check('device_key_proof' not in ipc(retired['public_key']),'actual production IPC refuses each retired authority')
        check(expected[0]['not_before']<=welcome['envelope']['ts_unix_ms'] and expected[1]['not_before']<=welcome['envelope']['ts_unix_ms'],'signed Welcome uses actual millisecond precision, never future-activates or backdates prepared metadata')
    c['run_connect'](device,during=learned)
    first=json.loads(cache.read_text());nonce=first['welcome']['envelope']['call_id']
    rotating=c['args'].gateway_manual_rotation or c['args'].gateway_repeated_rotation
    if rotating:
        status,_,body=request('/v1/gateway-keys/activate','POST',{'csrf':c['csrf'],'confirm':'activate','successor_id':public[1]['signing_key_id']},c['auth'])
        check(status==200,'fresh owner explicitly activates previously learned successor (behavioral RED if absent)')
        activated=json.loads(body);public=activated['keys']
        activation=c['root']/'gateway-state/gateway-signing.activation'
        activation_bytes=activation.read_bytes()
        check(activation.stat().st_mode&0o777==0o600 and activation.stat().st_nlink==1,'private durable single-link activation record')
        repeat=request('/v1/gateway-keys/activate','POST',{'csrf':c['csrf'],'confirm':'activate','successor_id':public[0]['signing_key_id']},c['auth'])
        check(repeat[0]==200 and json.loads(repeat[2])['keys']==public and activation.read_bytes()==activation_bytes,'repeat activation cannot extend deadline or change private state')
        events=[json.loads(line) for line in (c['root']/'gateway-state/owner-audit.jsonl').read_text().splitlines()]
        check(sum(e['kind']=='gateway_successor_activated' for e in events)==2,'independent normal owner activation result audit for both explicit requests')
        check(public[0]['status']=='active' and public[1]['status']=='retired' and public[1]['not_after']==public[0]['not_before']+604800000,'new current key and finite exact seven-day old verification deadline')

    # Actual owned gateway restart, not metadata injection or an alternate signing peer.
    c['process'].terminate();c['process'].wait(timeout=5)
    gateway=subprocess.Popen(c['command'],env=c['env'],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    print('OWN_RESOURCE started prepared-restart NORMAL gateway pid='+str(gateway.pid),flush=True)
    try:
        deadline=time.monotonic()+10
        while True:
            if gateway.poll() is not None:raise RuntimeError('prepared normal gateway restart refused')
            try:
                if request(discovery)[0]==200:break
            except (OSError,http.client.HTTPException):pass
            if time.monotonic()>deadline:raise RuntimeError('prepared normal gateway restart timed out')
            time.sleep(.02)
        check(json.loads(request(discovery)[2])['keys']==public,'normal gateway restart retains prepared key and old active signer')
        c['run_connect'](device,during=learned)
        if c['args'].gateway_repeated_rotation:
            from standard_gateway_repeated_rotation import run_second
            gateway,public=run_second(c,gateway,public,learned)
        latest=cache.read_bytes();second=json.loads(latest);check(second['welcome']['envelope']['call_id']!=nonce and second['context']==first['context'],'actual daemon restart retains learned context and fresh nonce')
        # Public-data cache tampering must never be repaired/learned from discovery.
        import os
        def refused():
            child=subprocess.Popen([str(c['args'].daemon.resolve()),'connect','--data-dir',str(device)],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=c['env']|{'FINTETHER_TLS_CA_FILE':str(c['cert'])})
            print('OWN_RESOURCE started prepared-negative daemon pid='+str(child.pid),flush=True)
            try:
                out,_=child.communicate(timeout=8);check(child.returncode!=0 and b'Owner-authenticated WSS connected' not in out,'tampered or crossowner successor cache refused before online')
            finally:
                if child.poll() is None:child.kill();child.wait(timeout=5)
                print('OWN_RESOURCE stopped prepared-negative daemon pid='+str(child.pid),flush=True)
        for change in ['signature','unknown-successor','crossowner']:
            bad=json.loads(latest)
            if change=='signature':bad['welcome']['signature']='00'*64
            elif change=='unknown-successor':bad['welcome']['envelope']['payload']['gateway_keys'][1]['public_key']='ab'*32
            else:bad['welcome']['owner']['subject']+='-other'
            try:cache.write_text(json.dumps(bad));refused()
            finally:cache.write_bytes(latest);cache.chmod(0o600)
        check(keyfile.read_bytes()==oldsecret and hashlib.sha256(prepared.read_bytes()).hexdigest()==secret_hash,'preparation/restart does not replace current or prepared private material')
        check((device/'pairing.json').read_bytes()==original and (device/'device.key').read_bytes()==identity,'original anchor and device identity unchanged')
        check(not(device/'execution-ledger/history.jsonl').exists() and not list(device.glob('.gateway-roster-*.tmp')),'no mutation ledger or cache publication leaks')
        if c['args'].default_evidence:c['args'].default_evidence.write_text(json.dumps({'kind':('actual NORMAL preparation, learned successor activation, finite retired old metadata and new-key restart' if rotating else 'actual NORMAL owner-confirmed prepare + old-key signed successor learning + gateway/daemon restart'),'active_key_unchanged':not rotating,'prepared_successors':(2 if c['args'].gateway_repeated_rotation else 1), 'activation_cycles':(2 if c['args'].gateway_repeated_rotation else (1 if rotating else 0)),'effects':0,'public_roster':public,'pairing_sha256':hashlib.sha256(original).hexdigest(),'device_key_sha256':hashlib.sha256(identity).hexdigest(),'authenticated_roster_sha256':hashlib.sha256(cache.read_bytes()).hexdigest(),'limits':('Authenticated manual activation cycles and finite retired metadata; NO elapsed seven-day expiry, emergency recovery, browser or full Standard proof' if rotating else 'NO successor activation, old-key retirement, emergency recovery, browser or full rotation proof')},indent=2)+'\n')
    finally:
        if gateway.poll() is None:gateway.terminate()
        try:gateway.wait(timeout=5)
        except subprocess.TimeoutExpired:gateway.kill();gateway.wait(timeout=5)
        print('OWN_RESOURCE stopped prepared-restart NORMAL gateway pid='+str(gateway.pid),flush=True)
