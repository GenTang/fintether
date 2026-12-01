"""Owned normal-binary offline revocation only; never resets or replaces pins."""
import os,pty,termios,select,time,errno,subprocess,json,hashlib,http.client

def run(c):
    check,request,device=[c[k] for k in ('check','request','first')]
    base=c['root']/'gateway-state';discovery='/.well-known/fintether-gateway-keys'
    c['run_connect'](device)
    unused_code=c['mint']()
    original={p.name:p.read_bytes() for p in device.iterdir() if p.is_file() and p.name!='.pairing.lock'}
    key=base/'gateway-signing.key';keybytes=key.read_bytes();before=json.loads(request(discovery)[2])['keys'];kid=before[0]['signing_key_id']
    marker=base/('gateway-signing.revoked-'+kid)
    command=[str(c['args'].gateway.resolve()),'--gateway-key-revoke','--data-dir',str(base),'--owner-origin',c['origin']]
    def console(password,confirm='REVOKE'):
        master,slave=pty.openpty();tty=termios.tcgetattr(slave);out=bytearray();sent=0
        child=subprocess.Popen(command,stdin=slave,stdout=slave,stderr=slave,env=c['env'],close_fds=True);print('OWN_RESOURCE started emergency console pid='+str(child.pid),flush=True)
        try:
            prompts=[b'Current owner password: ',b'Type REVOKE to stop this gateway key signing: '];values=[password.encode(),confirm.encode()];deadline=time.monotonic()+15
            while True:
                if time.monotonic()>deadline:raise RuntimeError('emergency console prompt timeout at '+str(sent))
                if select.select([master],[],[],.05)[0]:
                    try:out.extend(os.read(master,4096))
                    except OSError as e:
                        if e.errno!=errno.EIO:raise
                if sent<len(prompts) and prompts[sent] in out:
                    if sent==0:check(not(termios.tcgetattr(slave)[3]&termios.ECHO),'fresh owner password hidden at terminal')
                    os.write(master,values[sent]+b'\n');sent+=1
                if child.poll() is not None:break
            check(password.encode() not in out,'owner password never echoed');check(termios.tcgetattr(slave)==tty,'console restores exact terminal settings');return child.returncode,bytes(out)
        finally:
            if child.poll() is None:child.kill();child.wait(timeout=5)
            os.close(master);os.close(slave);print('OWN_RESOURCE stopped emergency console pid='+str(child.pid),flush=True)
    check(console(c['password'])[0]!=0 and not marker.exists(),'running gateway excludes console revocation')
    c['process'].terminate();c['process'].wait(timeout=5);print('OWN_RESOURCE stopped before emergency gateway pid='+str(c['process'].pid),flush=True)
    check(console('owned-wrong-password-12345')[0]!=0 and not marker.exists(),'wrong current owner password cannot revoke')
    check(console(c['password'],'NO')[0]!=0 and not marker.exists(),'explicit default-safe REVOKE confirmation mandatory')
    noninteractive=subprocess.run(command,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=c['env'],timeout=5)
    check(noninteractive.returncode!=0 and not marker.exists(),'no nonTTY/argument credential bypass')
    rc,_=console(c['password']);check(rc==0 and marker.is_file(),'actual normal console fresh owner confirmation durably revokes (behavioral RED if missing)')
    record=json.loads(marker.read_text());saved=marker.read_bytes()
    check(record['owner']==c['state']['owner'] and record['key_id']==kid and record['public_key']==before[0]['public_key'],'private revocation receipt binds exact current owner/key/public material')
    check(marker.stat().st_mode&0o777==0o600 and marker.stat().st_nlink==1,'revocation private single-link publication')
    check(console(c['password'])[0]==0 and marker.read_bytes()==saved,'repeat explicit revocation preserves original receipt/deadline')
    events=[json.loads(v) for v in (base/'owner-audit.jsonl').read_text().splitlines()]
    rev=[e for e in events if e['kind']=='gateway_emergency_revocation'];check(len(rev)==4,'independent chained attempt/result audit for both explicit revocations')
    for round in range(2):
        gateway=subprocess.Popen(c['command'],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,env=c['env']);print('OWN_RESOURCE started revoked normal gateway pid='+str(gateway.pid),flush=True)
        try:
            deadline=time.monotonic()+10
            while True:
                if gateway.poll() is not None:raise RuntimeError('revoked gateway startup unexpectedly failed')
                try:
                    if request(discovery)[0]==200:break
                except (OSError,http.client.HTTPException):pass
                if time.monotonic()>deadline:raise RuntimeError('revoked gateway startup timed out')
                time.sleep(.02)
            roster=json.loads(request(discovery)[2])['keys'];check(roster[0]['status']=='revoked' and roster[0]['signing_key_id']==kid and roster[0]['not_after']==record['at'],'actual normal restart never forgets compromised current-key revocation')
            if round==0:
                _,headers,page=request('/owner/login');pre=c['cookie'](headers,'__Host-ft_login')
                status,headers,_=request('/owner/login','POST',{'csrf':c['hidden'](page,'csrf'),'password':c['password']},pre);check(status==303,'independent owner UI remains available after signing revocation')
                owner_cookie=c['cookie'](headers,'__Host-ft_owner');_,_,page=request('/owner',cookie=owner_cookie);csrf=c['hidden'](page,'csrf')
                check(request('/v1/enroll/mint','POST',{'csrf':csrf},owner_cookie)[0]==503,'revoked gateway key cannot mint new enrollment authority')
                attempted=c['root']/'device-after-emergency-revoke';rc,_=c['run_pair'](attempted,unused_code)
                check(rc!=0 and not(attempted/'pairing.json').exists(),'pre-revocation unused code cannot install a revoked gateway anchor')
            child=subprocess.Popen([str(c['args'].daemon.resolve()),'connect','--data-dir',str(device)],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=c['env']|{'FINTETHER_TLS_CA_FILE':str(c['cert'])});print('OWN_RESOURCE started revoked-key daemon pid='+str(child.pid),flush=True)
            try:
                out,_=child.communicate(timeout=10);check(child.returncode!=0 and b'Owner-authenticated WSS connected' not in out,'old pinned application authority cannot reconnect after durable revocation')
            finally:
                if child.poll() is None:child.kill();child.wait(timeout=5)
                print('OWN_RESOURCE stopped revoked-key daemon pid='+str(child.pid),flush=True)
        finally:
            if gateway.poll() is None:gateway.terminate()
            try:gateway.wait(timeout=5)
            except subprocess.TimeoutExpired:gateway.kill();gateway.wait(timeout=5)
            print('OWN_RESOURCE stopped revoked normal gateway pid='+str(gateway.pid),flush=True)
    # Connection counters may legitimately advance on refused attempts. Trust,
    # identity, proof and any existing execution-ledger bytes must never change.
    for name,data in original.items():
        if name!='connection.count':check((device/name).read_bytes()==data,'revocation alone never clears/replaces trust identity or existing ledger: '+name)
    check(key.read_bytes()==keybytes and marker.read_bytes()==saved,'no private-key replacement or revoked-state resurrection')
    if c['args'].default_evidence:c['args'].default_evidence.write_text(json.dumps({'kind':'normal offline operator revocation ONLY','effects':0,'restarts':2,'owner':record['owner'],'key_id':kid,'marker_sha256':hashlib.sha256(saved).hexdigest(),'pairing_sha256':hashlib.sha256(original['pairing.json']).hexdigest(),'preserved_device_files':{n:hashlib.sha256(v).hexdigest() for n,v in original.items() if n!='connection.count'},'ledger_limit':'Auth-only seam: existing file bytes checked; no pending/executing call or delegated-token cancellation proof','revocation_audit_records':len(rev),'fresh_owner_new_mint_refused':True,'old_unused_code_refused':True,'limits':'NO trust reset/new enrollment; sessions/tokens/pending/default reset not implemented by this bounded seam; no browser/fullStandard claim'},indent=2)+'\n')
