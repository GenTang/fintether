"""Actual normal unbound-daemon proof prerequisite; not enrollment/pin adoption."""
import json,os,pty,re,select,socket,subprocess,time

def run(c,api,token,mcp,sensitive):
    check=c['check'];directory=c['root']/'device-unbound-proof';master,slave=pty.openpty()
    child=subprocess.Popen([str(c['args'].daemon),'bootstrap-proof','--data-dir',str(directory)],stdin=slave,stdout=slave,stderr=slave,env=c['env']|{'FINTETHER_TLS_CA_FILE':str(c['cert'])},start_new_session=True);os.close(slave)
    print('OWN_RESOURCE unbound proof daemon pid='+str(child.pid),flush=True);output=b''
    def until(marker):
        nonlocal output
        end=time.monotonic()+8
        while marker not in output:
            if child.poll() is not None:raise AssertionError('normal unbound daemon does not expose confirmed Bootstrap IPC (behavioral RED if absent)')
            if time.monotonic()>end:raise AssertionError('unbound proof prompt/ready deadline')
            if select.select([master],[],[],.05)[0]:
                try:output+=os.read(master,8192)
                except OSError:raise AssertionError('normal unbound daemon exited before Bootstrap IPC') from None
        output=b''
    def ipc(request):
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
            s.settimeout(3);s.connect(str(directory/'proof.sock'));s.sendall(json.dumps(request).encode());s.shutdown(socket.SHUT_WR);data=b''
            while True:
                b=s.recv(4096)
                if not b:break
                data+=b
                assert len(data)<=8192
        return json.loads(data)
    try:
        until(b'Bootstrap context JSON: ')
        context={'gateway_origin':c['origin'],'gateway_public_key':c['state']['gateway_public_key'],'owner':c['state']['owner'],'mcp_client_id':mcp}
        os.write(master,(json.dumps(context)+'\n').encode());until(b'Allow this exact bootstrap context? [y/N]: ');os.write(master,b'y\n')
        # Read bounded public identity; no key seed/session credential ever emitted.
        end=time.monotonic()+8;public=b''
        while b'Unbound proof IPC ready' not in public:
            if child.poll() is not None or time.monotonic()>end:raise AssertionError('unbound IPC readiness failed')
            if select.select([master],[],[],.05)[0]:public+=os.read(master,8192)
        key=re.search(rb'Unbound public key: ([0-9a-f]{64})',public).group(1).decode();device=re.search(rb'Unbound device: ([0-9a-f]+)',public).group(1).decode()
        check(not (directory/'pairing.json').exists(),'fresh actual unbound daemon has no owner pin/token')
        status,raw=api('/v1/devices/challenge',{},token);check(status==200,'actual owner-app authenticated fresh challenge for unbound daemon');challenge=json.loads(raw);sensitive.append(challenge['nonce'])
        request={'purpose':'bootstrap','audience':c['origin']+'/v1',**context,'device_id':device,'nonce':challenge['nonce'],'expires_at':challenge['expires_at']}
        for field,value in [('purpose','enroll'),('audience',c['origin']+'/mcp'),('gateway_origin','https://wrong.invalid'),('gateway_public_key','00'*32),('device_id','wrong-device'),('owner',{**context['owner'],'subject':'wrong-owner'}),('mcp_client_id','https://wrong.invalid/mcp'),('expires_at',int(time.time()*1000)-1),('arbitrary_bytes','never sign')]:
            check(ipc(request|{field:value})=={'error':'proof_refused'},'unbound IPC refuses wrong '+field)
        response=ipc(request);check(set(response)=={'device_public_key_hex','device_key_proof'} and response['device_public_key_hex']==key,'actual unbound daemon returns purpose proof only, no key/token export');sensitive.append(response['device_key_proof'])
        check(ipc(request)=={'error':'proof_refused'},'unbound daemon same nonce signing refused')
        payload={**response,'platform':'server','display_name':'unbound proof prerequisite','mcp_client_id':mcp,'scope':['fs_read'],'grant_mode':'current_device_default'}
        before=(c['root']/'gateway-state/owner-audit.jsonl').read_text().count('owner_bootstrap_proof')
        check(api('/v1/integrations/bootstrap',payload,token)[0]==403,'gateway verifies unbound proof but still denies missing enrolled admission (NOT enrollment completion)')
        check((c['root']/'gateway-state/owner-audit.jsonl').read_text().count('owner_bootstrap_proof')==before+1,'independent gateway audit confirms actual unbound proof cryptographically verified')
        check(api('/v1/integrations/bootstrap',payload,token)[0]==401,'verified unbound nonce replay denied by current owner-app authority')
        # Existing binding appearing while running must close signing, not transfer it.
        pin=directory/'pairing.json';pin.write_text('owned guard sentinel');pin.chmod(0o600)
        status,raw=api('/v1/devices/challenge',{},token);fresh=json.loads(raw);sensitive.append(fresh['nonce'])
        check(ipc(request|{'nonce':fresh['nonce'],'expires_at':fresh['expires_at']})=={'error':'proof_refused'},'any new pairing record blocks unbound signing without overwrite/transfer')
        check(pin.read_text()=='owned guard sentinel','independent existing pin sentinel unchanged');pin.unlink()
        keyfile=directory/'device.key';original=keyfile.read_bytes();sensitive.append(original.hex())
        try:
            keyfile.write_bytes(os.urandom(32))
            check(ipc(request|{'nonce':fresh['nonce'],'expires_at':fresh['expires_at']})=={'error':'proof_refused'},'changed/copied private key cannot use live unbound context')
        finally:keyfile.write_bytes(original)
        audit=(directory/'owner-wss-audit/events.jsonl').read_text();check(audit.count('keyproof_signed')==1 and all(v not in audit for v in sensitive),'independent unbound audit one signing/no collected credentials or proof')
        check(not (directory/'pairing.json').exists() and not (directory/'execution-ledger/history.jsonl').exists(),'no fabricated pin adoption/token/enrollment/effect ledger')
        check(child.poll() is None,'actual normal unbound IPC process remains alive')
        if c['args'].default_unbound_enroll:
            status,raw=api('/v1/devices/challenge',{},token);adopt=json.loads(raw);sensitive.append(adopt['nonce'])
            adoption=request|{'nonce':adopt['nonce'],'expires_at':adopt['expires_at'],'enroll_access_token':token}
            response=ipc(adoption)
            if response!={'enrolled':True,'device_id':device}:
                records=[json.loads(x) for x in (directory/'owner-wss-audit/events.jsonl').read_text().splitlines()]
                print('DIRECT_DIAGNOSTIC '+json.dumps([{'kind':r['kind'],'status':r.get('payload',{}).get('status')} for r in records if r['kind'].startswith('direct_enrollment')]),flush=True)
            check(response=={'enrolled':True,'device_id':device},'actual unbound daemon authenticated direct enrollment and private pin adoption (behavioral RED if absent)')
            check(ipc(adoption)=={'error':'proof_refused'},'adopted context cannot replay enrollment or overwrite pins')
        if not c['args'].default_unbound_enroll and c['args'].default_evidence:c['args'].default_evidence.write_text(json.dumps({'kind':'actual normal unbound daemon console-confirmed Bootstrap IPC + real owner-app challenge/gateway signature verification','enrollment':False,'pin_adoption':False,'effects':0,'fixture_signer':False,'remaining':'atomic unbound server enrollment, authenticated session response/pin adoption, connection/default/broker journey'},indent=2)+'\n')
    finally:
        if child.poll() is None:child.terminate()
        try:child.wait(timeout=5)
        except subprocess.TimeoutExpired:child.kill();child.wait(timeout=5)
        os.close(master);print('OWN_RESOURCE stopped unbound proof daemon pid='+str(child.pid),flush=True)
    check(not (directory/'proof.sock').exists(),'graceful actual unbound process removes exact owned IPC endpoint')
    if c['args'].default_unbound_enroll:
        from standard_unbound_enroll import finish
        finish(c,directory,api,token,mcp,sensitive)
