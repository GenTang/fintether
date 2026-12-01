"""Actual public-TLS current signing-key discovery, not key rotation or trust reset."""
import json

def run(c):
    check,request,device,state=[c[k] for k in ('check','request','first','state')]
    before=(device/'pairing.json').read_bytes();key=(device/'device.key').read_bytes()
    path='/.well-known/fintether-gateway-keys'
    status,headers,raw=request(path)
    check(status==200,'normal public-TLS current signing-key roster exists (behavioral RED if absent)')
    roster=json.loads(raw);check(set(roster)=={'keys'} and len(roster['keys'])==1,'bounded current-only roster; no pretend overlap')
    entry=roster['keys'][0]
    check(set(entry)=={'signing_key_id','public_key','tenant_id','algorithm','not_before','not_after','status'},'exact original public roster fields')
    check(entry['public_key']==state['gateway_public_key'] and entry['tenant_id']==state['owner']['tenant_id'],'independent actual enrolled pin and tenant match discovery')
    check(entry['algorithm']=='ed25519' and entry['status']=='active' and len(entry['signing_key_id'])==26,'actual local active signer identity not TLS key')
    check(entry['not_before']>0 and entry['not_after'] is None,'stable persisted local-key creation timestamp and current nonexpiring lifetime')
    h={k.lower():v for k,v in headers};check(h.get('cache-control')=='no-store' and h.get('content-type','').startswith('application/json'),'no-store typed public metadata')
    check(state['device_token'] not in raw and state['device_public_key'] not in raw,'public discovery contains no device token/key')
    check(request(path+'?injected=1')[0]==400,'discovery keeps existing strict query guard')
    check(request(path,on_setup=True)[0] in (404,410),'HTTP setup listener never exposes TLS-only discovery')
    check(request(path,cookie=c['auth'])[2]==raw,'owner cookie does not alter stable public roster')
    cache=device/'trusted-gateway-roster.json'
    def connected():check(cache.is_file(),'authenticated Welcome roster is durably published before online (behavioral RED if absent)')
    c['run_connect'](device,during=connected)
    first_cache=json.loads(cache.read_text());first_nonce=first_cache['welcome']['envelope']['call_id']
    check(cache.stat().st_mode&0o777==0o600,'authenticated roster private0600')
    c['run_connect'](device,during=connected)
    latest=cache.read_bytes();second_cache=json.loads(latest)
    check(second_cache['context']==first_cache['context'] and second_cache['welcome']['envelope']['call_id']!=first_nonce,'actual daemon restart uses fresh signed session and persistent exact roster context')
    check(second_cache['welcome']['envelope']['ts_unix_ms']>=first_cache['welcome']['envelope']['ts_unix_ms'],'persisted Welcome high-water never rolls back')
    import os,subprocess
    def refused():
        child=subprocess.Popen([str(c['args'].daemon.resolve()),'connect','--data-dir',str(device)],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=c['env']|{'FINTETHER_TLS_CA_FILE':str(c['cert'])})
        print('OWN_RESOURCE started roster-negative daemon pid='+str(child.pid),flush=True)
        try:
            out,_=child.communicate(timeout=8)
            check(child.returncode!=0 and b'Owner-authenticated WSS connected' not in out,'normal daemon rejects invalid durable roster/current authority before online')
        finally:
            if child.poll() is None:child.kill();child.wait(timeout=5)
            print('OWN_RESOURCE stopped roster-negative daemon pid='+str(child.pid),flush=True)
    bad=json.loads(latest);bad['welcome']['signature']='00'*64
    try:cache.write_text(json.dumps(bad));refused()
    finally:cache.write_bytes(latest);cache.chmod(0o600)
    victim=device/'owned-roster-sentinel';victim.write_bytes(b'ROSTER_NOFOLLOW_ORACLE');victim.chmod(0o600)
    try:
        cache.unlink();cache.symlink_to(victim);refused();check(victim.read_bytes()==b'ROSTER_NOFOLLOW_ORACLE','roster symlink victim unchanged')
    finally:cache.unlink();cache.write_bytes(latest);cache.chmod(0o600)
    changed=json.loads(before);changed['owner']['subject']+='-other-owner'
    try:(device/'pairing.json').write_text(json.dumps(changed));refused()
    finally:(device/'pairing.json').write_bytes(before)
    check(cache.read_bytes()==latest and not list(device.glob('.gateway-roster-*.tmp')),'refusals preserve trusted cache and leave no temporary publication files')
    check((device/'pairing.json').read_bytes()==before and (device/'device.key').read_bytes()==key,'actual pinned signed-WSS connection leaves original trust and identity unchanged')
    check(not(device/'execution-ledger/history.jsonl').exists(),'read-only roster journey has no mutation ledger')
    if c['args'].default_evidence:c['args'].default_evidence.write_text(json.dumps({'kind':'actual normal TLS current-key roster + original pinned signedWSS','keys':1,'pin_unchanged':True,'effects':0,'limits':'current-single-anchor authenticated Welcome refresh and daemon process restart; no overlap/manual rotation/emergency trust reset/browser proof'},indent=2)+'\n')
