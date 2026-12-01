"""Issued default + real approved ledger/write + actual pause -> independent UI unpair.
Bounded emergency teardown ONLY; no new anchor/local re-enrollment claimed.
"""
import json,hashlib,http.client,os,pty,select,subprocess,termios,time,errno,uuid,signal
from standard_default_broker import execute

def run(c,api,owner_token,mcp,broker,grant,read,write,sql,sensitive):
    check=c['check'];device=c['first'];base=c['root']/'gateway-state';gateway=None;request=c['request'];origin=c['origin']
    broker.issue(grant['grant_id'],fresh=False);creds=broker.pair.copy()
    ledger_before=execute(broker,c,read,write,owner_token)
    ledger=device/'execution-ledger/history.jsonl';sentinel=(write/'broker-effect.txt').read_bytes()
    pending_call={'device_id':c['state']['device_id'],'tool':'fs_write','intent':'write','call_id':str(uuid.uuid4()),'args':{'path':'emergency-pending.txt','content':'MUST_NOT_EXECUTE_EMERGENCY_PENDING'}}
    paused=broker.value(broker.rpc('call_device_tool',pending_call));check(paused.get('error_code')=='needs_approval','actual issued default credential creates second real canonical write pause')
    check(ledger.read_bytes()==ledger_before and not(write/'emergency-pending.txt').exists(),'actual durable mutation ledger and file unchanged while emergency call paused')
    pins={n:(device/n).read_bytes() for n in ('pairing.json','device.key','trusted-gateway-roster.json')}
    principal=sql('SELECT tenant_id,issuer,subject FROM local_owner');old_key=(base/'gateway-signing.key').read_bytes()
    child=c['active_daemon']['child'];child.send_signal(signal.SIGINT);child.wait(timeout=5);check(child.returncode==0,'explicitly stop exact owned daemon before compromised-key revocation, never use old signed removal')
    print('OWN_RESOURCE stopped emergency paused daemon pid='+str(child.pid),flush=True)
    c['process'].terminate();c['process'].wait(timeout=5);print('OWN_RESOURCE stopped emergency original gateway pid='+str(c['process'].pid),flush=True)
    cmd=[str(c['args'].gateway.resolve()),'--gateway-key-revoke','--data-dir',str(base),'--owner-origin',origin]
    master,slave=pty.openpty();tty=termios.tcgetattr(slave);console=subprocess.Popen(cmd,stdin=slave,stdout=slave,stderr=slave,env=c['env'],close_fds=True);print('OWN_RESOURCE started emergency revoke console pid='+str(console.pid),flush=True)
    try:
        data=bytearray();i=0;prompts=[b'Current owner password: ',b'Type REVOKE to stop this gateway key signing: '];values=[c['password'].encode(),b'REVOKE'];end=time.monotonic()+12
        while console.poll() is None:
            if time.monotonic()>end:raise RuntimeError('emergency revocation console timed out')
            if select.select([master],[],[],.05)[0]:
                try:data.extend(os.read(master,4096))
                except OSError as e:
                    if e.errno!=errno.EIO:raise
            if i<2 and prompts[i] in data:
                if i==0:check(not(termios.tcgetattr(slave)[3]&termios.ECHO),'independent owner password hidden')
                os.write(master,values[i]+b'\n');i+=1
        check(console.returncode==0 and c['password'].encode() not in data and termios.tcgetattr(slave)==tty,'actual normal fresh owner revocation completes with no password echo and exact terminal restore')
    finally:
        if console.poll() is None:console.kill();console.wait(timeout=5)
        os.close(master);os.close(slave);print('OWN_RESOURCE stopped emergency revoke console pid='+str(console.pid),flush=True)
    def start():
        p=subprocess.Popen(c['command'],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,env=c['env']);print('OWN_RESOURCE started emergency unpair gateway pid='+str(p.pid),flush=True)
        try:
            end=time.monotonic()+10
            while True:
                if p.poll() is not None:raise RuntimeError('emergency fixture gateway restart failed')
                try:
                    if request('/owner/login')[0]==200:break
                except (OSError,http.client.HTTPException):pass
                if time.monotonic()>end:raise RuntimeError('emergency fixture gateway startup timed out')
                time.sleep(.02)
            return p
        except BaseException:
            if p.poll() is None:p.terminate()
            p.wait(timeout=5);raise
    def login():
        _,headers,page=request('/owner/login');pre=c['cookie'](headers,'__Host-ft_login');status,headers,_=request('/owner/login','POST',{'csrf':c['hidden'](page,'csrf'),'password':c['password']},pre);check(status==303,'fresh independent owner UI login after compromised gateway signing authority revoked');auth=c['cookie'](headers,'__Host-ft_owner');_,_,page=request('/owner',cookie=auth);return auth,c['hidden'](page,'csrf')
    def late(auth,csrf):
        check(request('/v1/approvals/'+paused['request_id']+'/decision','POST',{'csrf':csrf,'request_id':paused['request_id'],'args_digest':paused['args_digest'],'decision':'approve'},auth)[0]==410,'fresh owner late approval cannot revive cancelled mutation')
    try:
        gateway=start();auth,csrf=login()
        check(json.loads(request('/.well-known/fintether-gateway-keys')[2])['keys'][0]['status']=='revoked','compromised current gateway authority remains durably revoked')
        # Source: oauth.rs check_default_binding requires a live DefaultAdmission;
        # gateway restart + deliberately stopped daemon removes that admission.
        # API denial here is NOT proof of durable unpair/family invalidation.
        check(broker.rpc('list_devices',{},creds['access_token'])[0]==401,'default access already fails closed without live daemon admission after restart')
        check(sql('SELECT count(*) FROM oauth_families WHERE grant_id=? AND revoked=0',(grant['grant_id'],))==[(1,)] and sql('SELECT disabled FROM device_defaults WHERE grant_id=?',(grant['grant_id'],))==[(0,)],'before independent unpair the issued family/default are not yet durably revoked despite live-admission API denial')
        check(sql('SELECT state FROM standard_approvals WHERE request_id=?',(paused['request_id'],))==[('pending',)],'actual pending state remains before independent owner unpair')
        action={'csrf':csrf,'device_id':c['state']['device_id'],'confirm':'unpair'}
        check(request('/v1/devices/unpair','POST',action)[0]==401,'no owner session cannot end enrollment')
        check(request('/v1/devices/unpair','POST',action|{'csrf':'bad'},auth)[0]==403,'wrong CSRF cannot cancel or unpair')
        check(request('/v1/devices/unpair','POST',action|{'confirm':'no'},auth)[0]==400,'explicit independent unpair confirmation mandatory')
        check(sql('SELECT state FROM standard_approvals WHERE request_id=?',(paused['request_id'],))==[('pending',)],'failed owner requests preserve actual pending authority')
        check(request('/v1/devices/unpair','POST',action,auth)[0]==200,'fresh owner UI unpairs without any compromised-key approval/signature')
        check(sql('SELECT disabled FROM device_defaults WHERE grant_id=?',(grant['grant_id'],))==[(1,)],'emergency unpair retains durable explicit disabled-default tombstone (behavioral RED if missing)')
        check(sql('SELECT count(*) FROM oauth_families WHERE grant_id=? AND revoked=0',(grant['grant_id'],))==[(0,)],'actual issued default family atomically revoked')
        check(sql('SELECT state FROM standard_approvals WHERE request_id=?',(paused['request_id'],))==[('cancelled',)],'actual canonical pending mutation durably cancelled')
        check(sql("SELECT count(*) FROM standard_approval_events WHERE request_id=? AND kind='cancelled'",(paused['request_id'],))==[(1,)],'one committed cancellation event, never retry old pause')
        check(sql('SELECT reason FROM pairing_terminal WHERE device_id=?',(c['state']['device_id'],))==[('device_unpaired',)],'durable unpair tombstone retained, not silent ownership rewrite')
        check(sql('SELECT tenant_id,issuer,subject FROM local_owner')==principal,'current owner Principal unchanged')
        broker.denied(creds,'independent emergency owner UI unpair');late(auth,csrf)
        check(broker.rpc('call_device_tool',pending_call,creds['access_token'])[0]==401,'old pending call cannot redispatch with old credential')
        check(request('/v1/devices/unpair','POST',action,auth)[0]!=200,'replayed unpair cannot repeat authority transition')
        gateway.terminate();gateway.wait(timeout=5);print('OWN_RESOURCE stopped emergency unpair gateway pid='+str(gateway.pid),flush=True);gateway=start();auth,csrf=login()
        broker.denied(creds,'durable emergency unpair after second restart');late(auth,csrf)
        p=subprocess.Popen([str(c['args'].daemon.resolve()),'connect','--data-dir',str(device),'--read-root',str(read),'--policy-file',str(c['root']/'default-policy.json'),'--write-root',str(write)],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=c['env']|{'FINTETHER_TLS_CA_FILE':str(c['cert'])});print('OWN_RESOURCE started emergency old-context daemon pid='+str(p.pid),flush=True)
        try:
            out,_=p.communicate(timeout=10);check(p.returncode!=0 and b'Owner-authenticated WSS connected' not in out,'old local trust context cannot reconnect to compromised revoked authority')
        finally:
            if p.poll() is None:p.kill();p.wait(timeout=5)
            print('OWN_RESOURCE stopped emergency old-context daemon pid='+str(p.pid),flush=True)
        check(all((device/n).read_bytes()==v for n,v in pins.items()),'independent original pin/device key/authenticated proof preserved: no old-signature trust reset')
        check(ledger.read_bytes()==ledger_before and (write/'broker-effect.txt').read_bytes()==sentinel and not(write/'emergency-pending.txt').exists(),'independent nonempty execution ledger/sentinel unchanged and old pending write never executed')
        check(sql('SELECT disabled FROM device_defaults WHERE grant_id=?',(grant['grant_id'],))==[(1,)] and sql('SELECT count(*) FROM pairing_devices WHERE device_id=?',(c['state']['device_id'],))==[(0,)],'restart never resurrects old default or enrollment')
        check((base/'gateway-signing.key').read_bytes()==old_key,'no premature new gateway authority activation')
        events=[json.loads(x) for x in (base/'owner-audit.jsonl').read_text().splitlines()];daemon_events=[json.loads(x) for x in (device/'owner-wss-audit/events.jsonl').read_text().splitlines()]
        check(sum(e['kind']=='gateway_emergency_revocation' for e in events)==2,'independent chained owner revocation attempt/result audit')
        check(sql("SELECT count(*) FROM pairing_events WHERE kind='device_unpaired' AND device_id=?",(c['state']['device_id'],))==[(1,)],'independent exact durable owner unpair event')
        check(sum(e['kind']=='needs_approval' for e in daemon_events)==2,'actual daemon audit has approved baseline pause and emergency cancelled pause')
        if c['args'].default_emergency_reenroll:
            from standard_emergency_reenroll import run as continue_recovery
            gateway=continue_recovery(c,gateway,start,login,late,broker,mcp,grant,creds,read,write,sql,sensitive,pins,ledger_before,sentinel,principal,old_key)
        elif c['args'].default_evidence:c['args'].default_evidence.write_text(json.dumps({'kind':'actual normal issued default broker credentials + one approved mutation/nonempty ledger + actual second pause -> revoked gateway -> independent fresh owner UI unpair','baseline_approved_effects':1,'post_emergency_effects':0,'actual_cancelled_pauses':1,'synthetic_families':0,'ledger_sha256':hashlib.sha256(ledger_before).hexdigest(),'pins_sha256':{n:hashlib.sha256(v).hexdigest() for n,v in pins.items()},'late_approval_refused':True,'old_access_refresh_refused':True,'old_default_disabled':True,'limits':'Bounded emergency unpair authority teardown ONLY; independent new gateway key context + explicit local re-enrollment/fresh post-reset authorization/read/write remain NOT implemented/proven; reference memory broker not production secure storage; no browser/fullStandard claim'},indent=2)+'\n')
    finally:
        if gateway:
            if gateway.poll() is None:gateway.terminate()
            try:gateway.wait(timeout=5)
            except subprocess.TimeoutExpired:gateway.kill();gateway.wait(timeout=5)
            print('OWN_RESOURCE stopped emergency unpair gateway pid='+str(gateway.pid),flush=True)
