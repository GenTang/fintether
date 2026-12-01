"""Original US-AC-2 startup floor ONLY; no optional guard integration.
Normal owned binary + fixture identities; no global service/startup changes.
"""
import hashlib,json,os,sqlite3,subprocess
from standard_native_process import failure_record

def run(c):
    check=c['check'];env=c['env'];first=c['first'];root=c['root'];original=dict(env);missing=root/'never-installed-finsafe';daemon=str(c['args'].daemon.resolve());marker=b'owner execution backend unavailable; no fallback';rows=[]
    def files():return {p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in first.iterdir() if p.is_file()}
    def count():
        with sqlite3.connect(root/'gateway-state/owner.sqlite3') as db:return db.execute('SELECT connection_count FROM pairing_devices WHERE device_id=?',(c['state']['device_id'],)).fetchone()[0]
    before=files();counter=count()
    try:
        for command in ('connect','pair','bootstrap-proof'):
            for label,value in [('external','external'),('empty',''),('unknown','BACKEND_SECRET_SHOULD_NOT_ECHO_12345'),('nonutf8',os.fsdecode(bytes([255])))]:
                directory=first if command=='connect' else root/('refused-'+command+'-'+label)
                p=subprocess.Popen([daemon,command,'--data-dir',str(directory)],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env|{'FINTETHER_EXECUTION_BACKEND':value,'FINSAFE_BIN':str(missing),'FINTETHER_TLS_CA_FILE':str(c['cert'])});print('OWN_RESOURCE started backend startup probe pid='+str(p.pid),flush=True)
                try:
                    try:p.wait(timeout=3)
                    except subprocess.TimeoutExpired:pass
                    diagnostic=failure_record(p,secrets=c['diagnostic_secrets']+[c['state']['device_token']]);record={'command':command,'selection':label,'pid':p.pid,'returncode':diagnostic['returncode'],'forced_cleanup':diagnostic['forced_cleanup'],'connected':'Owner-authenticated WSS connected' in diagnostic['stdout'],'stderr':diagnostic['stderr']};rows.append(record);print('BACKEND_STARTUP_DIAGNOSTIC '+json.dumps(record),flush=True)
                    check(not diagnostic['forced_cleanup'] and diagnostic['returncode']!=0 and not record['connected'] and marker.decode() in diagnostic['stderr'],'selected backend refuses before identity/IPC/network with explicit no-fallback error')
                    check('BACKEND_SECRET_SHOULD_NOT_ECHO_12345' not in diagnostic['stdout']+diagnostic['stderr'],'backend error never echoes arbitrary configuration')
                    check(files()==before and count()==counter and not(first/'proof.sock').exists(),'unavailable selection preserves private pin/key files and exact enrollment counter, no IPC')
                    if command!='connect':check(not directory.exists(),'unavailable backend refuses before creating new private identity/context')
                finally:
                    if p.poll() is None:p.kill();p.communicate(timeout=5)
                    print('OWN_RESOURCE stopped backend startup probe pid='+str(p.pid),flush=True)
        for command in ('connect','pair','bootstrap-proof'):
            directory=first if command=='connect' else root/('refused-finsafe-missing-'+command)
            p=subprocess.Popen([daemon,command,'--data-dir',str(directory),'--execution-backend','finsafe'],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env|{'FINTETHER_EXECUTION_BACKEND':'finsafe','FINSAFE_BIN':str(missing),'FINTETHER_TLS_CA_FILE':str(c['cert'])});p.wait(timeout=3)
            diagnostic=failure_record(p,secrets=c['diagnostic_secrets']+[c['state']['device_token']])
            check(diagnostic['returncode']!=0 and marker.decode() in diagnostic['stderr'],'finsafe without CLI refuses before identity/IPC')
        env['FINSAFE_BIN']=str(missing);c['run_connect'](first);env['FINTETHER_EXECUTION_BACKEND']='builtin';second=root/'b';status,_=c['run_pair'](second,c['mint']());check(status==0,'explicit builtin pairing succeeds with optional guard absent');c['run_connect'](first)
        check(count()==counter+2,'unset and explicit builtin actually reconnect via authenticated WSS without optional backend')
        check(all(files()[n]==before[n] for n in ('pairing.json','device.key')),'normal startup never overwrites original private owner/application/device pins')
        check(not missing.exists() and not(first/'execution-ledger/history.jsonl').exists(),'optional binary never required/created; startup floor has zero tool effects/no ledger claim')
        if c['args'].default_evidence:c['args'].default_evidence.write_text(json.dumps({'kind':'US-AC-2 bounded owner-command startup selection floor','probes':rows,'normal_positive':'actual default pair plus unset/builtin authenticated WSS reconnect and explicit builtin pair','pins_sha256':{n:before[n] for n in ('pairing.json','device.key')},'effects':0,'limits':'Owner transport accepts builtin|finsafe; invalid/external/missing-CLI refuse fail-closed. No Enterprise/full US-AC-2/browser claim.'},indent=2)+'\n')
    finally:env.clear();env.update(original)
