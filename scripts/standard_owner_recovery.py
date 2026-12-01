"""Normal gateway offline recovery; owned fixture only, secrets via hidden PTY."""
import base64,errno,hashlib,http.client,json,os,pty,re,secrets,select,signal,sqlite3,subprocess,termios,time,urllib.parse

def run(c):
    root,args,request,check,origin,device,pins=[c[k] for k in ('root','args','request','check','origin','first','state')]
    auth,csrf=c['auth'],c['csrf'];client='https://reference.example/recovery.json';redirect='http://127.0.0.1:54672/callback';newpass=secrets.token_urlsafe(32);gateway=None
    cmd=[str(args.gateway.resolve()),'--owner-reset','--data-dir',str(root/'gateway-state'),'--owner-origin',origin]
    def console(values=(),interrupt=False,other=None):
        master,slave=pty.openpty();before=termios.tcgetattr(slave);p=None;data=bytearray();i=0
        try:
            p=subprocess.Popen(other or cmd,stdin=slave,stdout=slave,stderr=slave,env=c['env']);print('OWN_RESOURCE recovery console pid='+str(p.pid),flush=True)
            prompts=[b'Type RESET to continue: ',b'New owner password: ',b'Confirm new owner password: '];end=time.monotonic()+12
            while p.poll() is None:
                if time.monotonic()>end:raise RuntimeError('console fixture timed out')
                if select.select([master],[],[],.05)[0]:
                    try:data.extend(os.read(master,4096))
                    except OSError as e:
                        if e.errno!=errno.EIO:raise
                if i<len(values) and prompts[i] in data:
                    if i>0:check(not(termios.tcgetattr(slave)[3]&termios.ECHO),'recovery new password prompt hidden')
                    if interrupt and i==1:p.send_signal(signal.SIGINT);i=99
                    else:os.write(master,values[i].encode()+b'\n');i+=1
            check(termios.tcgetattr(slave)==before,'recovery console terminal fully restored')
            check(newpass.encode() not in data,'recovery password never echoed')
            return p.returncode,bytes(data)
        finally:
            if p and p.poll() is None:p.kill();p.wait(timeout=5)
            os.close(master);os.close(slave)
    def raw(path,value,access=None):
        x=http.client.HTTPSConnection('localhost',c['public_port'],context=c['tls'],timeout=12);h={'Content-Type':'application/json','Connection':'close'}
        if access:h['Authorization']='Bearer '+access
        else:h|={'Origin':origin,'Cookie':auth,'X-CSRF-Token':csrf}
        try:x.request('POST',path,json.dumps(value),h);r=x.getresponse();return r.status,json.loads(r.read())
        finally:x.close()
    def rpc(access,name,arguments):return raw('/mcp',{'jsonrpc':'2.0','id':'recovery-reference','method':'tools/call','params':{'name':name,'arguments':arguments}},access)
    def body(r):return json.loads(r[1]['result']['content'][0]['text'])
    def authorize():
        check(raw('/v1/oauth/clients',{'client_id':client,'client_name':'Unverified recovery reference','redirect_uris':[redirect]})[0]==200,'fresh owner registers explicit fixture reference')
        verifier=secrets.token_urlsafe(48);state=secrets.token_urlsafe(24);fields={'response_type':'code','client_id':client,'redirect_uri':redirect,'resource':origin+'/mcp','scope':'fintether.device','state':state,'code_challenge':base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('='),'code_challenge_method':'S256'}
        status,_,page=request('/oauth/authorize?'+urllib.parse.urlencode(fields),cookie=auth);check(status==200,'actual fresh OAuth consent')
        status,headers,_=request('/oauth/consent','POST',{'csrf':csrf,'request_id':c['hidden'](page,'request_id'),'device_id':pins['device_id'],'scope':'fs_read fs_write','decision':'approve'},auth);check(status==303,'explicit read/write grant consent')
        v=urllib.parse.parse_qs(urllib.parse.urlsplit(next(v for k,v in headers if k.lower()=='location')).query);check(v['state']==[state] and v['iss']==[origin],'reference validates state and issuer')
        status,_,data=request('/oauth/token','POST',{'grant_type':'authorization_code','client_id':client,'redirect_uri':redirect,'resource':origin+'/mcp','code':v['code'][0],'code_verifier':verifier},native=True);check(status==200,'actual PKCE credential before or after recovery');return json.loads(data)
    denied=subprocess.run(cmd,stdin=subprocess.DEVNULL,capture_output=True,env=c['env']);check(denied.returncode!=0 and b'interactive terminal' in denied.stderr,'nonTTY reset refuses before touching credential state')
    creds=authorize();old_auth=auth;oldcsrf=csrf;dbpath=root/'gateway-state/owner.sqlite3'
    with sqlite3.connect(dbpath) as db:owner_before=db.execute('SELECT tenant_id,issuer,subject FROM local_owner').fetchone()
    read=root/'reset-read';write=root/'reset-write';read.mkdir(mode=0o700);write.mkdir(mode=0o700);(read/'oracle.txt').write_text('OWNER_RECOVERY_READ_ORACLE');policy=root/'reset-policy.json';policy.write_text('{"default":"deny","tiers":{"read":"allow","write":"allow"}}');policy.chmod(0o600);pins_before=(device/'pairing.json').read_bytes()
    def journey():
        nonlocal gateway,auth,csrf
        readcall={'device_id':pins['device_id'],'tool':'fs_read','intent':'read','args':{'path':'oracle.txt'}}
        check('OWNER_RECOVERY_READ_ORACLE' in json.dumps(body(rpc(creds['access_token'],'call_device_tool',readcall))),'actual normal daemon pre-reset read')
        need=body(rpc(creds['access_token'],'call_device_tool',{'device_id':pins['device_id'],'tool':'fs_write','intent':'write','args':{'path':'old-pending.txt','content':'MUST_NOT_EXECUTE'}}));check(need.get('error_code')=='needs_approval' and not(write/'old-pending.txt').exists(),'actual pre-reset canonical write pause exists without effect')
        before=(device/'device.key').read_bytes()
        status,out=console();check(status!=0 and b'stop the protected gateway' in out,'live gateway excludes console reset')
        c['process'].terminate();c['process'].wait(timeout=5)
        check(console(['no'])[0]!=0,'explicit decline cannot reset')
        check(console(['RESET',newpass],interrupt=True)[0]!=0,'SIGINT hidden prompt cancels recovery')
        check(console(['RESET',newpass,newpass+'x'])[0]!=0,'mismatched confirmation cannot reset')
        wrong=cmd[:-1]+['https://wrong-owner.example'];check(console(other=wrong)[0]!=0,'foreign issuer cannot reset owner identity')
        status,_=console(['RESET',newpass,newpass]);check(status==0,'actual hidden console reset completes')
        with sqlite3.connect(dbpath) as db:
            check(db.execute('SELECT tenant_id,issuer,subject FROM local_owner').fetchone()==owner_before,'durable owner Principal preserved exactly')
            check(db.execute('SELECT count(*) FROM agent_grants WHERE revoked IS NULL').fetchone()[0]==0 and db.execute('SELECT count(*) FROM oauth_families WHERE revoked=0').fetchone()[0]==0,'all delegated grants and token families durably revoked')
            check(db.execute('SELECT state FROM standard_approvals WHERE request_id=?',(need['request_id'],)).fetchone()[0]=='cancelled','actual pending canonical approval durably cancelled')
            check(db.execute("SELECT count(*) FROM oauth_events WHERE kind='owner_console_recovery'").fetchone()[0]==1,'independent durable recovery audit exactly once')
            check(db.execute('SELECT count(*) FROM pairing_devices').fetchone()[0]==1,'enrollment preserved not silently unpaired')
        check((device/'pairing.json').read_bytes()==pins_before and (device/'device.key').read_bytes()==before,'device key and full owner pins unchanged')
        gateway=subprocess.Popen(c['command'],env=c['env'],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);print('OWN_RESOURCE restarted recovery gateway pid='+str(gateway.pid),flush=True)
        end=time.monotonic()+10
        while True:
            try:request('/owner/login');break
            except (OSError,http.client.HTTPException):
                if time.monotonic()>end:raise RuntimeError('recovery gateway restart timed out')
                time.sleep(.02)
        check(request('/owner/session',cookie=old_auth)[0]==401,'old owner session refused after required restart')
        check(rpc(creds['access_token'],'get_task',{'request_id':need['request_id']})[0]==401,'old MCP access credential cannot recover cancelled content')
        check(request('/oauth/token','POST',{'grant_type':'refresh_token','client_id':client,'resource':origin+'/mcp','refresh_token':creds['refresh_token']},native=True)[0]==400,'old refresh family refused')
        def login(password):
            _,headers,page=request('/owner/login');pre=c['cookie'](headers,'__Host-ft_login');return request('/owner/login','POST',{'csrf':c['hidden'](page,'csrf'),'password':password},pre)
        check(login(c['password'])[0]==401,'old password refused')
        # Existing throttle imposes one-second backoff after that deliberate failure.
        failed_second=int(time.time())
        while int(time.time())<=failed_second:time.sleep(.02)
        status,headers,_=login(newpass);check(status==303,'new password fresh sign-in succeeds');auth=c['cookie'](headers,'__Host-ft_owner');_,_,page=request('/owner',cookie=auth);csrf=c['hidden'](page,'csrf')
        check(request('/v1/approvals/'+need['request_id']+'/decision','POST',{'csrf':csrf,'request_id':need['request_id'],'args_digest':need['args_digest'],'decision':'approve'},auth)[0]==410,'fresh owner cannot revive old cancelled approval: exact expired/cancelled Gone mapping')
        fresh=authorize();end=time.monotonic()+10
        while True:
            answer=rpc(fresh['access_token'],'call_device_tool',readcall)
            if 'OWNER_RECOVERY_READ_ORACLE' in json.dumps(answer):break
            if time.monotonic()>end:raise RuntimeError('fresh authorization read did not reconnect')
            time.sleep(.1)
        check(True,'same enrolled normal daemon reconnects and fresh explicit authorization reads again')
        check(not(write/'old-pending.txt').exists() and not(device/'execution-ledger/history.jsonl').exists(),'independent no old pending write effect or durable mutation claim')
    try:c['run_connect'](device,during=journey,read_config=(read,policy),write_root=write)
    finally:
        if gateway:
            if gateway.poll() is None:gateway.terminate()
            gateway.wait(timeout=5);print('OWN_RESOURCE stopped recovery gateway pid='+str(gateway.pid),flush=True)
