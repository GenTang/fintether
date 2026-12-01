"""Native trusted reference broker: real loopback+PKCE, memory-only credentials.
NOT FinDesk integration or persistent OS secure-store implementation. No synthetic
OAuth rows: all credentials are issued by the normal gateway token endpoint.
"""
import base64,hashlib,http.client,http.server,json,queue,secrets,threading,urllib.parse,uuid

class Broker:
    def __init__(self,c,mcp,owner_get,fresh,check,sensitive):
        self.c=c;self.mcp=mcp;self.owner_get=owner_get;self.fresh=fresh;self.check=check;self.sensitive=sensitive;self.callback=queue.Queue(maxsize=1)
        broker=self
        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self,*args):pass
            def do_GET(self):
                query=urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
                if urllib.parse.urlsplit(self.path).path!='/callback' or query.get('state')!=[broker.state] or query.get('iss')!=[broker.c['origin']] or len(query.get('code',[]))!=1:
                    self.send_error(400);return
                broker.callback.put_nowait(query['code'][0]);self.send_response(200);self.end_headers();self.wfile.write(b'Authorization received')
        self.server=http.server.HTTPServer(('127.0.0.1',0),Handler);self.redirect='http://127.0.0.1:'+str(self.server.server_port)+'/callback'
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start();self.pair=None
    def close(self):self.server.shutdown();self.server.server_close();self.thread.join(timeout=3)
    def token(self,fields):
        status,_,raw=self.c['request']('/oauth/token','POST',fields,native=True)
        data=json.loads(raw)
        if status==200:self.sensitive.extend([data['access_token'],data['refresh_token']])
        return status,data
    def rpc(self,name,args,access=None):
        x=http.client.HTTPSConnection('localhost',self.c['public_port'],context=self.c['tls'],timeout=12)
        try:
            x.request('POST','/mcp',json.dumps({'jsonrpc':'2.0','id':uuid.uuid4().hex,'method':'tools/call','params':{'name':name,'arguments':args}}),{'Content-Type':'application/json','Authorization':'Bearer '+(access or self.pair['access_token'])});r=x.getresponse();raw=r.read();return r.status,json.loads(raw)
        finally:x.close()
    def value(self,result):return json.loads(result[1]['result']['content'][0]['text'])
    def begin(self,grant,**alter):
        self.verifier=secrets.token_urlsafe(48);self.state=secrets.token_urlsafe(24)
        q={'response_type':'code','client_id':self.mcp,'redirect_uri':self.redirect,'resource':self.c['origin']+'/mcp','scope':'fintether.device','code_challenge':base64.urlsafe_b64encode(hashlib.sha256(self.verifier.encode()).digest()).decode().rstrip('='),'code_challenge_method':'S256','state':self.state,'grant_id':grant};q.update(alter)
        return self.owner_get('/oauth/authorize?'+urllib.parse.urlencode(q))
    def issue(self,grant,fresh=True,probe=False,expire=False):
        if fresh:self.fresh(grant)
        if probe:
            self.check(self.begin('not-a-default-grant')[0]==403,'broker unknown/wrong grant cannot reuse bootstrap receipt')
            self.check(self.begin(grant,client_id='https://wrong.invalid/mcp.json')[0]==403,'broker wrong MCP client denied without consuming matching receipt')
        status,headers,page=self.begin(grant);self.check(status==303 and 'Choose one device' not in page,'grant-bound first-party code issued without repeated picker')
        location=next(v for k,v in headers if k.lower()=='location');target=urllib.parse.urlsplit(location)
        self.check(target.scheme+'://'+target.netloc+target.path==self.redirect,'broker callback exact live loopback listener')
        x=http.client.HTTPConnection('127.0.0.1',self.server.server_port,timeout=5)
        try:x.request('GET',target.path+'?'+target.query);r=x.getresponse();r.read();self.check(r.status==200,'actual loopback callback validates issuer and state')
        finally:x.close()
        code=self.callback.get(timeout=3);self.sensitive.append(code)
        fields={'grant_type':'authorization_code','client_id':self.mcp,'redirect_uri':self.redirect,'resource':self.c['origin']+'/mcp','code':code,'code_verifier':self.verifier}
        if expire:
            # Deliberate real gateway60s code lifetime, not a guessed startup wait.
            threading.Event().wait(61)
            self.check(self.token(fields)[0]==400,'actual unexchanged broker code expires without token issuance')
            return None
        if probe:
            self.check(self.token(fields|{'resource':self.c['origin']+'/v1'})[0]==400,'MCP code cannot become owner audience')
            self.check(self.token(fields|{'client_id':'https://wrong.invalid/mcp.json'})[0]==400,'broker code exact client binding')
            self.check(self.token(fields|{'code_verifier':'z'*43})[0]==400,'broker code wrong PKCE verifier denied')
        status,pair=self.token(fields);self.check(status==200 and pair['token_type']=='Bearer','real gateway issues broker MCP access/refresh credentials');self.pair=pair
        if probe:
            self.check(self.token(fields)[0]==400,'successful broker code exchange is single use')
            self.check(self.rpc('list_devices',{})[0]==401,'code replay revokes actually issued credential family')
        return pair
    def rotate(self):
        status,pair=self.token({'grant_type':'refresh_token','client_id':self.mcp,'resource':self.c['origin']+'/mcp','refresh_token':self.pair['refresh_token']})
        self.check(status==200,'actual default broker refresh rotation retains exact grant audience')
        self.pair=pair;self.check(self.rpc('list_devices',{})[0]==200,'rotated default broker access works');return pair
    def denied(self,pair,label):
        self.check(self.rpc('list_devices',{},pair['access_token'])[0]==401,label+' rejects old access')
        self.check(self.token({'grant_type':'refresh_token','client_id':self.mcp,'resource':self.c['origin']+'/mcp','refresh_token':pair['refresh_token']})[0]==400,label+' rejects old refresh')

def execute(b,c,read,write,owner_access):
    check=b.check;device=c['state']['device_id'];call={'device_id':device,'tool':'fs_read','intent':'read','args':{'path':'oracle.txt'}}
    listed=b.rpc('list_devices',{});check(listed[0]==200 and [x['device_id'] for x in b.value(listed)]==[device],'broker MCP lists only exact default device while both devices online')
    check(b.rpc('list_devices',{},owner_access)[0]==401,'owner API bearer is never an MCP credential')
    check('UNCHANGED_DEFAULT_FILE' in json.dumps(b.value(b.rpc('call_device_tool',call))),'actual default broker-token read matches owned file')
    bad=b.rpc('call_device_tool',call|{'device_id':'wrong-device'});check(bad[0]!=200 or bad[1]['result']['isError'],'default bearer cannot choose another device')
    bad=b.rpc('call_device_tool',call|{'args':{'path':'../outside.txt'}});check('UNCHANGED_DEFAULT_FILE' not in json.dumps(bad) and bad[1]['result']['isError'],'actual current rooted policy denies outside read')
    target={'device_id':device,'tool':'fs_write','intent':'write','call_id':str(uuid.uuid4()),'args':{'path':'broker-effect.txt','content':'OWNED_DEFAULT_BROKER_WRITE'}}
    check(len(target['call_id'])==36,'fixture uses existing canonical36-character call identity, not32hex')
    paused=b.value(b.rpc('call_device_tool',target))
    if paused.get('error_code')!='needs_approval' or (write/'broker-effect.txt').exists():
        codes={'needs_approval','device_offline','device_busy','grant_denied','timed_out','authorization_ended','policy_denied','storage_unavailable','invalid_arguments','tool_unavailable','dispatch_in_progress'}
        ledger_path=c['first']/'execution-ledger/history.jsonl';audit_path=c['first']/'owner-wss-audit/events.jsonl';kinds=[json.loads(x)['kind'] for x in audit_path.read_text().splitlines()]
        diagnostic={'error_code':paused.get('error_code') if paused.get('error_code') in codes else 'other_or_absent','file_exists':(write/'broker-effect.txt').exists(),'expected_effect_bytes':(write/'broker-effect.txt').exists() and (write/'broker-effect.txt').read_bytes()==b'DO_NOT_REPEAT_DEFAULT_EFFECT','ledger_exists':ledger_path.exists(),'ledger_bytes':ledger_path.stat().st_size if ledger_path.exists() else 0,'daemon_audit_kinds':{k:kinds.count(k) for k in set(kinds)}}
        print('DEFAULT_WRITE_PAUSE_DIAGNOSTIC '+json.dumps(diagnostic),flush=True)
    check(paused.get('error_code')=='needs_approval' and not (write/'broker-effect.txt').exists(),'actual default write paused before file effect')
    check(b.value(b.rpc('call_device_tool',target))==paused,'default duplicate pending call reuses one canonical pause')
    status,_,_=c['request']('/v1/approvals/'+paused['request_id']+'/decision','POST',{'csrf':c['csrf'],'request_id':paused['request_id'],'args_digest':paused['args_digest'],'decision':'approve'},c['auth']);check(status==200,'fresh owner actual approval for broker default write')
    result=b.value(b.rpc('get_task',{'request_id':paused['request_id']}));check(result.get('execution_available') is True and (write/'broker-effect.txt').read_text()=='OWNED_DEFAULT_BROKER_WRITE','broker receives same-grant result and exact real approved write')
    ledger=c['first']/'execution-ledger/history.jsonl';before=ledger.read_bytes();check(bool(before),'independent real default write durable ledger exists')
    (write/'broker-effect.txt').write_text('DO_NOT_REPEAT_DEFAULT_EFFECT')
    check(b.value(b.rpc('call_device_tool',target))==result['result']['result'],'broker completed duplicate returns data only')
    check((write/'broker-effect.txt').read_text()=='DO_NOT_REPEAT_DEFAULT_EFFECT' and ledger.read_bytes()==before,'independent default file sentinel/ledger unchanged by duplicate')
    return before
