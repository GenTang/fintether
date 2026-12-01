"""Owned Linux reference client -> normal Mac gateway/daemon. NO CIMD bypass."""
import json,os,select,sqlite3,subprocess,time,uuid
from pathlib import Path

# Only public Python code/port reach argv. Codes/tokens stay in private pipes,
# never env/argv/logs. No browser/actual redirect-listener compatibility claim.
CLIENT = r'''
import base64,hashlib,http.client,json,secrets,socket,ssl,sys,urllib.parse
port=int(sys.argv[1]);origin='https://localhost:'+str(port)
tls=ssl.create_default_context(cafile='/aa9-test-ca.pem')
class Connection(http.client.HTTPSConnection):
 def connect(self):
  raw=socket.create_connection(('host.docker.internal',port),timeout=12)
  self.sock=tls.wrap_socket(raw,server_hostname='localhost')
def req(path,method='GET',body=None,headers=None):
 x=Connection('localhost',port,timeout=12)
 try:
  x.request(method,path,body,headers or {});r=x.getresponse();data=r.read(131073)
  assert len(data)<=131072
  return {'status':r.status,'headers':dict(r.getheaders()),'body':data.decode()}
 finally:x.close()
token=None;client=None;redirect='http://127.0.0.1:54672/callback'
for line in sys.stdin:
 try:
  q=json.loads(line);op=q['op']
  if op=='request':out=req(q['path'])
  elif op=='begin':
   client=q['client'];verifier=secrets.token_urlsafe(48);state=secrets.token_urlsafe(24)
   out={'query':urllib.parse.urlencode({'response_type':'code','client_id':client,'redirect_uri':redirect,'resource':origin+'/mcp','scope':'fintether.device','code_challenge':base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('='),'code_challenge_method':'S256','state':state})}
  elif op=='exchange':
   u=urllib.parse.urlsplit(q['location']);p=urllib.parse.parse_qs(u.query)
   assert u.scheme+'://'+u.netloc+u.path==redirect and p['state']==[state] and p['iss']==[origin]
   r=req('/oauth/token','POST',urllib.parse.urlencode({'grant_type':'authorization_code','client_id':client,'redirect_uri':redirect,'resource':origin+'/mcp','code':p['code'][0],'code_verifier':verifier}),{'Content-Type':'application/x-www-form-urlencoded'})
   assert r['status']==200;token=json.loads(r['body'])['access_token'];out={'status':200,'cloud_credential_retained':True}
  elif op=='rpc':
   assert token
   r=req('/mcp','POST',json.dumps({'jsonrpc':'2.0','id':'owned-cloud-reference','method':q.get('method','tools/call'),'params':q['params']}),{'Content-Type':'application/json','Authorization':'Bearer '+token})
   out={'status':r['status'],'data':json.loads(r['body'])}
  else:raise ValueError()
  print(json.dumps({'ok':out}),flush=True)
 except Exception:
  print(json.dumps({'error':'cloud_reference_refused'}),flush=True)
'''

def run(c):
    root,cert,origin,request,check,auth,csrf,pins,device=[c[k] for k in ('root','cert','origin','request','check','auth','csrf','state','first')]
    docker=['docker','--context','orbstack'];name='aa9-cloud-journey-'+uuid.uuid4().hex[:12];cloud=None;created=False
    def call(q):
        cloud.stdin.write(json.dumps(q)+'\n');cloud.stdin.flush()
        if not select.select([cloud.stdout],[],[],18)[0]:raise RuntimeError('owned cloud client response timeout')
        line=cloud.stdout.readline();answer=json.loads(line)
        if 'error' in answer:raise RuntimeError('owned cloud client refused operation')
        return answer['ok']
    def rpc(name,args):return call({'op':'rpc','params':{'name':name,'arguments':args}})
    def body(r):return json.loads(r['data']['result']['content'][0]['text'])
    try:
        subprocess.run(docker+['network','create','--label','fintether.owner=aa9',name],check=True,stdout=subprocess.DEVNULL);created=True
        print('OWN_RESOURCE created network '+name,flush=True)
        cloud=subprocess.Popen(docker+['run','--rm','-i','--pull=never','--name',name,'--network',name,'--read-only','--cap-drop=ALL','--security-opt','no-new-privileges','--pids-limit','32','--memory','64m','--cpus','0.5','--user','65534:65534','--mount',f'type=bind,source={cert},target=/aa9-test-ca.pem,readonly','python:3.12-slim','python','-u','-c',CLIENT,str(c['public_port'])],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True)
        print('OWN_RESOURCE started OrbStack reference pid='+str(cloud.pid),flush=True)
        discover=call({'op':'request','path':'/mcp'});check(discover['status']==401 and 'resource_metadata' in json.dumps(discover['headers']),'actual cloud TLS unauthenticated MCP discovery')
        prm=call({'op':'request','path':'/.well-known/oauth-protected-resource'});check(prm['status']==200 and json.loads(prm['body'])['resource']==origin+'/mcp','cloud reference validates actual protected resource')
        metadata=call({'op':'request','path':'/.well-known/oauth-authorization-server'});check(metadata['status']==200 and json.loads(metadata['body'])['issuer']==origin,'cloud validates AS issuer over verified per-client test TLS')
        private='https://127.0.0.1/metadata.json'
        query=call({'op':'begin','client':private})['query']
        status,_,_=request('/oauth/authorize?'+query,cookie=auth)
        check(status==400,'production unknown private CIMD refused; NOT public metadata success')
        client='https://reference.example/owned-cloud.json';redirect='http://127.0.0.1:54672/callback'
        import http.client
        x=http.client.HTTPSConnection('localhost',c['public_port'],context=c['tls'],timeout=12)
        try:
            x.request('POST','/v1/oauth/clients',json.dumps({'client_id':client,'client_name':'Unverified owned OrbStack reference','redirect_uris':[redirect]}),{'Origin':origin,'Cookie':auth,'X-CSRF-Token':csrf,'Content-Type':'application/json'});r=x.getresponse();r.read();check(r.status==200,'fresh owner explicit preregistration fallback, NOT CIMD')
        finally:x.close()
        query=call({'op':'begin','client':client})['query'];status,_,page=request('/oauth/authorize?'+query,cookie=auth);check(status==200,'cloud generated S256/state reaches actual owner consent')
        status,headers,_=request('/oauth/consent','POST',{'csrf':csrf,'request_id':c['hidden'](page,'request_id'),'device_id':pins['device_id'],'scope':'fs_read fs_write','decision':'approve'},auth);check(status==303,'fresh owner explicit exact read-write grant')
        location=next(v for k,v in headers if k.lower()=='location')
        check(call({'op':'exchange','location':location})['cloud_credential_retained'],'actual cloud validates callback state/issuer and exchanges PKCE code; token stays cloud')
        read=root/'cloud-read';write=root/'cloud-write';read.mkdir(mode=0o700);write.mkdir(mode=0o700);(read/'oracle.txt').write_text('OWNED_CLOUD_READ_ORACLE')
        policy=root/'cloud-policy.json';policy.write_text('{"default":"deny","tiers":{"read":"allow","write":"allow"}}');policy.chmod(0o600)
        def journey():
            devices=rpc('list_devices',{});check(devices['status']==200 and pins['device_id'] in json.dumps(devices['data']),'cloud MCP lists only actual enrolled authorized device')
            read_call={'device_id':pins['device_id'],'tool':'fs_read','intent':'read','args':{'path':'oracle.txt'}}
            check('OWNED_CLOUD_READ_ORACLE' in json.dumps(body(rpc('call_device_tool',read_call))),'actual cloud MCP read matches independent owned oracle')
            target={'device_id':pins['device_id'],'tool':'fs_write','intent':'write','call_id':str(uuid.uuid4()),'args':{'path':'effect.txt','content':'OWNED_CLOUD_WRITE_ORACLE'}}
            n=body(rpc('call_device_tool',target));check(n.get('error_code')=='needs_approval' and not(write/'effect.txt').exists(),'actual signed daemon write paused before effect')
            check(body(rpc('call_device_tool',target))==n,'cloud retry retains exact canonical pause nonce')
            status,_,_=request('/v1/approvals/'+n['request_id']+'/decision','POST',{'csrf':csrf,'request_id':n['request_id'],'args_digest':n['args_digest'],'decision':'approve'},auth);check(status==200,'fresh owner actual canonical approval HTTP continuation')
            result=body(rpc('get_task',{'request_id':n['request_id']}));check(result.get('execution_available') is True and result['result']['result'] is not None and (write/'effect.txt').read_text()=='OWNED_CLOUD_WRITE_ORACLE','cloud same-grant terminal result and exact actual file effect')
            ledger=device/'execution-ledger/history.jsonl';before=ledger.read_bytes();check(bool(before),'independent private durable effect ledger exists')
            (write/'effect.txt').write_text('DO_NOT_REPEAT_CLOUD_EFFECT')
            check(body(rpc('call_device_tool',target))==result['result']['result'],'cloud completed duplicate DATA only')
            check((write/'effect.txt').read_text()=='DO_NOT_REPEAT_CLOUD_EFFECT' and ledger.read_bytes()==before,'independent sentinel and private ledger unchanged')
            denied=rpc('call_device_tool',read_call|{'args':{'path':'../outside.txt'}});check('OWNED_CLOUD_READ_ORACLE' not in json.dumps(denied) and denied['data']['result']['isError'],'cloud outside-root read refused without content')
            check((device/'pairing.json').read_bytes()==original_pins,'cloud journey cannot overwrite device owner pins')
        original_pins=(device/'pairing.json').read_bytes();c['run_connect'](device,during=journey,read_config=(read,policy),write_root=write)
        with sqlite3.connect(root/'gateway-state/owner.sqlite3') as db:
            check(db.execute('SELECT count(*) FROM standard_approvals').fetchone()[0]==1,'independent canonical approval count exactly one')
        events=[json.loads(line) for line in (device/'owner-wss-audit/events.jsonl').read_text().splitlines()]
        check(sum(e['kind']=='tool_call' for e in events)==2,'independent device audit exactly one actual read and write')
        check(sum(e['kind']=='needs_approval' for e in events)==1,'independent device audit exactly one original canonical pause')
        audit=(root/'gateway-state/owner-audit.jsonl').read_text()
        check('OWNED_CLOUD_WRITE_ORACLE' not in audit and 'OWNED_CLOUD_READ_ORACLE' not in audit,'gateway audit excludes actual file contents')
        print('BOUNDARY production public CIMD NOT proven: no owned public HTTPS metadata endpoint/certificate configured; private URL correctly refused. Browser simulated via native owner HTTP, NOT browser UI. Cloud callback delivered through private IPC, NOT redirect listener compatibility.',flush=True)
    finally:
        if cloud:
            cloud.stdin.close()
            try:cloud.wait(timeout=6)
            except subprocess.TimeoutExpired:
                subprocess.run(docker+['rm','-f',name],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True);cloud.wait(timeout=6)
            cloud.stdout.close();check(cloud.returncode==0,'owned cloud process exits cleanly')
            print('OWN_RESOURCE stopped OrbStack reference pid='+str(cloud.pid),flush=True)
        if created:
            subprocess.run(docker+['network','rm',name],check=True,stdout=subprocess.DEVNULL);print('OWN_RESOURCE removed network '+name,flush=True)
