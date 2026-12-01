#!/usr/bin/env python3
"""Real MCP environment provisioning: Docker gateway and native paired daemon.
Build target/docker-linux/debug/fintether-gateway and target/debug/fintetherd first.
No local env CLI or preinstalled interpreter is used to prepare the device.
"""
import base64
import errno
import hashlib
import http.client
import json
import os
from pathlib import Path
import pty
import platform
import re
import secrets
import select
import signal
import shutil
import socket
import ssl
import subprocess
import termios
import time
import urllib.parse
import uuid

REPO = Path(__file__).resolve().parents[1]
RUN = Path(os.environ.get('FINTETHER_ENV_SMOKE_RUN_ROOT',str(REPO/'target/run-check'))) / ('mcp-environment-' + time.strftime('%Y%m%d-%H%M%S'))
RUN.parent.mkdir(parents=True,exist_ok=True)
RUN.mkdir(mode=0o700)
BIN = REPO / 'target/debug'
DAEMON = Path(os.environ.get('FINTETHER_ENV_SMOKE_DAEMON_BIN',str(BIN/'fintetherd')))
LINUX = Path(os.environ.get('FINTETHER_ENV_SMOKE_GATEWAY_BIN',str(REPO/'target/docker-linux/debug/fintether-gateway')))
IMAGE = os.environ.get('FINTETHER_ENV_SMOKE_GATEWAY_IMAGE','finsafe-unix-linux-test:dev')
NAME = 'fintether-env-smoke-' + uuid.uuid4().hex[:10]
VOLUME = NAME + '-state'
checks = []
daemon = None
daemon_log = None
created = False
started = False
env = {k: os.environ[k] for k in ('PATH', 'TMPDIR') if k in os.environ}
report = {'topology': 'Linux Docker gateway -> native '+platform.system()+' '+platform.machine()+' fintetherd',
          'profile': 'debug, normal binaries, no test-hooks', 'checks': checks,
          'run_directory': str(RUN), 'status': 'running'}


def check(ok, label, details=None):
    if not ok:
        raise RuntimeError(label + (": " + json.dumps(details) if details is not None else ""))
    checks.append(label)
    print('PASS ' + label, flush=True)


def docker(*args, **kw):
    return subprocess.run(['docker', *args], check=True, capture_output=True, **kw)


def wait_for(fn, label, timeout=20):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if fn():
                return
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(.15)
    raise RuntimeError('timeout: ' + label)


def hidden(body, name):
    found = re.search(r'name="' + name + r'" value="([a-f0-9]+)"', body)
    if not found:
        raise RuntimeError('missing form field ' + name)
    return found.group(1)


def cookie(headers, name):
    return next(v.split(';', 1)[0] for k, v in headers
                if k.lower() == 'set-cookie' and v.startswith(name + '='))


try:
    check(LINUX.is_file() and DAEMON.is_file(), 'Linux gateway and native daemon binaries exist')
    subprocess.run(['bash', str(REPO/'scripts/gen-test-tls.sh'), str(RUN/'tls')],
                   check=True, capture_output=True)
    tls = ssl.create_default_context(cafile=str(RUN/'tls/ca.pem'))
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        port = s.getsockname()[1]
    origin = 'https://localhost:' + str(port)
    report['origin'] = origin
    setup_origin = 'http://127.0.0.1:8790'
    docker('volume', 'create', '--label', 'fintether.test=docker-host-smoke', VOLUME)
    created = True
    shared_volume=os.environ.get('FINTETHER_ENV_SMOKE_RUN_VOLUME')
    tls_mount=('type=volume,source='+shared_volume+',target=/runcheck,readonly' if shared_volume else f'type=bind,source={RUN}/tls,target=/tls,readonly')
    gateway_tls=(str(RUN/'tls') if shared_volume else '/tls')
    docker('run', '-d', '--name', NAME, '--label', 'fintether.test=docker-host-smoke',
           '--publish', f'127.0.0.1:{port}:8788',
           '--mount', f'type=bind,source={LINUX},target=/usr/local/bin/fintether-gateway,readonly',
           '--mount', tls_mount,
           '--mount', f'type=volume,source={VOLUME},target=/state',
           '--entrypoint', '/usr/local/bin/fintether-gateway',
           IMAGE, '--owner-origin', origin,
           '--http-bind', '0.0.0.0:8788', '--owner-setup-bind', '127.0.0.1:8790',
           '--data-dir', '/state/gateway', '--tls-cert', gateway_tls+'/server.pem', '--tls-key', gateway_tls+'/server.key')
    started = True
    check(docker('exec', NAME, 'uname', '-s').stdout.strip() == b'Linux', 'Gateway runs in Linux Docker container')

    # Setup is intentionally reachable only through container-local loopback.
    # Password and CSRF travel over stdin, never through Docker argv or logs.
    setup_client = '''import http.client,json,sys,urllib.parse
q=json.load(sys.stdin);c=http.client.HTTPConnection('127.0.0.1',8790,timeout=10)
h={};b=None
if q.get('fields') is not None:
 h={'Origin':'http://127.0.0.1:8790','Content-Type':'application/x-www-form-urlencoded'};b=urllib.parse.urlencode(q['fields'])
c.request(q['method'],'/setup',body=b,headers=h);r=c.getresponse()
print(json.dumps([r.status,r.getheaders(),r.read().decode()]))
'''

    def setup(method='GET', fields=None):
        reply = docker('exec', '-i', NAME, 'python3', '-c', setup_client,
                       input=json.dumps({'method': method, 'fields': fields}).encode())
        return json.loads(reply.stdout)

    def request(path, method='GET', fields=None, auth='', token='', payload=None):
        c = http.client.HTTPSConnection('localhost', port, context=tls, timeout=15)
        headers = {'Connection': 'close'}
        body = None
        if fields is not None:
            headers['Content-Type'] = 'application/x-www-form-urlencoded'
            headers['Origin'] = origin
            body = urllib.parse.urlencode(fields)
        if payload is not None:
            headers.update({'Content-Type': 'application/json', 'Origin': origin})
            body = json.dumps(payload)
        if auth:
            headers['Cookie'] = auth
        if token:
            headers['Authorization'] = 'Bearer ' + token
        try:
            c.request(method, path, body=body, headers=headers)
            r = c.getresponse()
            return r.status, r.getheaders(), r.read().decode()
        finally:
            c.close()

    wait_for(lambda: request('/owner/login')[0] in (200, 503), 'gateway HTTPS')
    check(True, 'HTTPS endpoint reachable with verified private CA')
    password = secrets.token_urlsafe(32)
    _, _, page = setup()
    check(setup('POST', {'challenge': hidden(page, 'challenge'), 'csrf': hidden(page, 'csrf'),
                         'password': password, 'confirm': password})[0] == 201,
          'First-run owner provisioned through container loopback only')
    check(setup()[0] == 410, 'First-run setup closes after owner creation')

    def login():
        _, hs, page = request('/owner/login')
        status, hs, _ = request('/owner/login', 'POST', fields={
            'csrf': hidden(page, 'csrf'), 'password': password}, auth=cookie(hs, '__Host-ft_login'))
        check(status == 303, 'Owner HTTPS login succeeds')
        auth = cookie(hs, '__Host-ft_owner')
        return auth, hidden(request('/owner', auth=auth)[2], 'csrf')

    auth, csrf = login()
    check(request('/mcp', 'POST', payload={})[0] == 401, 'Unauthenticated MCP access refused')
    check(request('/.well-known/oauth-authorization-server')[0] == 200, 'OAuth discovery endpoint available')
    status, _, page = request('/v1/enroll/mint', 'POST', fields={'csrf': csrf}, auth=auth)
    match = re.search(r'<strong>([0-9A-Z-]{19})</strong>', page)
    check(status == 200 and bool(match), 'Owner creates one-time device pairing code')
    code = match.group(1)
    device = RUN/'device'
    master, slave = pty.openpty()
    before = termios.tcgetattr(slave)
    pair = subprocess.Popen([str(DAEMON), 'pair', '--data-dir', str(device)],
                            stdin=slave, stdout=slave, stderr=slave,
                            env=env | {'FINTETHER_TLS_CA_FILE': str(RUN/'tls/ca.pem')})
    output = bytearray()
    prompts = [b'Gateway address: ', b'Pairing code: ', b'Pair this device? [y/N]: ']
    values = [origin, code, 'yes']
    sent = 0
    deadline = time.monotonic() + 25
    try:
        while time.monotonic() < deadline:
            if select.select([master], [], [], .1)[0]:
                try:
                    output.extend(os.read(master, 4096))
                except OSError as e:
                    if e.errno != errno.EIO:
                        raise
            if sent < len(prompts) and prompts[sent] in output:
                os.write(master, values[sent].encode() + b'\n')
                sent += 1
            if pair.poll() is not None:
                break
        if pair.poll() is None:
            pair.kill()
        pair.wait(timeout=5)
        check(pair.returncode == 0 and b'Paired. Ready' in output, 'Native host daemon pairs with Docker gateway over verified HTTPS')
        check(code.encode() not in output and termios.tcgetattr(slave) == before, 'Pairing code hidden and terminal restored')
    finally:
        if pair.poll() is None:
            pair.kill(); pair.wait(timeout=5)
        os.close(master); os.close(slave)
    pins = json.loads((device/'pairing.json').read_text())
    device_id = pins['device_id']
    pins_before = (device/'pairing.json').read_bytes()
    check(all((device/f).stat().st_mode & 0o777 == 0o600 for f in ('pairing.json', 'device.key')),
          'Device private key and gateway pins stored with mode 0600')
    environment_policy = RUN/'environment-policy.json'
    environment_policy.write_text(json.dumps({'allowed_recipes':['python','node','python-pptx','node-pptx'],'allow_account_permissions':True}))
    environment_policy.chmod(0o600)
    def start_daemon():
        global daemon, daemon_log
        daemon_log=(RUN/'daemon.log').open('ab')
        daemon=subprocess.Popen([str(DAEMON),'connect','--data-dir',str(device),'--environment-policy',str(environment_policy)],env=env|{'FINTETHER_TLS_CA_FILE':str(RUN/'tls/ca.pem'),'TOKIO_WORKER_THREADS':'1'},stdin=subprocess.DEVNULL,stdout=daemon_log,stderr=daemon_log)
    def stop_daemon():
        if daemon and daemon.poll() is None:
            daemon.send_signal(signal.SIGINT)
            try: daemon.wait(timeout=8)
            except subprocess.TimeoutExpired: daemon.kill();daemon.wait(timeout=5)
        if daemon_log:daemon_log.close()
    start_daemon()
    wait_for(lambda:b'Owner-authenticated WSS connected' in (RUN/'daemon.log').read_bytes(),'environment-only signed connection')
    cache=device/'remote-environments/runtimes/v1'
    check(not list(cache.glob('python-*')) and not list(cache.glob('node-*')),'Device initially has empty managed runtime storage')
    warm_source=os.environ.get('FINTETHER_ENV_SMOKE_WARM_RUNTIME_SOURCE')
    if warm_source:
        for source in Path(warm_source).iterdir():
            if source.is_dir() and not source.is_symlink() and source.name.startswith(('python-','node-')):
                shutil.copytree(source,cache/source.name,symlinks=True)
        report['runtime_cache']='warm verified runtime cache supplied for repeat/stress run'
        check(True,'Warm runtime cache supplied; project dependencies will still be prepared through MCP')
    else:
        report['runtime_cache']='cold; runtimes downloaded and installed through MCP'

    client_id = 'https://fintether-smoke.invalid/native-client.json'
    redirect = 'http://127.0.0.1:54672/callback'
    check(request('/v1/oauth/clients', 'POST', auth=auth,
                  payload={'client_id': client_id, 'client_name': 'Local Docker smoke reference',
                           'redirect_uris': [redirect]})[0] == 403,
          'OAuth client registration without CSRF refused')
    c = http.client.HTTPSConnection('localhost', port, context=tls, timeout=15)
    c.request('POST', '/v1/oauth/clients', json.dumps({'client_id': client_id,
              'client_name': 'Local Docker smoke reference', 'redirect_uris': [redirect]}),
              {'Origin': origin, 'Cookie': auth, 'X-CSRF-Token': csrf, 'Content-Type': 'application/json'})
    r = c.getresponse(); r.read(); check(r.status == 200, 'Owner explicitly registers OAuth reference client'); c.close()

    def authorize(scope, verify_replay=False):
        verifier = secrets.token_urlsafe(48)
        state = secrets.token_urlsafe(24)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')
        q = urllib.parse.urlencode({'response_type': 'code', 'client_id': client_id,
             'redirect_uri': redirect, 'resource': origin+'/mcp', 'scope': 'fintether.device',
             'code_challenge': challenge, 'code_challenge_method': 'S256', 'state': state})
        status, _, page = request('/oauth/authorize?'+q, auth=auth)
        check(status == 200, 'OAuth S256 consent page available for ' + scope)
        status, hs, _ = request('/oauth/consent', 'POST', auth=auth, fields={
            'csrf': csrf, 'request_id': hidden(page, 'request_id'), 'device_id': device_id,
            'scope': scope, 'decision': 'approve'})
        check(status == 303, 'Owner grants exact device and tools: ' + scope)
        location = next(v for k, v in hs if k.lower() == 'location')
        p = urllib.parse.parse_qs(urllib.parse.urlsplit(location).query)
        check(p['state'] == [state] and p['iss'] == [origin], 'OAuth callback state and issuer match')
        fields = {'grant_type': 'authorization_code', 'client_id': client_id,
                  'redirect_uri': redirect, 'resource': origin+'/mcp',
                  'code': p['code'][0], 'code_verifier': verifier}
        status, _, body = request('/oauth/token', 'POST', fields=fields)
        check(status == 200, 'PKCE code exchange succeeds')
        if verify_replay:
            check(request('/oauth/token', 'POST', fields=fields)[0] == 400, 'OAuth authorization code replay refused')
        return json.loads(body)['access_token']

    token = authorize('environment:read environment:prepare' + (' workspace:read workspace:write workspace:execute' if os.environ.get('FINTETHER_WORKSPACE_SMOKE') else ''))
    def rpc(method, params, access=token):
        status, _, body = request('/mcp', 'POST', token=access,
                                 payload={'jsonrpc': '2.0', 'id': str(uuid.uuid4()),
                                          'method': method, 'params': params})
        if status != 200:
            raise RuntimeError('MCP HTTP status ' + str(status))
        return json.loads(body)

    def tool(name, arguments, access=token):
        r = rpc('tools/call', {'name': name, 'arguments': arguments}, access)
        if 'result' not in r:
            raise RuntimeError('MCP protocol error: ' + json.dumps(r.get('error')))
        result = r['result']
        return result, json.loads(result['content'][0]['text'])

    def env_tool(name, **arguments):
        return tool(name,dict(device_id=device_id,**arguments))
    initialized=rpc('initialize',{'protocolVersion':'2024-11-05','capabilities':{},'clientInfo':{'name':'mcp-environment-reference','version':'1'}})
    check(initialized['result']['protocolVersion']=='2024-11-05','MCP initialize handshake succeeds')
    check(request('/mcp','POST',token=token,payload={'jsonrpc':'2.0','method':'notifications/initialized','params':{}})[0]==202,'MCP initialized notification accepted')
    names={t['name'] for t in rpc('tools/list',{})['result']['tools']}
    check({'get_device_environments','create_device_workspace','plan_workspace_environment','prepare_workspace_environment','get_environment_preparation','cancel_environment_preparation'}<=names,'Environment tools discoverable through MCP')
    result,devices=tool('list_devices',{})
    check(devices[0]['environment_preparation_available'] and devices[0]['callable'],'Environment-only device callable without file-reader configuration')
    result,inventory=env_tool('get_device_environments')
    check(not result['isError'] and len(inventory['providers'])==4 and inventory['environments']==[],'MCP discovers installable providers before runtimes exist',inventory)
    read_only=authorize('environment:read')
    result,denied=tool('create_device_workspace',{'device_id':device_id,'idempotency_key':str(uuid.uuid4())},read_only)
    check(result['isError'],'Read-only environment scope cannot create or prepare environments')
    key=str(uuid.uuid4())
    _,workspace=env_tool('create_device_workspace',idempotency_key=key)
    _,same=env_tool('create_device_workspace',idempotency_key=key)
    check(workspace==same and len(workspace['workspace_id'])==64,'Workspace creation is idempotent and returns an opaque ID')
    workspace_id=workspace['workspace_id']
    def plan(recipe, wid=workspace_id):
        result,p=env_tool('plan_workspace_environment',workspace_id=wid,recipe_id=recipe)
        check(not result['isError'] and p['plan']['packages'] and p['plan_digest']==p['plan_id'],'Device freezes runtime and dependency plan for '+recipe)
        return p
    def prepare(p,key=None):
        args=dict(plan_id=p['plan_id'],plan_digest=p['plan_digest'],idempotency_key=key or str(uuid.uuid4()))
        result,j=env_tool('prepare_workspace_environment',**args)
        check(not result['isError'] and 'preparation_id' in j,'MCP starts asynchronous environment preparation',j)
        return args,j
    def poll(job,timeout=610):
        latest={};deadline=time.monotonic()+timeout;stages=set()
        while time.monotonic()<deadline:
            result,latest=env_tool('get_environment_preparation',preparation_id=job['preparation_id'])
            if result['isError'] and 'state' not in latest:raise RuntimeError(json.dumps(latest))
            stages.add(latest['stage'])
            if latest['state']!='running':
                latest['observed_stages']=sorted(stages)
                return latest
            time.sleep(1)
        raise RuntimeError('environment job did not finish')
    prepared_environments={}
    for recipe in ['python-pptx','node-pptx']:
        p=plan(recipe)
        _,wrong=env_tool('prepare_workspace_environment',plan_id=p['plan_id'],plan_digest='0'*64,idempotency_key=str(uuid.uuid4()))
        check('plan_denied' in wrong.get('error_code',''),'Changed plan digest is refused before installation')
        args,job=prepare(p)
        _,again=env_tool('prepare_workspace_environment',**args)
        check(again['preparation_id']==job['preparation_id'],'Duplicate preparation requests reuse the same job')
        done=poll(job)
        prepared_environments[recipe]=done
        (RUN/(recipe+'-result.json')).write_text(json.dumps(done,indent=2))
        check(done['state']=='ready','Complete environment ready through MCP: '+recipe+' '+str(done.get('diagnostic')))
        check(done['verification']['presentation_generation'] and done['verification']['artifact_probe']['bytes']>1000,'Installed dependencies actually generate a valid PPTX: '+recipe)
        _,again=env_tool('prepare_workspace_environment',**args)
        check(again['state']=='ready' and again['environment_id']==done['environment_id'],'Terminal replay returns the same verified environment')
        result,foreign=tool('get_environment_preparation',{'device_id':device_id,'preparation_id':job['preparation_id']},read_only)
        check(result['isError'],'A different OAuth grant cannot read the preparation')
        if recipe=='python-pptx':
            first_args=args;first_job=job;first_plan=p
    if os.environ.get('FINTETHER_WORKSPACE_SMOKE'):
        import runpy
        runpy.run_path(str(REPO/'scripts/mcp-workspace-scenario.py'))['run'](globals())
    check(b'heartbeat verified' in (RUN/'daemon.log').read_bytes(),'Signed heartbeats continue while environments are downloading/installing')
    _,inventory=env_tool('get_device_environments')
    check(len(inventory['environments'])==2,'Both verified workspace environments discoverable through MCP')
    second_plan=plan('node-pptx')
    result,conflict=env_tool('prepare_workspace_environment',plan_id=second_plan['plan_id'],plan_digest=second_plan['plan_digest'],idempotency_key=first_args['idempotency_key'])
    check(result['isError'] and 'identity_conflict' in conflict.get('error_code',''),'Idempotency key cannot be rebound to another plan')
    _,w2=env_tool('create_device_workspace',idempotency_key=str(uuid.uuid4()))
    cancellation_plan=plan('python-pptx',w2['workspace_id'])
    _,cancel_job=prepare(cancellation_plan)
    env_tool('cancel_environment_preparation',preparation_id=cancel_job['preparation_id'])
    cancelled=poll(cancel_job,30)
    check(cancelled['state']=='cancelled' and cancelled['environment_id'] is None,'MCP cancellation stops preparation without publishing a ready environment')
    connections_before=(RUN/'daemon.log').read_bytes().count(b'Owner-authenticated WSS connected')
    stop_daemon();start_daemon()
    wait_for(lambda:(RUN/'daemon.log').read_bytes().count(b'Owner-authenticated WSS connected')>connections_before,'daemon reconnect')
    recovered={}
    def recovery_ready():
        _,value=env_tool('get_environment_preparation',preparation_id=first_job['preparation_id'])
        recovered.clear();recovered.update(value)
        return value.get('state')=='ready'
    wait_for(recovery_ready,'signed preparation status available after reconnect')
    check(recovered['state']=='ready','Completed preparation remains pollable after daemon restart')
    _,revoke_workspace=env_tool('create_device_workspace',idempotency_key=str(uuid.uuid4()))
    revoke_plan=plan('node-pptx',revoke_workspace['workspace_id'])
    _,revoke_job=prepare(revoke_plan)
    check(request('/v1/grants/revoke','POST',auth=auth,fields={'csrf':csrf,'grant_id':revoke_plan['plan']['binding']['grant_id']})[0]==200,'Owner revokes active provisioning grant')
    check(request('/mcp','POST',token=token,payload={'jsonrpc':'2.0','id':1,'method':'tools/list','params':{}})[0]==401,'Revoked OAuth token cannot poll or start more work')
    def revoked_stopped():
        state=json.loads((device/'remote-environments/jobs'/revoke_job['preparation_id']).read_text())
        return state['state']=='cancelled' and state['environment_id'] is None
    wait_for(revoked_stopped,'revoked provisioning stopped by signed lease revocation',timeout=20)
    check(True,'Gateway grant revocation stops the real device preparation')
    report['status']='passed'
except BaseException as e:
    report['status'] = 'failed'
    report['error_type'] = type(e).__name__
    report['error'] = str(e)
    print('FAIL '+type(e).__name__+': '+str(e), flush=True)
finally:
    if daemon and daemon.poll() is None:
        daemon.send_signal(signal.SIGINT)
        try: daemon.wait(timeout=8)
        except subprocess.TimeoutExpired: daemon.kill(); daemon.wait(timeout=5)
    if daemon_log: daemon_log.close()
    if started:
        logs = subprocess.run(['docker', 'logs', NAME], capture_output=True)
        (RUN/'gateway.log').write_bytes(logs.stdout+logs.stderr)
        subprocess.run(['docker', 'rm', '-f', NAME], check=True, capture_output=True)
    if created:
        docker('volume', 'rm', VOLUME)
    report['check_count'] = len(checks)
    report['cleanup'] = 'Gateway container and private state volume removed; owned native daemon stopped'
    report['boundaries'] = ['No real cloud LLM/client used; reference MCP/OAuth client on host',
                            'OAuth callback validated from redirect response, no browser/redirect-listener compatibility claim',
                            'Builtin execution only; no FinShield isolation validation',
                            'No Windows native run or release packaging validation']
    (RUN/'result.json').write_text(json.dumps(report, ensure_ascii=False, indent=2)+'\n')
    print(json.dumps({'status': report['status'], 'checks': len(checks),
                      'report': str(RUN/'result.json')}, ensure_ascii=False), flush=True)
    if report['status'] != 'passed':
        raise SystemExit(1)
