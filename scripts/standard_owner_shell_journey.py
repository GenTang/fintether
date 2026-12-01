"""TEST-ONLY Stage5 conformance using real normal gateway/daemon/OAuth/IPC.
No OS secure store, shipping host, real caller authentication or browser proof.
"""
import dataclasses,hashlib,json
from standard_owner_shell_contract import Binding,OwnerShellReference

def run(c,api,body,owner_token,mcp,broker,grant,read,write,sql,sensitive):
    check=c['check'];state=c['state'];device=c['first'];pins={n:(device/n).read_bytes() for n in ('pairing.json','device.key','trusted-gateway-roster.json')}
    class RealReferenceTransport:
        def __init__(self):self.calls=[]
        def acquire(self,grant_id):
            self.calls.append('acquire');pair=broker.issue(grant_id,fresh=False);broker.pair=None;return pair
        def rpc(self,name,args,access):self.calls.append('mcp');return broker.rpc(name,args,access)
        def refresh(self,pair):
            self.calls.append('refresh');return broker.token({'grant_type':'refresh_token','client_id':mcp,'resource':c['origin']+'/mcp','refresh_token':pair['refresh_token']})
    transport=RealReferenceTransport();owner=object();runtime=object();binding=Binding(c['origin'],mcp,grant['grant_id'],state['device_id'],tuple(state['owner'][k] for k in ('tenant_id','issuer','subject')));shell=OwnerShellReference(transport,binding,owner,runtime)
    def refused(action,label):
        before=list(transport.calls)
        try:action()
        except PermissionError:pass
        else:raise AssertionError(label)
        check(transport.calls==before,label+' before any credential acquisition/HTTP dispatch')
    for caller in (runtime,object(),{'role':'owner'},'owner'):refused(lambda caller=caller:shell.connect(caller,binding),'non-owner cannot invoke trusted-shell OAuth handoff')
    check(shell.connect(owner,binding)=={'state':'connected'} and broker.pair is None,'real PKCE/loopback handoff into TEST-ONLY tuple memory; transport retains no active pair')
    for caller in (owner,object(),{'role':'runtime'},'runtime'):refused(lambda caller=caller:shell.proxy(caller,binding,'list_devices',{}),'model/caller role claim cannot become host-authenticated runtime')
    for field in ('gateway_origin','mcp_client_id','grant_id','device_id','owner'):
        wrong=dataclasses.replace(binding,**{field:('other','issuer','subject') if field=='owner' else 'wrong'})
        refused(lambda wrong=wrong:shell.proxy(runtime,wrong,'list_devices',{}),'cross context denied: '+field)
    for purpose in ('owner','bootstrap','approval','arbitrary_signing'):refused(lambda purpose=purpose:shell.proxy(runtime,binding,'list_devices',{},purpose),'runtime purpose separation: '+purpose)
    for name in ('get_credentials','owner_sign_in','refresh_token','approve','bootstrap','/v1/devices/unpair'):refused(lambda name=name:shell.proxy(runtime,binding,name,{}),'model surface has no owner/credential endpoint: '+name)
    def visible(current,bind):
        listed=current.proxy(runtime,bind,'list_devices',{});items=broker.value((200,listed));check([x['device_id'] for x in items]==[state['device_id']],'authorized reference runtime only sees exact bootstrapped device')
        result=current.proxy(runtime,bind,'call_device_tool',{'device_id':state['device_id'],'tool':'fs_read','intent':'read','args':{'path':'oracle.txt'}});check('UNCHANGED_DEFAULT_FILE' in json.dumps(result),'authorized runtime proxy performs actual rooted read without exporting bearer')
        public=json.dumps([listed,result,current.view(),repr(current)])
        check(not any(secret and secret in public for secret in sensitive),'model-visible result/view/repr contains no actual owner/device/MCP/code/verifier fixture credentials')
    visible(shell,binding)
    for wrong in (owner_token,state['device_token'],json.dumps(grant)):
        check(broker.rpc('list_devices',{},wrong)[0]==401,'actual owner/device/bootstrap value cannot substitute for broker MCP bearer')
    refused(lambda:shell.refresh(object(),binding),'only authorized runtime may request scoped refresh');refused(lambda:shell.refresh(runtime,binding,'owner'),'refresh purpose cannot become owner role')
    check(shell.refresh(runtime,binding)=={'state':'connected'},'actual gateway MCP refresh rotation through purpose-bound trusted reference');before_narrow=dict(shell._memory[binding.storage_key]);visible(shell,binding)
    status,raw=api('/v1/integrations/bootstrap',body(state,('fs_read',)),owner_token);check(status==200 and json.loads(raw)['scope']==['fs_read'],'actual fresh device proof narrows default without widening')
    check(shell.proxy(runtime,binding,'list_devices',{})=={'error_code':'reconnect_required'} and not shell._memory,'actual narrowed-family API denial clears reference active tuple and surfaces reconnect');broker.denied(before_narrow,'contract narrowed real credential')
    check(shell.connect(owner,binding)=={'state':'connected'},'fresh trusted owner handoff obtains valid newly narrowed credential');visible(shell,binding);before_disable=dict(shell._memory[binding.storage_key])
    check(api('/v1/grants/revoke',{'grant_id':grant['grant_id']},owner=True)[0]==200,'actual fresh owner disables default')
    check(shell.refresh(runtime,binding)=={'error_code':'reconnect_required'} and not shell._memory,'actual invalid_grant refresh clears active tuple, not a credential-bearing model error');broker.denied(before_disable,'contract disabled real credential')
    status,raw=api('/v1/integrations/bootstrap',body(state,('fs_read',)),owner_token);check(status==409 and json.loads(raw)['error']=='default_grant_disabled','trusted reference cannot silently bootstrap through disabled tombstone')
    check(sql('SELECT disabled FROM device_defaults WHERE grant_id=?',(grant['grant_id'],))==[(1,)],'independent durable default tombstone before re-enable')
    proof=body(state,('fs_read',));status,raw=api('/v1/grants/default/reenable',{'grant_id':grant['grant_id'],'confirm':'reenable_default','proof':proof},owner=True);check(status==200,'fresh owner CSRF plus current production device proof explicitly reenables default');new=json.loads(raw);check(new['grant_id']!=grant['grant_id'] and new['scope']==['fs_read'],'re-enable creates new grant tuple, never widens scope or revives old grant')
    fresh_binding=dataclasses.replace(binding,grant_id=new['grant_id']);refused(lambda:shell.connect(owner,fresh_binding),'old shell binding cannot silently substitute new grant')
    fresh=OwnerShellReference(transport,fresh_binding,owner,runtime);check(fresh.connect(owner,fresh_binding)=={'state':'connected'},'trusted owner explicitly accepts fresh grant tuple');visible(fresh,fresh_binding)
    check(shell.proxy(runtime,binding,'list_devices',{})=={'error_code':'reconnect_required'} and not shell._memory,'old tuple remains cleared after new default authorized');broker.denied(before_disable,'old grant remains dead after explicit new default')
    check(sql('SELECT revoked FROM agent_grants WHERE grant_id=?',(grant['grant_id'],))[0][0] is not None,'independent old grant never unrevoked');check(all((device/n).read_bytes()==v for n,v in pins.items()),'contract-only lifecycle leaves original private owner/device/trust proof unchanged')
    check((read/'oracle.txt').read_bytes()==b'UNCHANGED_DEFAULT_FILE\n' and not list(write.iterdir()) and not(device/'execution-ledger/history.jsonl').exists(),'independent owned file remains unchanged, zero write effects/no invented ledger proof')
    if c['args'].default_evidence:c['args'].default_evidence.write_text(json.dumps({'kind':'Stage5 TEST-ONLY owner-shell conformance + actual normal pair/WSS/production IPC/OAuth/default lifecycle','unit_caller_model':'opaque host-issued in-process identity REFERENCE ONLY, NOT OS caller authentication','store':'MEMORY ONLY, NOT secure-store conformance','authorized_runtime_proxy_read':True,'owner_device_bootstrap_mcp_substitution_denied':True,'purpose_full_binding_separation':True,'model_credential_nonexposure':True,'narrow_clear_refresh_disable_reenable_newtuple':True,'writes':0,'synthetic_families':0,'pins_sha256':{n:hashlib.sha256(v).hexdigest() for n,v in pins.items()},'limits':'Actual embedding host/caller authentication/OS secure-store/FinDesk FinHub shipping integration NOT implemented or attested; HTTP owner operations NOT browser proof; fullStandard OPEN'},indent=2)+'\n')
