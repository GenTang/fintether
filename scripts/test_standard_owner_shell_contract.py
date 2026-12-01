"""Reusable Stage5 behavior suite, currently exercised by TEST-ONLY memory adapter.
Passing does not attest a production OS caller or secure-store implementation.
"""
import dataclasses,json,unittest
from standard_owner_shell_contract import Binding,OwnerShellReference

class Transport:
    def __init__(self):self.calls=[];self.invalid=False;self.echo=False;self.epoch=0
    def acquire(self,grant):
        self.calls.append(('acquire',grant));self.epoch+=1;return {'access_token':'fixture-mcp-access-'+str(self.epoch),'refresh_token':'fixture-mcp-refresh-'+str(self.epoch),'token_type':'Bearer'}
    def rpc(self,name,args,access):
        self.calls.append(('mcp',name));return (401,{'error':'unauthorized'}) if self.invalid else (200,{'result':access if self.echo else 'scoped data'})
    def refresh(self,pair):
        self.calls.append(('refresh',));return (400,{'error':'invalid_grant'}) if self.invalid else (200,self.acquire('grant'))

class OwnerShellContract(unittest.TestCase):
    def setUp(self):
        self.owner=object();self.runtime=object();self.t=Transport();self.b=Binding('https://gateway.invalid','https://app.invalid/mcp','grant','device',('tenant','issuer','subject'));self.s=OwnerShellReference(self.t,self.b,self.owner,self.runtime)
    def test_only_host_authenticated_owner_can_acquire(self):
        for caller in (self.runtime,object(),{'role':'owner'},'owner'):
            with self.assertRaises(PermissionError):self.s.connect(caller,self.b)
        self.assertEqual(self.t.calls,[])
        self.assertEqual(self.s.connect(self.owner,self.b),{'state':'connected'})
    def test_runtime_caller_purpose_and_model_tool_separation(self):
        self.s.connect(self.owner,self.b);before=list(self.t.calls)
        for caller in (self.owner,object(),{'role':'runtime'},'runtime'):
            with self.assertRaises(PermissionError):self.s.proxy(caller,self.b,'list_devices',{})
        for purpose in ('owner','bootstrap','approval','arbitrary_signing'):
            with self.assertRaises(PermissionError):self.s.proxy(self.runtime,self.b,'list_devices',{},purpose)
        for name in ('get_credentials','refresh_token','owner_sign_in','approve','bootstrap','/v1/devices/unpair'):
            with self.assertRaises(PermissionError):self.s.proxy(self.runtime,self.b,name,{})
        self.assertEqual(self.t.calls,before)
        self.assertEqual(self.s.proxy(self.runtime,self.b,'list_devices',{}),{'result':'scoped data'})
    def test_binding_tuple_device_and_full_owner_cannot_be_substituted(self):
        self.s.connect(self.owner,self.b);before=list(self.t.calls)
        for field in ('gateway_origin','mcp_client_id','grant_id','device_id','owner'):
            wrong=dataclasses.replace(self.b,**{field:('other','issuer','subject') if field=='owner' else 'wrong'})
            with self.assertRaises(PermissionError):self.s.proxy(self.runtime,wrong,'list_devices',{})
            with self.assertRaises(PermissionError):self.s.connect(self.owner,wrong)
        self.assertEqual(self.t.calls,before)
    def test_credentials_never_in_model_result_view_repr_or_echo(self):
        self.s.connect(self.owner,self.b);result=self.s.proxy(self.runtime,self.b,'list_devices',{});text=json.dumps([result,self.s.view(),repr(self.s)])
        self.assertNotIn('fixture-mcp-access-',text);self.assertNotIn('fixture-mcp-refresh-',text)
        self.t.echo=True;self.assertEqual(self.s.proxy(self.runtime,self.b,'list_devices',{}),{'error_code':'credential_exposure_refused'});self.assertEqual(self.s.view()['state'],'reconnect_required')
    def test_live_denial_clears_memory_and_surfaces_reconnect(self):
        self.s.connect(self.owner,self.b);self.t.invalid=True;self.assertEqual(self.s.proxy(self.runtime,self.b,'list_devices',{}),{'error_code':'reconnect_required'});self.assertEqual(self.s._memory,{})
    def test_refresh_is_runtime_purpose_bound_and_invalid_grant_clears(self):
        self.s.connect(self.owner,self.b)
        with self.assertRaises(PermissionError):self.s.refresh(object(),self.b)
        with self.assertRaises(PermissionError):self.s.refresh(self.runtime,self.b,'owner')
        self.assertEqual(self.s.refresh(self.runtime,self.b),{'state':'connected'});self.t.invalid=True;self.assertEqual(self.s.refresh(self.runtime,self.b),{'error_code':'reconnect_required'});self.assertEqual(self.s._memory,{})
if __name__=='__main__':unittest.main()
