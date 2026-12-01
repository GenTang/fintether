"""TEST-ONLY Stage5 owner-shell reference/conformance adapter, not a product host.
Opaque object identities stand in for host-authenticated callers ONLY in these
tests. Real integrators must authenticate actual process/IPC callers and provide
OS secure storage. No server, socket, Keychain or production client is added.
"""
from dataclasses import dataclass

@dataclass(frozen=True)
class Binding:
    gateway_origin:str
    mcp_client_id:str
    grant_id:str
    device_id:str
    owner:tuple
    @property
    def storage_key(self):return self.gateway_origin,self.mcp_client_id,self.grant_id

class OwnerShellReference:
    TOOLS=frozenset(('list_devices','call_device_tool','get_task'))
    def __init__(self,transport,binding,owner_caller,runtime_caller):
        if owner_caller is None or runtime_caller is None or owner_caller is runtime_caller:raise ValueError('distinct test host identities required')
        self._transport=transport;self._binding=binding;self._owner=owner_caller;self._runtime=runtime_caller;self._memory={}
    def __repr__(self):return 'OwnerShellReference(TEST_ONLY_MEMORY; NOT shipping host/secure store)'
    def _check(self,caller,binding,expected,purpose='mcp'):
        if caller is not expected or not isinstance(binding,Binding) or binding!=self._binding or purpose!='mcp':raise PermissionError('caller_or_context_refused')
    def _clear(self):
        self._memory.clear();return {'error_code':'reconnect_required'}
    def _install(self,pair):
        if not isinstance(pair,dict) or pair.get('token_type')!='Bearer' or any(not isinstance(pair.get(k),str) or not pair[k] for k in ('access_token','refresh_token')):return self._clear()
        self._memory[self._binding.storage_key]=dict(pair);return {'state':'connected'}
    def connect(self,caller,binding):
        self._check(caller,binding,self._owner)
        try:pair=self._transport.acquire(binding.grant_id)
        except PermissionError:return self._clear()
        return self._install(pair)
    def proxy(self,caller,binding,name,args,purpose='mcp'):
        self._check(caller,binding,self._runtime,purpose)
        if name not in self.TOOLS or not isinstance(args,dict):raise PermissionError('not_a_model_mcp_tool')
        pair=self._memory.get(binding.storage_key)
        if pair is None:return {'error_code':'reconnect_required'}
        status,data=self._transport.rpc(name,args,pair['access_token'])
        if status in (401,403):return self._clear()
        import json
        text=json.dumps(data)
        if any(pair[k] in text for k in ('access_token','refresh_token')):
            self._clear();return {'error_code':'credential_exposure_refused'}
        return data
    def refresh(self,caller,binding,purpose='mcp'):
        self._check(caller,binding,self._runtime,purpose)
        pair=self._memory.get(binding.storage_key)
        if pair is None:return {'error_code':'reconnect_required'}
        status,pair=self._transport.refresh(pair)
        if status!=200:return self._clear()
        return self._install(pair)
    def view(self):return {'state':'connected' if self._memory else 'reconnect_required','storage':'TEST_ONLY_MEMORY','key':self._binding.storage_key}
