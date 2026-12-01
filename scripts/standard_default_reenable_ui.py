"""Actual HTTPS owner HTML flow. No browser/FinDesk/secure-store claim."""
import http.client,json,urllib.parse

def reenable(c,api,body,state,old,token,auth,csrf,sql,check,original_proof):
    request=c['request'];origin=c['origin'];base='/v1/grants/default/reenable/request'
    def disabled():return sql('SELECT disabled FROM device_defaults WHERE device_id=?',(state['device_id'],))==[(1,)] and sql('SELECT count(*) FROM agent_grants WHERE grant_id=? AND revoked IS NULL',(old['grant_id'],))==[(0,)]
    def prepare(proof=None):
        status,raw=api(base,{'grant_id':old['grant_id'],'proof':proof if proof is not None else body(state)},token)
        check(status==200,'trusted owner-app fresh productionIPC proof stages navigation-only re-enable (behavioral RED if absent)')
        value=json.loads(raw);url=value['approval_url'];check(url.startswith(origin+'/owner/grants/default/reenable/') and '?' not in url,'same-origin opaque path only, no token/proof/query redirect')
        check(disabled(),'staging fresh proof never reenables tombstone');return urllib.parse.urlsplit(url).path
    def post(path,fields,extra=None):
        h={'Content-Type':'application/x-www-form-urlencoded','Origin':origin,'Cookie':auth,'Connection':'close'};h.update(extra or {})
        conn=http.client.HTTPSConnection('localhost',c['public_port'],context=c['tls'],timeout=10)
        try:conn.request('POST',path,urllib.parse.urlencode(fields),h);r=conn.getresponse();return r.status,dict(r.getheaders()),r.read().decode()
        finally:conn.close()
    path=prepare();check(request(path)[0]==401,'owner re-enable review requires authenticated owner')
    status,headers,page=request(path,cookie=auth);check(status==200,'actual protected re-enable HTML review')
    check('Re-enable this machine' in page and state['device_id'] in page and old['grant_id'] in page and 'fs_read' in page and 'No permission is restored by opening this page' in page,'review names exact current device/previous grant/maximum scope; navigation is not consent')
    h={k.lower():v for k,v in headers};check('frame-ancestors' in h.get('content-security-policy','') and 'no-store' in h.get('cache-control',''),'trusted HTML retains framing and cache guards')
    check('device_key_proof' not in page and token not in page and 'access_token' not in page and '<script' not in page,'no proof/bearer/script in review HTML')
    check(disabled(),'GET review never reenables')
    check(post(path,{'csrf':'wrong','decision':'reenable_default'})[0]==403,'HTML explicit confirm refuses wrong CSRF')
    check(post(path,{'csrf':csrf,'decision':'reenable_default'},{'Origin':'https://wrong.invalid'})[0]==403,'HTML explicit confirm refuses foreign Origin')
    check(disabled(),'bad CSRF/Origin cannot consume or reenact owner consent')
    check(post(path,{'csrf':csrf,'decision':'cancel'})[0]==303 and disabled(),'explicit cancel consumes review but preserves disabled default')
    check(request(path,cookie=auth)[0]==410,'cancelled review cannot reopen or resurrect')
    path=prepare(original_proof);status,_,listing=request('/owner/grants',cookie=auth);check(status==200 and path in listing,'gateway grant UI exposes pending exact-device re-enable control')
    check(post(path,{'csrf':csrf,'decision':'reenable_default'})[0]==303,'ONLY explicit fresh owner POST reenables and redirects to grants')
    check(post(path,{'csrf':csrf,'decision':'reenable_default'})[0]==410,'HTML confirmation is single use, no second default or receipt')
    status,_,raw=request('/v1/grants',cookie=auth);check(status==200,'independent protected grant listing after HTML confirm');rows=[g for g in json.loads(raw) if g['grant_kind']=='current_device_default' and g['client_id']==old['mcp_client_id'] and g['device_ids']==[state['device_id']] and g['revoked_at'] is None]
    check(len(rows)==1 and rows[0]['grant_id']!=old['grant_id'],'independent API exactly one new current-device default, old ID never revived')
    row=rows[0];return 200,json.dumps({'device_id':state['device_id'],'grant_id':row['grant_id'],'scope':row['scope'],'grant_kind':row['grant_kind'],'mcp_client_id':row['client_id'],'grant_state':'active'})
