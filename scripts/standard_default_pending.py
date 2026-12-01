"""Focused actual default-grant pending cancellation; no synthetic OAuth rows.
Uses normal gateway/daemons and existing production Bootstrap IPC/reference broker.
"""
import json,time,uuid
from standard_default_broker import Broker

def run(c,api,body,owner_token,mcp,broker,a,other,read,write,sql,sensitive):
    check=c['check'];root=c['root'];first=c['first'];second=root/'device-default-second'
    owner_audit=root/'gateway-state/owner-audit.jsonl'
    def ledger(directory):
        p=directory/'execution-ledger/history.jsonl'
        return p.read_bytes() if p.exists() else b''
    def records(directory):
        return [json.loads(x) for x in (directory/'owner-wss-audit/events.jsonl').read_text().splitlines()]
    def wait_cancel(directory,before):
        deadline=time.monotonic()+8
        while sum(x['kind']=='paused_cancelled' for x in records(directory))==before:
            if time.monotonic()>=deadline:raise AssertionError('actual signed paused_cancelled not observed within8s')
            time.sleep(.02) # read-only bounded event observation, never mutation retry
        check(sum(x['kind']=='paused_cancelled' for x in records(directory))==before+1,'exact one actual signed paused cancellation received by daemon')
    def late(paused):
        status,_,_=c['request']('/v1/approvals/'+paused['request_id']+'/decision','POST',{'csrf':c['csrf'],'request_id':paused['request_id'],'args_digest':paused['args_digest'],'decision':'approve'},c['auth'])
        check(status==410,'late fresh owner decision denied after default cancellation')
    def pause(b,device,name,directory):
        call={'device_id':device,'tool':'fs_write','intent':'write','call_id':str(uuid.uuid4()),'args':{'path':name,'content':'MUST_NOT_WRITE_PENDING_DEFAULT'}}
        before=ledger(directory);cancel_count=sum(x['kind']=='paused_cancelled' for x in records(directory))
        response=b.rpc('call_device_tool',call);check(response[0]==200,'actual issued default credential reaches daemon pause')
        paused=b.value(response);check(paused.get('error_code')=='needs_approval','actual daemon call is awaiting owner approval')
        check(not (write/name).exists() and ledger(directory)==before,'independent before-effect file and private ledger unchanged')
        return call,paused,b.pair,before,cancel_count
    def cancelled(b,g,device,name,directory,snapshot):
        call,paused,old,before,count=snapshot
        b.denied(old,'changed default pending authority')
        check(b.rpc('get_task',{'request_id':paused['request_id']},old['access_token'])[0]==401,'old current access cannot retrieve cancelled pending call')
        check(b.rpc('call_device_tool',call,old['access_token'])[0]==401,'old current access cannot re-dispatch pending mutation')
        late(paused);wait_cancel(directory,count)
        check(sql('SELECT state FROM standard_approvals WHERE request_id=?',(paused['request_id'],))==[('cancelled',)],'independent durable pending approval cancelled')
        check(sql("SELECT count(*) FROM standard_approval_events WHERE request_id=? AND kind='cancelled'",(paused['request_id'],))==[(1,)],'independent exact one committed cancellation event')
        check(not (write/name).exists() and ledger(directory)==before,'independent file and ledger remain effect-free after signed cancellation')
        return old,paused
    broker.issue(a['grant_id'],fresh=False)
    snap=pause(broker,a['device_id'],'pending-narrow.txt',first)
    status,raw=api('/v1/integrations/bootstrap',body(c['state'],('fs_read',)),owner_token)
    check(status==200 and json.loads(raw)['scope']==['fs_read'],'real default narrow while actual write is paused')
    old_a,paused_a=cancelled(broker,a['grant_id'],a['device_id'],'pending-narrow.txt',first,snap)
    check(api('/v1/grants/revoke',{'grant_id':a['grant_id']},owner=True)[0]==200,'explicitly disable narrowed default before re-enable control')
    status,raw=api('/v1/integrations/bootstrap',body(other),owner_token);check(status==200,'second actual device default for independent disable case');b=json.loads(raw)
    def fresh_b(grant):
        status,raw=api('/v1/integrations/bootstrap',body(other),owner_token);check(status==200 and json.loads(raw)['grant_id']==grant,'fresh second-device actual IPC broker receipt')
    bb=Broker(c,mcp,lambda path:c['request'](path,cookie=c['auth']),fresh_b,check,sensitive)
    try:
        bb.issue(b['grant_id'],fresh=False)
        snap=pause(bb,b['device_id'],'pending-disable.txt',second)
        check(api('/v1/grants/revoke',{'grant_id':b['grant_id']},owner=True)[0]==200,'real default disabled while actual write is paused')
        old_b,paused_b=cancelled(bb,b['grant_id'],b['device_id'],'pending-disable.txt',second,snap)
        for g,data,bkr,old,paused in [(a,c['state'],broker,old_a,paused_a),(b,other,bb,old_b,paused_b)]:
            status,raw=api('/v1/integrations/bootstrap',body(data),owner_token)
            check(status==409 and json.loads(raw)['error']=='default_grant_disabled','default tombstone denies automatic recreation after cancellation')
            status,raw=api('/v1/grants/default/reenable',{'grant_id':g['grant_id'],'confirm':'reenable_default','proof':body(data)},owner=True)
            check(status==200,'fresh owner and actual daemon proof explicitly re-enable default');new=json.loads(raw)
            check(new['grant_id']!=g['grant_id'] and sql('SELECT revoked IS NOT NULL FROM agent_grants WHERE grant_id=?',(g['grant_id'],))==[(1,)],'old default ID remains revoked after new default creation')
            bkr.denied(old,'explicit re-enable never revives old pending family');late(paused)
            bkr.issue(new['grant_id'],fresh=False);check(bkr.rpc('list_devices',{})[0]==200,'new default receives real fresh broker credentials')
            result=bkr.rpc('get_task',{'request_id':paused['request_id']});check(result[0]!=200 or result[1]['result']['isError'],'new grant cannot retrieve old-grant pending call')
        check(list(write.iterdir())==[] and ledger(first)==b'' and ledger(second)==b'','independent final zero files/effect-ledger entries across both real daemon cases')
        check(sql('SELECT state,count(*) FROM standard_approvals GROUP BY state')==[('cancelled',2)],'exact two durable actual cancelled approvals, none approved/executed')
        check(sql('SELECT count(*) FROM oauth_families')==[(4,)],'exact four REAL issued families, zero injected synthetic families')
        check(all(sum(r['kind']=='needs_approval' for r in records(d))==1 and sum(r['kind']=='paused_cancelled' for r in records(d))==1 and not any(r['kind']=='tool_call' for r in records(d)) for d in [first,second]),'independent each daemon audit one pause/one signed cancel/zero executed calls')
        logs=owner_audit.read_text()+''.join((d/'owner-wss-audit/events.jsonl').read_text() for d in [first,second])
        check(logs.count('paused_cancel_dispatched')==2,'independent gateway audit exact two signed paused controls')
        check('MUST_NOT_WRITE_PENDING_DEFAULT' not in logs and all(v not in logs for v in sensitive),'owner/daemon audit excludes content and all collected secrets')
        if c['args'].default_evidence:c['args'].default_evidence.write_text(json.dumps({'kind':'actual normal gateway/two daemons/production IPC/reference-loopback broker pending narrow+disable','actual_pauses':2,'cancelled':2,'real_issued_families':4,'synthetic_families':0,'mutation_effects':0,'ledger_entries':0,'limits':'native HTTP owner, reference memory broker; no browser/FinDesk/OS secure-store/unbound enrollment claim'},indent=2)+'\n')
    finally:bb.close()
