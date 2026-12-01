"""TEST ONLY: exact execution_ledger.rs header/claim/record oracle; no authority."""
import hashlib,json,re
HEADER=b'fintether-execution-history-v1\n'
def digest(value):return hashlib.sha256(json.dumps(value,ensure_ascii=False,separators=(',',':')).encode()).hexdigest()
def _require(ok):
    if not ok:raise ValueError('execution journal oracle refused')
def _object(pairs):
    result={}
    for k,v in pairs:
        _require(k not in result);result[k]=v
    return result

def parse_completed(data,expected):
    _require(isinstance(data,bytes) and len(data)<=8*1024*1024 and data.startswith(HEADER) and data.endswith(b'\n'))
    payload=data[len(HEADER):];started={};finished={};requests=set();nonces=set();tip='genesis'
    for line in payload.splitlines():
        _require(0<len(line)<=2048)
        r=json.loads(line,object_pairs_hook=_object)
        _require(isinstance(r,dict) and set(r)=={'v','kind','claim','prev','outcome','hash'} and type(r['v']) is int and r['v']==1)
        c=r['claim'];_require(isinstance(c,dict) and set(c)=={'call','request','nonce','binding'})
        _require(all(isinstance(v,str) and re.fullmatch('[0-9a-fA-F]{64}',v) for v in c.values()))
        c={k:c[k] for k in ('call','request','nonce','binding')}
        _require(r['prev']==tip and r['hash']==digest(['execution-record-v1',[1,r['kind'],c,tip,r['outcome']]]))
        _require(c['call'] in expected and all(c[k]==v for k,v in expected[c['call']].items()))
        if r['kind']=='started':
            _require(r['outcome'] is None and c['call'] not in started and c['request'] not in requests and c['nonce'] not in nonces)
            started[c['call']]=c;requests.add(c['request']);nonces.add(c['nonce'])
        elif r['kind']=='finished':
            _require(r['outcome'] is True and started.get(c['call'])==c and c['call'] not in finished);finished[c['call']]=c
        else:raise ValueError('unknown journal status')
        tip=r['hash']
    _require(set(started)==set(finished)==set(expected));return finished


def expected_claims(device_key, operations):
    result={}
    for call,reply,record in operations:
        need=record['needs'];stored=record['call']
        _require(stored['call_id']==call['call_id'] and stored['arguments']==call['args'] and need['request_id']==reply['request_id'])
        args='sha256:'+hashlib.sha256(json.dumps(call['args'],sort_keys=True,separators=(',',':')).encode()).hexdigest()
        _require(args==reply['args_digest']==need['args_digest']==stored['args_digest'])
        result[digest(['execution-call-v1',[device_key,call['call_id']]])]={'request':digest(['execution-request-v1',[device_key,reply['request_id']]]),'nonce':digest(['execution-nonce-v1',[device_key,need['nonce']]])}
    _require(len(result)==len(operations));return result


def expired_replay_refused(payload):
    # Expired paused-call claims are Denied at mcp_requests.rs144-149;
    # signed_read.rs101 exposes the static failclosed dispatch refusal.
    return payload.get('error_code') == 'request_conflict_or_refused' and not payload.get('approval')
