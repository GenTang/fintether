"""SYNTHETIC format fixtures derived from exact production serializer, no execution proof."""
import copy,hashlib,json,unittest
from standard_execution_ledger_oracle import parse_completed,expected_claims,expired_replay_refused
HEADER=b'fintether-execution-history-v1\n'
def h(value):return hashlib.sha256(json.dumps(value,ensure_ascii=False,separators=(',',':')).encode()).hexdigest()
def claim(i):return {k:h([k,i]) for k in ('call','request','nonce','binding')}
def pack(records):
    prev='genesis';out=HEADER
    for kind,c,status in records:
        r={'v':1,'kind':kind,'claim':c,'prev':prev,'outcome':status};r['hash']=h(['execution-record-v1',[1,kind,c,prev,status]]);prev=r['hash'];out+=json.dumps(r,separators=(',',':')).encode()+b'\n'
    return out
class Oracle(unittest.TestCase):
    def setUp(self):
        self.a=claim(1);self.b=claim(2);self.expected={x['call']:{k:x[k] for k in ('request','nonce')} for x in (self.a,self.b)};self.rows=[('started',self.a,None),('finished',self.a,True),('started',self.b,None),('finished',self.b,True)]
    def reject(self,data,expected=None):
        with self.assertRaises((ValueError,TypeError)):parse_completed(data,self.expected if expected is None else expected)
    def test_header_paired_records_not_line_count(self):self.assertEqual(set(parse_completed(pack(self.rows),self.expected)),set(self.expected))
    def test_missing_wrong_header_torn_trailing_blank(self):
        good=pack(self.rows)
        for data in (good[len(HEADER):],b'wrong\n'+good,good[:-1],good+b'\n'):self.reject(data)
    def test_digest_tamper_order_chain_and_status(self):
        good=pack(self.rows);self.reject(good.replace(b'"outcome":true',b'"outcome":false',1));parts=good.splitlines(keepends=True);self.reject(b''.join(parts[:1]+parts[2:3]+parts[1:2]+parts[3:]))
        for status in (False,1,'true',None):self.reject(pack([('started',self.a,None),('finished',self.a,status),*self.rows[2:]]))
    def test_missing_start_finish_duplicate_and_foreign_identity(self):
        for rows in (self.rows[1:],self.rows[:-1],self.rows+self.rows[:2],self.rows[:2]):self.reject(pack(rows))
        wrong=copy.deepcopy(self.expected);wrong[self.a['call']]['nonce']='0'*64;self.reject(pack(self.rows),wrong)
    def test_mismatched_binding_reused_nonce_unknown_fields(self):
        b={**self.b,'nonce':self.a['nonce']};self.reject(pack(self.rows[:2]+[('started',b,None),('finished',b,True)]));a={**self.a,'binding':'0'*64};self.reject(pack([('started',self.a,None),('finished',a,True),*self.rows[2:]]));self.reject(pack(self.rows).replace(b'"v":1',b'"extra":1,"v":1',1))
class PrivateExpected(unittest.TestCase):
    def test_nonce_is_private_durable_record_not_agent_response(self):
        call={'call_id':'synthetic-id','args':{'path':'synthetic.txt','content':'SYNTHETIC'}};args='sha256:'+hashlib.sha256(json.dumps(call['args'],sort_keys=True,separators=(',',':')).encode()).hexdigest();reply={'request_id':'synthetic-request','args_digest':args};record={'call':{'call_id':call['call_id'],'arguments':call['args'],'args_digest':args},'needs':{**reply,'nonce':'SYNTHETIC_PRIVATE_NONCE'}}
        expected=expected_claims('synthetic-public',[(call,reply,record)]);self.assertEqual(next(iter(expected.values()))['nonce'],h(['execution-nonce-v1',['synthetic-public','SYNTHETIC_PRIVATE_NONCE']]))
        record['call']['arguments']={'path':'wrong'}
        with self.assertRaises(ValueError):expected_claims('synthetic-public',[(call,reply,record)])
class ExpiredReplay(unittest.TestCase):
    def test_existing_expired_paused_claim_is_denied_not_terminal_data(self):
        self.assertTrue(expired_replay_refused({'error_code':'request_conflict_or_refused'}))
        for payload in ({'error_code':'needs_approval'},{'error_code':'timed_out'},{'error_code':'request_conflict_or_refused','approval':{'request_id':'SYNTHETIC'}},{}):self.assertFalse(expired_replay_refused(payload))
if __name__=='__main__':unittest.main()
