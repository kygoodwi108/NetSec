import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'app'))
import netsec_domain_analysis as D
spec=importlib.util.spec_from_file_location('broken_arrow',ROOT/'scripts/netsec-broken-arrow.py')
B=importlib.util.module_from_spec(spec);spec.loader.exec_module(B)

class Domain(unittest.TestCase):
    def test_isolated_calls_and_summary(self):
        calls=[];writes={}
        def call(base,key,payload):
            evidence=json.loads(payload['messages'][1]['content']);calls.append(evidence)
            return {'choices':[{'finish_reason':'stop','message':{'content':json.dumps({'severity':'red','summary':'review','observations':[],'recommended_actions':[],'confidence':'medium','containment_requested':True})}}]}
        def write(p,d):writes[p.name]=json.loads(json.dumps(d))
        report=D.cycle({'log_files_readable':1,'firewall_intelligence':{'sentinel':'fw'},'server_health':{'memory':{'sentinel':'ram'}},'patchmon':{'sentinel':'patch'},'top_ips':[{'sentinel':'traffic'}],'host_security':{'sentinel':'host'}},{},'http://test','x','jimmy',write,call,clock=lambda:1000)
        self.assertEqual(len(calls),6)
        self.assertEqual(set(report['domains']),set(D.DOMAINS))
        self.assertIn('firewall_intelligence',calls[0])
        self.assertNotIn('firewall_intelligence',calls[1])
        self.assertIn('patchmon',calls[2])
        self.assertEqual(set(calls[-1]),{'domain_outcomes','analysis_period','period_start'})
        self.assertEqual(calls[-1]['analysis_period'],'24h')
        self.assertNotIn('sentinel',json.dumps(calls[-1]))
        self.assertTrue(writes['broken-arrow-request.json']['requested'])
    def test_failed_call_never_becomes_confirmation(self):
        writes={};calls=[]
        def call(base,key,payload):
            calls.append(payload)
            if len(calls)==1:raise TimeoutError()
            return {'choices':[{'finish_reason':'stop','message':{'content':'{"severity":"red","summary":"review","observations":[],"recommended_actions":[],"confidence":"high","containment_requested":true}'}}]}
        d=D.cycle({}, {},'http://test','x','jimmy',lambda p,v:writes.update({p.name:json.loads(json.dumps(v))}),call)
        self.assertEqual(len(calls),6)
        self.assertEqual(d['state'],'partial')
        self.assertEqual(d['domains']['defense']['state'],'unavailable')
        self.assertFalse(writes['broken-arrow-request.json']['requested'])
    def test_bounded_json(self):
        out=D.bounded({'a':['x'*5000]*100,'b':{'x':'y'}})
        self.assertLessEqual(len(out),D.MAX_INPUT)
        self.assertIsInstance(json.loads(out),dict)

class Containment(unittest.TestCase):
    now=1000
    def request(self):return {'schema':1,'requested':True,'time':self.now,'cycle_id':'a'*32}
    def evidence(self):
        return {'schema':1,'incident_id':'incident1','events':[{'incident_id':'incident1','event_id':source,'source':source,'kind':'malicious_execution','verified':True,'time':self.now-1} for source in sorted(B.SOURCES)]}
    def test_request_gate_and_latch(self):
        self.assertEqual(B.decision('simulated',self.request(),self.evidence(),self.now,{})[0],'would_activate')
        self.assertEqual(B.decision('armed',self.request(),{},self.now,{})[0],'denied_unverified')
        self.assertEqual(B.decision('armed',self.request(),self.evidence(),self.now,{})[0],'activate')
        self.assertEqual(B.decision('armed',self.request(),self.evidence(),self.now,{'active':True})[0],'latched')
        self.assertEqual(B.decision('armed',self.request(),self.evidence(),self.now,{'cleared_at':self.now})[0],'no_current_request')
        self.assertEqual(B.decision('armed',self.request(),self.evidence(),self.now,{'last_cleared_incident':'incident1'})[0],'denied_unverified')
    def test_untrusted_and_replayed(self):
        e=self.evidence();e['events'][1]['source']=e['events'][0]['source']
        self.assertIsNone(B.corroboration(e,self.now))
        e=self.evidence();e['events'][1]['event_id']=e['events'][0]['event_id']
        self.assertIsNone(B.corroboration(e,self.now))
        e=self.evidence();e['events'][1]['time']=1
        self.assertIsNone(B.corroboration(e,self.now))
        r=self.request();r['requested']='true'
        self.assertFalse(B.valid_request(r,self.now))
    def test_rules_are_scoped(self):
        s=B.rules('192.168.2.0/24',{'inet','bridge'})
        self.assertIn('table inet netsec_broken_arrow',s)
        self.assertIn('table bridge netsec_broken_arrow',s)
        self.assertEqual(s.count('policy drop'),4)
        self.assertNotIn('flush ruleset',s)
        self.assertNotIn('ct state established',s)
        for bad in ('0.0.0.0/0','192.168.2.0/24; delete table','8.8.8.0/24','::/0'):
            with self.assertRaises(ValueError):B.rules(bad)
    def test_no_http_recovery(self):
        s=(ROOT/'app/app.py').read_text()
        self.assertIn("if path == '/api/integrations/broken-arrow':\n            if not NPA.require(self,write=False):return",s)
        self.assertNotIn('BA.restore',s)
        self.assertNotIn('setup-broken-arrow.sh',(ROOT/'scripts/install-lxc.sh').read_text())
if __name__=='__main__':unittest.main()
