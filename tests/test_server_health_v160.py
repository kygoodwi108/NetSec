import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'app'))
import netsec_server_health as H
from netsec_log_cache import ParsedLogCache

class Health(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.p=Path(self.tmp.name)/'health.json'
        self.now=200000
        self.d={'schema':1,'generated_at':self.now,'fast':{'boot':'abc','taint':12289,'memory':{'MemTotal':100,'MemAvailable':50},'guests':[],'kernel_events':{'events':[],'truncated':False}},'slow':{'time':self.now,'hardware':{'cpu_model':'AMD Ryzen 7 5700X','dimms':[]},'disks':[],'backup':{'latest':[]}},'events':[],'changes':[]}
    def sample(self):
        self.p.write_text(json.dumps(self.d))
        return H.snapshot(self.p,self.now)
    def test_missing_stale(self):
        self.assertEqual(H.snapshot(self.p,self.now)['severity'],'unknown')
        self.d['generated_at']-=241
        self.assertEqual(self.sample()['severity'],'unknown')
    def test_external_modules_only(self):
        self.assertEqual(self.sample()['severity'],'green')
    def test_taint_and_historical(self):
        self.d['fast']['taint']=12929
        self.assertEqual(self.sample()['severity'],'red')
        self.d['fast']['taint']=12289
        self.d['events']=[{'kind':'kernel_fault','time':self.now-60,'boot':'older'}]
        self.assertEqual(self.sample()['severity'],'amber')
        self.d['events'][0]['boot']='abc'
        self.assertEqual(self.sample()['severity'],'red')
    def test_storage_and_guest(self):
        self.d['slow']['disks']=[{'device':'nvme0n1','smart_state':'failed'}]
        self.assertEqual(self.sample()['severity'],'red')
        self.d['slow']['disks']=[]
        self.d['fast']['guests']=[{'id':123,'type':'lxc','onboot':True,'status':'stopped','name':'private name','lock':'snapshot'}]
        d=self.sample()
        self.assertEqual(d['severity'],'red')
        self.assertNotIn('private name',json.dumps(H.for_model(d)))
    def test_ram(self):
        self.d['slow']['hardware']['dimms']=[{'rank':1,'mt_s':3200} for _ in range(4)]
        self.assertEqual(self.sample()['severity'],'amber')
        for x in self.d['slow']['hardware']['dimms']:x['mt_s']=2667
        self.assertEqual(self.sample()['severity'],'green')
    def test_igmp_and_ssh_classification(self):
        import netsec_firewall as F
        rows=[F.event('ufw_block',self.now,'192.168.2.1','224.0.0.1','2'),
              F.event('ssh_accepted',self.now,'192.168.2.9'),
              F.event('ssh_failed',self.now,'8.8.8.8')]
        out=F.summarize(rows,self.now)
        self.assertEqual(out['counts']['ufw_block'],1)
        self.assertEqual(out['counts']['routine_igmp_candidates'],1)
        self.assertNotIn('192.168.2.1',[x['ip'] for x in out['top_sources']])
        self.assertEqual(out['counts']['ssh_accepted_non_global'],1)
        self.assertEqual(out['counts']['ssh_failed_global'],1)
    def test_cache_stats(self):
        self.p.write_text('one')
        c=ParsedLogCache()
        for _ in range(2):list(c.read(self.p,lambda p:p.read_text().splitlines(),lambda x:x))
        self.assertEqual(c.stats()['hits'],1)
        self.assertEqual(c.stats()['misses'],1)
    def test_ui_auth_contract(self):
        backend=(ROOT/'app/app.py').read_text()
        self.assertIn("if path == '/api/integrations/server-health':\n            if not NPA.require(self,write=False):return",backend)
        ui=(ROOT/'app/netsec-server-health.js').read_text()
        self.assertNotIn('innerHTML',ui)
        self.assertIn("cache:'no-store'",ui)
        self.assertIn('health:',(ROOT/'app/index.html').read_text())

if __name__=='__main__':unittest.main()
