import datetime as dt
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'app'))
import netsec_enforcement_health as EH
import netsec_diagnostic_tools as DT
import netsec_request_explorer as RX
import netsec_security_intel as SEC

NOW=dt.datetime.now(dt.timezone.utc)
RUNNING={'load':'loaded','active':'active'}
WEB={'name':'nginx','valid':True,'web_bouncer':True,'last_pull':NOW.isoformat()}

class Enforcement(unittest.TestCase):
    def test_relay_failure_overrides_fresh_pull(self):
        d=EH.evaluate(RUNNING,{'load':'loaded','active':'failed'},[WEB],NOW)
        self.assertEqual(d['level'],'red')
        self.assertIn('relay',d['reason'])
    def test_unrelated_component_does_not_mask_stale_web(self):
        old={**WEB,'last_pull':(NOW-dt.timedelta(minutes=12)).isoformat()}
        self.assertEqual(EH.evaluate(RUNNING,RUNNING,[old,{'valid':True,'last_pull':NOW.isoformat()}],NOW)['level'],'red')
        self.assertEqual(EH.evaluate(RUNNING,RUNNING,None,NOW)['level'],'unknown')
    def test_transition_and_gap(self):
        red=lambda t:EH.evaluate(RUNNING,{'load':'loaded','active':'failed'},[WEB],t)
        a=EH.advance({},red(NOW))
        b=EH.advance(a,red(NOW+dt.timedelta(seconds=30)))
        self.assertEqual(b['confirmed_red_seconds'],30)
        c=EH.advance(b,red(NOW+dt.timedelta(hours=1)))
        self.assertEqual(c['confirmed_red_seconds'],30)
        later=NOW+dt.timedelta(hours=1,seconds=30)
        green=EH.evaluate(RUNNING,RUNNING,[{**WEB,'last_pull':later.isoformat()}],later)
        d=EH.advance(c,green)
        self.assertEqual(d['history'][-1]['kind'],'recovered')
        with tempfile.TemporaryDirectory() as root:
            path=Path(root)/'health.json';path.write_text(json.dumps(d))
            self.assertEqual(EH.read(path,later)['current']['level'],'green')
            self.assertEqual(EH.read(path,later+dt.timedelta(seconds=120))['current']['level'],'unknown')

class Source(unittest.TestCase):
    def test_exact_ip_and_pagination(self):
        with tempfile.TemporaryDirectory() as root:
            path=Path(root)/'access.log';path.touch()
            def rows(_):
                for i in range(105):
                    yield {'ip':'192.0.2.5','when':NOW-dt.timedelta(seconds=i),'status':403 if i%2 else 200,'path':'/example?secret=hidden','method':'GET','bytes':1,'probe_like':False}
                yield {'ip':'192.0.2.55','when':NOW,'status':200,'path':'/other','method':'GET'}
            args=(lambda:[str(path)],rows,lambda x:x,'192.0.2.5')
            RX._CACHE.clear()
            first=RX.cached_explore(*args,limit=100)
            self.assertEqual(first['summary']['requests'],105)
            self.assertEqual(first['next_offset'],100)
            self.assertEqual(len(RX.cached_explore(*args,offset=100)['records']),5)
            self.assertEqual(first['records'][0]['path'],'/example')
            self.assertEqual(RX.cached_explore(*args,status='4xx')['matching_records'],52)
            self.assertEqual(RX.cached_explore(*args,status='4xx')['summary']['requests'],105)
    def test_no_coverage_not_complete(self):
        self.assertFalse(RX.explore(lambda:[],lambda _:[],lambda x:x,'192.0.2.7')['coverage']['complete'])

class Diagnostics(unittest.TestCase):
    def test_strict_tool_boundary(self):
        for d in ({'kind':'shell','query':'ls'},{'kind':'path','query':'/etc; id'},{'kind':'source','query':'192.0.2.0/24'},{'kind':'path','query':'etc','extra':1}):
            self.assertIsNone(DT.parse('[[NETSEC_LOOKUP]]'+json.dumps(d)))
        q=DT.parse('[[NETSEC_LOOKUP]]{"kind":"service","query":"crowdsec"}')
        self.assertEqual(q['kind'],'service')
        self.assertEqual(DT.lookup(q,'24h','https://example.org')['state'],'disabled')
        with patch.object(DT.INV,'snapshot',return_value={'state':'ready','host_units':[{'unit':'crowdsec.service','Type':'oneshot','Result':'success'}]}):
            self.assertEqual(DT.lookup(q,'24h','http://192.168.2.114:8080')['units'][0]['Result'],'success')
    def test_no_hardcoded_advisories(self):
        with tempfile.TemporaryDirectory() as root:
            self.assertEqual(SEC.catalogue(Path(root)/'missing.json')['state'],'not_configured')
            self.assertEqual(SEC.advisory_watch({'components':[]},{'state':'not_configured','items':[]})['items'],[])
            p=Path(root)/'watch.json';p.write_text(json.dumps({'updated':'2000-01-01','items':[]}))
            self.assertEqual(SEC.catalogue(p,NOW)['state'],'stale')

if __name__=='__main__':unittest.main()
