import sys
import unittest
from pathlib import Path
from datetime import timedelta
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'app'))
import netsec_connections as NC
import netsec_request_explorer as RX
import netsec_manual_refresh as NMR
import netsec_domain_analysis as DOM

class GlobalPeriod(unittest.TestCase):
    def test_shared_windows(self):
        self.assertEqual(set(NC.WINDOWS),set(RX.WINDOWS))
        self.assertEqual(set(NMR.WINDOWS),set(RX.WINDOWS))
        self.assertEqual(NC.WINDOWS['14d'],timedelta(days=14))
        self.assertEqual(RX.WINDOWS['14d'],336)

    def test_independent_domain_period(self):
        import json
        sent=[]
        keys=[]
        def call(base,key,payload):
            keys.append(key)
            sent.append(json.loads(payload['messages'][1]['content']))
            return {'choices':[{'message':{'content':json.dumps({'severity':'amber','summary':'Test','observations':[],'recommended_actions':[],'confidence':'low'})}}]}
        r=DOM.cycle({'window':'7d','requests_24h':123},{},'http://localhost','test','test',lambda *args:None,call=call)
        self.assertEqual(len(sent),6)
        self.assertEqual(keys,['test']*6)
        self.assertTrue(all(x['analysis_period']=='7d' for x in sent))
        self.assertEqual(sent[3]['requests_selected_period'],123)
        self.assertEqual(r['window'],'7d')

    def test_http_failure_status_without_secret(self):
        from urllib.error import HTTPError
        def call(base,key,payload):
            self.assertEqual(key,'secret-test-key')
            raise HTTPError(base,401,'sensitive provider details',{},None)
        result=DOM.cycle({}, {},'http://localhost','secret-test-key','jimmy',lambda *args:None,call=call)
        self.assertEqual(result['state'],'partial')
        self.assertTrue(all(x['state']=='unavailable' and 'HTTP 401' in x['summary'] for x in result['domains'].values()))
        self.assertIn('HTTP 401',result['command']['summary'])
        self.assertNotIn('secret-test-key',str(result))
        self.assertNotIn('sensitive provider details',str(result))

if __name__=='__main__':
    unittest.main()
