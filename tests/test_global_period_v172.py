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
        def call(base,key,payload):
            sent.append(json.loads(payload['messages'][1]['content']))
            return {'choices':[{'message':{'content':json.dumps({'severity':'amber','summary':'Test','observations':[],'recommended_actions':[],'confidence':'low'})}}]}
        r=DOM.cycle({'window':'7d','requests_24h':123},{},'http://localhost','test','test',lambda *args:None,call=call)
        self.assertEqual(len(sent),6)
        self.assertTrue(all(x['analysis_period']=='7d' for x in sent))
        self.assertEqual(sent[3]['requests_selected_period'],123)
        self.assertEqual(r['window'],'7d')

if __name__=='__main__':
    unittest.main()
