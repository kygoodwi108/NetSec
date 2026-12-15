import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'app'))
import netsec_firewall as FW
import netsec_host_security as HS
import netsec_jimmy_source as S
import netsec_jimmy_api as API

class SourceLookup(unittest.TestCase):
    def test_exact_source(self):
        now=1797270000
        with tempfile.TemporaryDirectory() as td:
            f=Path(td)/'fw.json';h=Path(td)/'hs.json'
            rows=[FW.event('ufw_block',now,'192.168.2.1','192.168.2.72','TCP',22)]*30
            rows.extend([FW.event('ufw_block',now,'192.168.2.70','192.168.2.72','TCP',8006),
                         FW.event('ssh_accepted',now,'192.168.2.70')])
            f.write_text(json.dumps({'schema':1,'generated_at':now,'streams':{k:{'ok':True,'truncated':False} for k in ('ufw','ssh')},'events':rows}))
            h.write_text(json.dumps({'schema':1,'generated_at':now,'streams':{k:'sampled' for k in HS.STREAMS},'events':[HS.event('pve_http_denied',now,'192.168.2.70'),HS.event('pve_http_denied',now,'192.168.2.1')]}))
            with patch.object(FW,'PATH',f),patch.object(HS,'PATH',h),patch.object(FW.time,'time',return_value=now):
                result=S.collect('Investigate 192.168.2.70')[0]
                self.assertEqual(result['firewall']['counts']['ufw_block'],1)
                self.assertEqual(result['firewall']['counts']['ssh_accepted'],1)
                self.assertEqual(result['host']['counts']['pve_http_denied'],1)
                self.assertIn('TCP/8006 (1 blocks)',S.fallback([result]))
                self.assertNotIn('192.168.2.1',S.fallback([result]))
    def test_completion(self):
        self.assertEqual(S.requested_ips('Inspect 192.168.2.70 and 999.2.2.2'),['192.168.2.70'])
        self.assertFalse(API.complete_answer('**Investigative Report: Source IP '+chr(96),'stop'))
        self.assertFalse(API.complete_answer('A long answer that was cut off by the provider after a few lines.','length'))
        self.assertTrue(API.complete_answer('The firewall logged blocked packets; this does not prove intrusion.','stop'))
        self.assertTrue(API.complete_answer('No.','stop'))
        fragment='**Status:** Online and Ready. I am Jimmy, your read-only NetSec security analyst. I have processed the latest telemetry updates (including the Debian 13 migration context and'
        self.assertFalse(API.complete_answer(fragment,'stop'))
        self.assertFalse(API.complete_answer('A long incomplete response without an ending','stop',require_marker=True))
        self.assertFalse(API.complete_answer('Complete sentence.','stop',require_marker=True))
        self.assertTrue(API.complete_answer('Complete sentence. '+API.END_MARKER,'stop',require_marker=True))
        self.assertFalse(API.complete_answer('Complete sentence. '+API.END_MARKER,'length',require_marker=True))
if __name__=='__main__':unittest.main()
