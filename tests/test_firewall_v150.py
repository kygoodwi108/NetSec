import importlib.util
import subprocess
from unittest.mock import patch
import json
import pathlib
import sys
import tempfile
import unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / 'app'))
import netsec_firewall as F

class FirewallTests(unittest.TestCase):
    now = 1797270000
    def record(self, message, stream):
        return F.parse_record({'MESSAGE':message,'__REALTIME_TIMESTAMP':str(self.now*1000000)},stream)
    def test_ufw(self):
        row=self.record('[UFW BLOCK] IN=vmbr0 SRC=2001:db8::1 DST=2001:db8::2 PROTO=TCP SPT=54321 DPT=22','ufw')
        self.assertEqual((row['ip'],row['port'],row['kind']),('2001:db8::1',22,'ufw_block'))
        self.assertIsNone(self.record('[UFW ALLOW] SRC=1.2.3.4 PROTO=TCP DPT=22','ufw'))
        self.assertIsNone(self.record('[UFW BLOCK] SRC=not-an-ip','ufw'))
    def test_ssh_privacy(self):
        row=self.record('Accepted publickey for secret-user from 192.0.2.4 port 48223 ssh2: RSA SHA256:secret','ssh')
        self.assertEqual(row['kind'],'ssh_accepted')
        self.assertNotIn('secret',json.dumps(row))
        self.assertEqual(self.record('Failed password for invalid user root from 192.0.2.4 port 48223 ssh2','ssh')['kind'],'ssh_failed')
        self.assertIsNone(self.record('Invalid user admin from 192.0.2.4 port 48223','ssh'))
    def test_scan_and_correlation(self):
        rows=[F.event('ufw_block',self.now,'192.0.2.1','192.0.2.2','TCP',p) for p in range(1,9)]
        rows += [F.event('ssh_failed',self.now,'192.0.2.1') for _ in range(5)]
        rows += [F.event('ssh_accepted',self.now,'192.0.2.1')]
        rows += [F.event('ufw_block',self.now-90000,'192.0.2.1','192.0.2.2','TCP',99)]
        out=F.summarize(rows,self.now)
        self.assertEqual(out['counts']['ufw_block'],8)
        self.assertEqual(out['scan_candidate_count'],1)
        self.assertEqual(out['repeated_ssh_failures'][0]['accepted'],1)
        out['state']='ready'
        got=F.correlate(out,{'traffic':{'top_ips':[{'ip':'192.0.2.1','requests':5}]},'crowdsec':{'alerts':[{'source_ip':'192.0.2.1'}]}})
        self.assertEqual(got['top_sources'][0]['nginx_top_sample_requests'],5)
        self.assertEqual(got['top_sources'][0]['crowdsec_alert_sample'],1)
    def test_journal_quiet_and_error(self):
        spec=importlib.util.spec_from_file_location('collector',pathlib.Path(__file__).resolve().parents[1]/'scripts/netsec-host-firewall-collect.py')
        mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
        with patch.object(mod.subprocess,'run',return_value=subprocess.CompletedProcess([],1,'','')):
            self.assertEqual(mod.read_stream('ufw',self.now),({'ok':True,'truncated':False},[]))
        with patch.object(mod.subprocess,'run',return_value=subprocess.CompletedProcess([],1,'','Permission denied')):
            self.assertFalse(mod.read_stream('ssh',self.now)[0]['ok'])
    def test_coverage(self):
        with tempfile.TemporaryDirectory() as temp:
            p=pathlib.Path(temp)/'latest.json'
            self.assertEqual(F.snapshot(p,self.now)['state'],'not_configured')
            data={'schema':1,'generated_at':self.now,'streams':{'ufw':{'ok':True,'truncated':False},'ssh':{'ok':False,'truncated':False}},'events':[]}
            p.write_text(json.dumps(data))
            self.assertEqual(F.snapshot(p,self.now)['state'],'partial')
            self.assertEqual(F.snapshot(p,self.now+181)['state'],'stale')
            self.assertNotIn('counts',F.snapshot(p,self.now+181))
            p.write_text('invalid')
            self.assertEqual(F.snapshot(p,self.now)['state'],'unavailable')

if __name__=='__main__':
    unittest.main()
