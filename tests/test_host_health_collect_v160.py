import importlib.util
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('health_collector',ROOT/'scripts/netsec-host-health-collect.py')
C=importlib.util.module_from_spec(spec);spec.loader.exec_module(C)

class Collector(unittest.TestCase):
    def test_cpu_delta(self):
        self.assertEqual(C.cpu_usage({'total':100,'idle':60},{'total':200,'idle':80}),80)
        self.assertIsNone(C.cpu_usage(None,{'total':200,'idle':80}))
        self.assertIsNone(C.cpu_usage({'total':300,'idle':60},{'total':200,'idle':80}))
    def test_counter_compare_identity_gaps_reset_and_privacy(self):
        old={'device':'nvme0n1','_identity':'private-id','unsafe_shutdowns':88,'num_err_log_entries':2,'media_errors':1}
        new={'device':'nvme1n1','_identity':'private-id','unsafe_shutdowns':88,'num_err_log_entries':3,'media_errors':0}
        out=C.disk_counter_comparison([new],[old],1900,1000)[0]
        self.assertEqual(out['counter_comparison']['deltas'],{'unsafe_shutdowns':0,'num_err_log_entries':1})
        self.assertEqual(out['counter_comparison']['reset_or_unavailable'],['media_errors'])
        export=C.public_export({'slow':{'disks':[out]}})
        self.assertNotIn('_identity',export['slow']['disks'][0])
        self.assertIn('_identity',out)
        self.assertEqual(C.disk_counter_comparison([{**new,'_identity':'replacement'}],[old],1900,1000)[0]['counter_comparison']['state'],'baseline')
        self.assertEqual(C.disk_counter_comparison([dict(new)],[old],4000,1000)[0]['counter_comparison']['state'],'gap')
        self.assertEqual(C.disk_counter_comparison([{**new,'_identity':None}],[old],1900,1000)[0]['counter_comparison']['state'],'identity_unavailable')
        self.assertEqual(C.disk_counter_comparison([dict(new)],[old,old],1900,1000)[0]['counter_comparison']['state'],'baseline')
    def test_kernel_all_boots_and_errors(self):
        with patch.object(C.subprocess,'run',return_value=subprocess.CompletedProcess([],1,b'',b'')) as mocked:
            self.assertEqual(C.kernel_events()['events'],[])
            cmd=mocked.call_args.args[0]
            self.assertNotIn('-k',cmd)
            self.assertIn('_TRANSPORT=kernel',cmd)
        with patch.object(C.subprocess,'run',return_value=subprocess.CompletedProcess([],1,b'',b'Permission denied')):
            self.assertIsNone(C.kernel_events())
if __name__=='__main__':unittest.main()
