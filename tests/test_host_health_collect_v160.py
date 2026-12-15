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
    def test_kernel_all_boots_and_errors(self):
        with patch.object(C.subprocess,'run',return_value=subprocess.CompletedProcess([],1,b'',b'')) as mocked:
            self.assertEqual(C.kernel_events()['events'],[])
            cmd=mocked.call_args.args[0]
            self.assertNotIn('-k',cmd)
            self.assertIn('_TRANSPORT=kernel',cmd)
        with patch.object(C.subprocess,'run',return_value=subprocess.CompletedProcess([],1,b'',b'Permission denied')):
            self.assertIsNone(C.kernel_events())
if __name__=='__main__':unittest.main()
