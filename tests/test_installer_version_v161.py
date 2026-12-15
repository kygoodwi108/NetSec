"""Exercise the real installer version gate before any host or container writes."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]

class InstallerVersion(unittest.TestCase):
    def test_actual_release_preflight(self):
        p=subprocess.run(['bash',str(ROOT/'scripts/install-lxc.sh'),'--check-release'],capture_output=True,text=True)
        self.assertEqual(p.returncode,0,p.stderr)
        self.assertIn((ROOT/'VERSION').read_text().strip(),p.stdout)
    def test_version_matrix(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            (root/'scripts').mkdir()
            (root/'app').mkdir()
            (root/'app/app.py').touch()
            script=root/'scripts/install-lxc.sh'
            shutil.copyfile(ROOT/'scripts/install-lxc.sh',script)
            for version,ok in [('1.4.0',True),('1.5.4',True),('1.6.0',True),('1.6.1',True),('1.20.3',True),('2.0.0',False),('1.6.1-rc1',False),('v1.6.1',False),('1.6',False),('1.06.1',False),('',False)]:
                with self.subTest(version=version):
                    (root/'VERSION').write_text(version+'\n')
                    p=subprocess.run(['bash',str(script),'--check-release'],capture_output=True,text=True)
                    self.assertEqual(p.returncode,0 if ok else 2,p.stderr)
                    self.assertIn('Release preflight PASS' if ok else 'Unsupported NetSec release version',p.stdout if ok else p.stderr)
if __name__=='__main__':unittest.main()
