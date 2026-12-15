import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'app'))
import netsec_server_health as H
spec=importlib.util.spec_from_file_location('health_collector',ROOT/'scripts/netsec-host-health-collect.py')
C=importlib.util.module_from_spec(spec);spec.loader.exec_module(C)

class HealthMobile(unittest.TestCase):
    def test_temperature_history(self):
        fast={'sample_time':10,'thermals':[{'sensor':'k10temp','label':'Tctl','c':53.8},{'sensor':'x','label':'missing','c':None}],'gpu':[{'name':'RTX 3080','temp_c':31}]}
        slow={'time':10,'disks':[{'device':'sda','temp_c':29}]}
        self.assertEqual([x['c'] for x in C.temperature_sample(fast,slow)],[53.8,31,29])
        slow['time']=9
        self.assertEqual([x['c'] for x in C.temperature_sample(fast,slow)],[53.8,31])
    def test_storage_event_classification(self):
        rows=[{'MESSAGE':'ata1.00: failed command: WRITE FPDMA QUEUED','__REALTIME_TIMESTAMP':'1000000000','_BOOT_ID':'abc'},{'MESSAGE':'EXT4-fs warning (device dm-7): ext4_multi_mount_protect: MMP interval higher than expected','__REALTIME_TIMESTAMP':'1001000000','_BOOT_ID':'abc'}]
        raw=('\n'.join(json.dumps(x) for x in rows)).encode()
        with patch.object(C.subprocess,'run',return_value=subprocess.CompletedProcess([],0,raw,b'')):
            events=C.kernel_events()['events']
        self.assertEqual([(x['kind'],x['device']) for x in events],[('sata_transport','ata1'),('filesystem_mount_warning','dm-7')])
    def test_storage_readiness_warning(self):
        d={'schema':1,'generated_at':1000,'fast':{'boot':'abc','taint':0,'memory':{'MemTotal':100,'MemAvailable':50},'guests':[],'kernel_events':{'events':[]}},'slow':{'time':1000,'hardware':{'dimms':[]},'disks':[{'device':'sda','ata_port':'ata1','smart_state':'passed'}],'backup':{'latest':[]}},'events':[{'kind':'sata_transport','device':'ata1','time':999,'boot':'abc'}]}
        with patch.object(H,'load',return_value=d):
            out=H.snapshot(now=1000)
        self.assertEqual(out['severity'],'amber')
        self.assertIn('sda (ata1)',next(x['message'] for x in out['findings'] if x['code']=='sata_transport'))
    def test_ui_contract(self):
        js=(ROOT/'app/netsec-server-health.js').read_text()
        css=(ROOT/'app/command-centre.css').read_text()
        self.assertIn("el('details'",js)
        self.assertIn("td.dataset.healthLabel",js)
        self.assertIn("shape('circle'",js)
        self.assertIn("Temperature history",js)
        self.assertIn("data-health-label",css)
        self.assertNotIn("innerHTML",js)
        self.assertIn("replace('__NETSEC_RELEASE_LABEL__',label)",(ROOT/'app/app.py').read_text())
        self.assertIn("e=>updateFooter(e.detail?.version)",(ROOT/'app/index.html').read_text())
if __name__=='__main__':unittest.main()
