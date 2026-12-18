"""Regressions for the neutral workspace, chat generation and bounded host evidence."""
import datetime as dt
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'app'))
import netsec_jimmy_store as store
import netsec_investigation as inventory
import netsec_findings as findings
spec=importlib.util.spec_from_file_location('inventory_collector',ROOT/'scripts/netsec-investigation-collect.py')
collector=importlib.util.module_from_spec(spec)
spec.loader.exec_module(collector)

class WorkspaceUpgrade(unittest.TestCase):
    def test_new_chat_excludes_history_and_rejects_old_reply(self):
        with tempfile.TemporaryDirectory() as d, patch.object(store,'DB',Path(d)/'jimmy.sqlite'):
            rid=store.save_report({'updated_at':'2026-01-01T12:00:00Z','summary':'test'})
            old=store.chat_view()['conversation_id']
            store.add_exchange(rid,'old question','old answer',session=old)
            self.assertEqual(len(store.recent_messages()),2)
            new=store.new_chat()['id']
            self.assertNotEqual(old,new)
            self.assertEqual(store.chat_view(),{'conversation_id':new,'messages':[]})
            with self.assertRaises(ValueError):store.add_exchange(rid,'old in flight','late',session=old)
            with self.assertRaises(ValueError):store.recent_messages(session=old)
            store.add_exchange(rid,'new question','new answer',session=new)
            self.assertEqual([m['content'] for m in store.recent_messages()],['new question','new answer'])
            self.assertEqual(len(store.messages(rid)),4)

    def test_local_inventory_is_fresh_bounded_and_not_sent_to_external_provider(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'inventory.json'
            data={'schema':1,'generated_at':dt.datetime.now(dt.timezone.utc).isoformat(),'host':'test','host_files':['/etc/nginx/nginx.conf','/etc/fstab'],'guests':[{'id':'111','hostname':'service','networks':[{'ip':'192.168.1.10/24'}]}]}
            p.write_text(json.dumps(data))
            result=inventory.for_model('http://192.168.1.2:8080','find nginx config',p)
            self.assertEqual(result['state'],'ready')
            self.assertEqual(result['matching_file_paths'],[{'node':'host','path':'/etc/nginx/nginx.conf'}])
            self.assertEqual(inventory.for_model('https://public.example','find nginx',p)['state'],'disabled')
            self.assertFalse(inventory.local_provider('http://localhost@example.com'))
            self.assertFalse(inventory.local_provider('file://localhost'))
            data['generated_at']=(dt.datetime.now(dt.timezone.utc)-dt.timedelta(hours=1)).isoformat()
            p.write_text(json.dumps(data))
            self.assertEqual(inventory.for_model('http://localhost:8080','nginx',p)['state'],'stale')

    def test_collector_excludes_secret_filenames(self):
        paths=collector.paths('/etc/nginx/nginx.conf\n/etc/ssh/sshd_config\n/etc/service/.env\n/etc/nginx/.htpasswd\n/etc/service/netsec-ai.env\n/opt/app/app.py\n/etc/../root/a\n/etc/tls.pem')
        self.assertEqual(paths,['/etc/nginx/nginx.conf','/opt/app/app.py'])

    def test_historical_sample_is_not_current_warning(self):
        e={'sampled_backend_errors':18,'sampled_crowdsec_timer_errors':1528,'recent_backend_errors':0,'recent_crowdsec_timer_errors':0,'recent_activity_available':True}
        items=findings.build(e,{})
        self.assertFalse(any(x['id'] in ('nginx-upstream','crowdsec-connectivity') for x in items))
        self.assertTrue(any(x['lifecycle']=='recovered' for x in items))
        e['recent_activity_available']=False
        self.assertTrue(any(x['lifecycle']=='unverified' for x in findings.build(e,{})))
