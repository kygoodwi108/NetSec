"""The selected provider/model owns context allocation on every request."""
import json
from io import BytesIO
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
from contextlib import ExitStack

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'app'))
import netsec_jimmy_api as API

class ContextInheritance(unittest.TestCase):
    def test_chat_and_retry_inherit_model_context(self):
        captured=[]
        class Opener:
            def open(self,request,timeout):
                captured.append(json.loads(request.data))
                if len(captured)==1:
                    content='Incomplete answer'
                    finish='length'
                else:
                    content='Complete answer. '+API.END_MARKER
                    finish='stop'
                return BytesIO(json.dumps({'choices':[{'message':{'content':content},'finish_reason':finish}]}).encode())
        with ExitStack() as stack:
            for obj,name,val in [
                (API,'env_settings',('openwebui','http://192.0.2.1:8080','jimmy','fake-test-key')),
                (API.STORE,'recent_reports',[]),(API,'approved_read_only_checks',{}),
                (API,'historical_comparison',{}),(API.INTEL,'model_history_context',{}),
                (API.SOURCE,'collect',[]),(API.PMI,'snapshot',{}),(API.PMI,'for_model',{}),
                (API.HS,'snapshot',{}),(API.HS,'for_model',{}),(API.FW,'snapshot',{}),
                (API.FW,'correlate',{}),(API.FW,'for_model',{}),(API,'build_opener',Opener())]:
                stack.enter_context(patch.object(obj,name,return_value=val))
            self.assertEqual(API.chat_model({},'Test',[],[]),'Complete answer.')
        self.assertEqual(len(captured),2)
        for payload in captured:
            self.assertEqual(payload['model'],'jimmy')
            self.assertEqual(payload['options'],{'think':False})
            self.assertNotIn('num_ctx',payload)
            self.assertNotIn('num_ctx',payload.get('params',{}))

    def test_other_inference_paths_do_not_override_context(self):
        for name in ('netsec_ai.py','netsec_risk_v384.py','netsec_source_ai.py'):
            with self.subTest(name=name):
                self.assertNotIn('num_ctx',(ROOT/'app'/name).read_text())

if __name__=='__main__':unittest.main()
