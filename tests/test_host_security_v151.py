import json
from pathlib import Path
import sys
import tempfile
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'app'))
import netsec_host_security as H

class HostSecurity(unittest.TestCase):
    now=1797270000
    def record(self,msg,stream,**extra):
        return H.journal_event({'MESSAGE':msg,'__REALTIME_TIMESTAMP':str(self.now*1000000),**extra},stream)
    def test_pve_auth_tasks(self):
        r=self.record('authentication failure; rhost=::ffff:192.0.2.1 user=root@pam msg=secret','pve_management')
        self.assertEqual((r['kind'],r['ip']),('pve_auth_failed','192.0.2.1'))
        self.assertNotIn('root',json.dumps(r))
        self.assertEqual(self.record("<root@pam> successful auth for user 'root@pam'",'pve_management')['kind'],'pve_auth_accepted')
        msg='end task UPID:pve:0001:0002:0003:vzdump:108:root@pam:'
        self.assertEqual(self.record(msg+' OK','pve_management')['kind'],'pve_task_finished')
        self.assertEqual(self.record(msg+' backup failed','pve_management')['detail'],'vzdump')
    def test_privilege_kernel_service(self):
        r=self.record('user : TTY=pts/0 ; COMMAND=/bin/secret','privilege',_COMM='sudo')
        self.assertEqual(r['kind'],'sudo_used')
        self.assertNotIn('secret',json.dumps(r))
        self.assertEqual(self.record('Out of memory: Killed process 123 (x)','kernel')['kind'],'oom_kill')
        self.assertEqual(self.record('EXT4-fs error (device sda1): x','kernel')['kind'],'storage_error')
        self.assertEqual(self.record('audit: apparmor="DENIED" operation="open"','kernel')['kind'],'apparmor_denied')
        self.assertEqual(self.record('crowdsec.service: Failed with result exit-code','services',UNIT='crowdsec.service',PRIORITY='3')['kind'],'security_service_error')
        self.assertIsNone(self.record('regular task','services',UNIT='unknown.service',PRIORITY='3'))
    def test_files(self):
        r=H.parse_file('0 6 PVEFW-HOST-IN 14/Dec/2026:20:33:05 +0000 policy DROP: SRC=192.0.2.1 DST=192.0.2.2 PROTO=TCP DPT=8006','pve_firewall')
        self.assertEqual((r['kind'],r['port']),('pve_firewall_drop',8006))
        r=H.parse_file('192.0.2.1 - root@pam [14/Dec/2026:20:33:05 +0000] "POST /secret?token=secret HTTP/1.1" 401 50','pve_proxy')
        self.assertEqual(r['kind'],'pve_http_denied');self.assertNotIn('secret',json.dumps(r))
        r=H.parse_file('192.0.2.1 - root@pam [14/12/2026:20:33:05 +0000] "PUT /api2/json/nodes/pve/config?token=secret HTTP/1.1" 200 50','pve_proxy')
        self.assertEqual((r['kind'],r['detail']),('pve_api_write','PUT'))
        self.assertNotIn('secret',json.dumps(r))
        self.assertEqual(H.parse_file('2026-12-14 20:33:05 upgrade openssh-server:amd64 1 2','packages')['kind'],'package_upgraded')
        self.assertEqual(self.record('Suppressed 300 messages from unit','logging')['kind'],'log_loss_warning')
        self.assertIsNone(self.record('audit_lost=0','logging'))
        self.assertEqual(self.record('audit_lost=3','logging')['kind'],'log_loss_warning')
        self.assertEqual(self.record('crowdsec error','netsec_lxc',_SYSTEMD_UNIT='crowdsec.service',PRIORITY='3')['kind'],'netsec_service_error')
        self.assertEqual(H.parse_file('type=USER_AUTH msg=audit(1797270000.123:15): addr=192.0.2.1 res=failed','audit')['kind'],'audit_auth_failed')
    def test_partial_stale_review(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'host.json'
            self.assertEqual(H.snapshot(p,self.now)['state'],'not_configured')
            streams={s:'sampled' for s in H.STREAMS};streams['audit']='not_present'
            rows=[H.event('storage_error',self.now),H.event('audit_denied',self.now),H.event('pve_auth_failed',self.now-1800)]
            p.write_text(json.dumps({'schema':1,'generated_at':self.now,'streams':streams,'events':rows}))
            s=H.snapshot(p,self.now)
            self.assertEqual(s['state'],'partial');self.assertIsNone(s['counts']['audit_denied'])
            self.assertEqual(s['counts']['pve_auth_failed'],1);self.assertEqual(s['recent_counts']['pve_auth_failed'],0)
            self.assertEqual(H.review(s)[0]['id'],'host-storage')
            self.assertNotIn('counts',H.snapshot(p,self.now+241))
            p.write_text('invalid');self.assertEqual(H.snapshot(p,self.now)['state'],'unavailable')

if __name__=='__main__':unittest.main()
