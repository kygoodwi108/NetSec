#!/usr/bin/env python3
"""Fixed-source host journal and file collector; invoked by the existing host timer."""
import concurrent.futures
import json
import os
from pathlib import Path
import subprocess
import sys
import time

import netsec_host_security as HS

JOURNAL={
 'pve_management':(['-u','pvedaemon.service','-u','pveproxy.service','-u','pvescheduler.service'],
                   r'authentication failure|successful auth for user|starting task UPID:|end task UPID:'),
 'privilege':(['_COMM=sudo','+','_COMM=login','+','_COMM=su','+','_COMM=useradd','+','_COMM=userdel','+','_COMM=usermod','+','_COMM=groupadd','+','_COMM=groupdel','+','_COMM=groupmod','+','_COMM=passwd','+','_COMM=chpasswd','+','_COMM=gpasswd'],
              r'COMMAND=|authentication failure|incorrect password|not in sudoers|command not allowed|password is required|new user|new group|added|deleted|removed|change user|password changed|changed password|add .* to group|remove .* from group'),
 'kernel':(['_TRANSPORT=kernel'],r'(?i)apparmor=|avc:|oom.kill|out of memory|i/o error|blk_update_request|ext4-fs error|xfs.*error|btrfs.*error|corrupt|checksum error|faulted|nvme.*(?:timeout|reset)|ata\d.*(?:failed command|uncorrectable)|kernel panic|soft lockup|hard lockup|hardware error|machine check exception|general protection fault|kernel bug|nvrm: xid'),
 'services':([arg for unit in sorted(HS.UNITS) if not unit.startswith('netsec-') or unit=='netsec-host-firewall' for arg in ('-u',unit+'.service')],
             r'(?i)error|fail|fatal|critical|panic|denied|timeout|unable|cannot|unavailable|exited'),
 'logging':(['_PID=1','+','_SYSTEMD_UNIT=systemd-journald.service','+','_TRANSPORT=kernel'],
            r'(?i)suppressed \d+ messages|dropped \d+ messages|audit_lost=|audit backlog limit exceeded|missed \d+ kernel messages|journal.*corrupt|startup finished in |shutting down'),
 'netsec_lxc':([arg for unit in sorted(HS.UNITS) if unit in ('server-status','crowdsec','crowdsec-firewall-bouncer','fail2ban','nginx','auditd','systemd-journald') or unit.startswith('netsec-') for arg in ('-u',unit+'.service')],
               r'(?i)error|fail|fatal|critical|panic|denied|timeout|unable|cannot|unavailable|exited'),
}
FILES={'pve_firewall':'/var/log/pve-firewall.log','pve_proxy':'/var/log/pveproxy/access.log','audit':'/var/log/audit/audit.log','packages':'/var/log/dpkg.log'}
TAIL_BYTES=2_000_000

def journal(stream,now,ctid):
    filters,grep=JOURNAL[stream]
    cmd=['journalctl','--no-pager','--quiet','--output=json',
         '--output-fields=MESSAGE,__REALTIME_TIMESTAMP,_COMM,_SYSTEMD_UNIT,UNIT,PRIORITY,_PID',
         '--since=@'+str(now-86400),'--until=@'+str(now),'-n',str(HS.LIMIT+1),'--grep='+grep]+filters
    if stream=='netsec_lxc':cmd=['/usr/sbin/pct','exec',ctid,'--']+cmd
    try:
        p=subprocess.run(cmd,capture_output=True,text=True,timeout=18,check=False)
        if p.returncode!=0 and not (p.returncode==1 and not p.stdout.strip() and not p.stderr.strip()):
            return 'unavailable',[]
        lines=p.stdout.splitlines()
        rows=[HS.journal_event(json.loads(line),stream) for line in lines[-HS.LIMIT:]]
        return ('truncated' if len(lines)>HS.LIMIT else 'sampled'),[r for r in rows if r]
    except (OSError,subprocess.SubprocessError,ValueError):return 'unavailable',[]

def tail(path):
    with path.open('rb') as f:
        f.seek(0,os.SEEK_END);size=f.tell();f.seek(max(0,size-TAIL_BYTES))
        raw=f.read(TAIL_BYTES)
    if size>TAIL_BYTES:
        raw=raw.split(b'\n',1)[1] if b'\n' in raw else b''
    return raw.decode('utf8','replace').splitlines(),size>TAIL_BYTES

def file_stream(stream,now):
    path=Path(FILES[stream])
    if not path.is_file():return 'not_present',[]
    rows=[];partial=False
    try:
        # Include immediately previous uncompressed rotation, if present. Do not
        # decompress arbitrary archives or read user-selected files.
        for p in (Path(str(path)+'.1'),path):
            if not p.is_file():continue
            lines,cut=tail(p);partial|=cut
            for line in lines:
                r=HS.parse_file(line,stream)
                if r and now-86400<=r['time']<=now:rows.append(r)
        rows.sort(key=lambda r:r['time'])
        return ('truncated' if partial or len(rows)>HS.LIMIT else 'sampled'),rows[-HS.LIMIT:]
    except OSError:return 'unavailable',[]

def collect(ctid,now=None):
    now=int(time.time()) if now is None else now
    streams={};events=[]
    # Independent timeouts and a bounded worker pool. No extra host privileges
    # in the dashboard and no journal group granted to the LXC.
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        pending={pool.submit(journal,s,now,ctid):s for s in JOURNAL}
        pending.update({pool.submit(file_stream,s,now):s for s in FILES})
        for f in concurrent.futures.as_completed(pending):
            s=pending[f]
            try:streams[s],rows=f.result()
            except Exception:streams[s],rows='unavailable',[]
            events.extend(rows)
    payload=json.dumps({'schema':1,'generated_at':now,'streams':streams,'events':events},separators=(',',':')).encode()
    if len(payload)>HS.MAX_BYTES:raise ValueError('Host security sample too large')
    return payload
