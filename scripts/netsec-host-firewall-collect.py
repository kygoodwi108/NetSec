#!/usr/bin/env python3
"""Run on the Proxmox host only; export allowlisted structured events via pct."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import netsec_firewall as FW
# Imported in main: old parser unit tests import this script directly.

def read_stream(stream, now):
    filters = ['_TRANSPORT=kernel'] if stream == 'ufw' else [
        '_COMM=sshd', '+', '_COMM=sshd-session', '+', 'SYSLOG_IDENTIFIER=sshd', '+', 'SYSLOG_IDENTIFIER=sshd-session']
    grep = r'\[UFW BLOCK\]' if stream == 'ufw' else r'^(Failed|Accepted) '
    cmd = ['journalctl', '--no-pager', '--quiet', '--output=json',
           '--output-fields=MESSAGE,__REALTIME_TIMESTAMP', '--since=@' + str(now-86400),
           '--until=@' + str(now), '-n', str(FW.LIMIT+1), '--grep=' + grep] + filters
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=45, check=False)
        # journalctl --grep returns 1 when no records match. Do not report a
        # collector failure on a quiet journal; other errors remain unavailable.
        if proc.returncode != 0 and not (proc.returncode == 1 and not proc.stdout.strip() and not proc.stderr.strip()):
            raise ValueError('journal query failed')
        lines = proc.stdout.splitlines()
        if len(lines) > FW.LIMIT + 1:
            raise ValueError('unexpected journal volume')
        events = []
        for line in lines[-FW.LIMIT:]:
            row = FW.parse_record(json.loads(line), stream)
            if row is not None:
                events.append(row)
        return {'ok': True, 'truncated': len(lines) > FW.LIMIT}, events
    except (OSError, subprocess.SubprocessError, ValueError):
        return {'ok': False, 'truncated': False}, []

def main():
    if os.geteuid() != 0 or len(sys.argv) != 2 or not sys.argv[1].isdigit() or not 100 <= int(sys.argv[1]) <= 999999999:
        raise SystemExit('Usage: root collector CTID')
    ctid = str(int(sys.argv[1]))
    now = int(time.time())
    streams, events = {}, []
    for stream in ('ufw', 'ssh'):
        streams[stream], rows = read_stream(stream, now)
        events.extend(rows)
    payload = json.dumps({'schema': 1, 'generated_at': now, 'streams': streams, 'events': events},
                         separators=(',', ':')).encode()
    if len(payload) > FW.MAX_BYTES:
        raise SystemExit('Sanitized export exceeds byte limit')
    def pct(*args):
        subprocess.run(['/usr/sbin/pct', *args], check=True, timeout=45)
    with tempfile.TemporaryDirectory(prefix='netsec-firewall-', dir='/run') as tmp:
        file = Path(tmp) / 'latest.json'
        file.write_bytes(payload)
        file.chmod(0o600)
        pct('exec', ctid, '--', 'install', '-d', '-o', 'root', '-g', 'statusdash',
            '-m', '0750', '/etc/netsec-firewall')
        pct('push', ctid, str(file), '/etc/netsec-firewall/.incoming.json',
            '--perms', '0600')
        pct('exec', ctid, '--', 'install', '-o', 'root', '-g', 'statusdash', '-m', '0640',
            '/etc/netsec-firewall/.incoming.json', '/etc/netsec-firewall/.ready.json')
        pct('exec', ctid, '--', 'mv', '-f', '/etc/netsec-firewall/.ready.json',
            '/etc/netsec-firewall/latest.json')
        pct('exec', ctid, '--', 'rm', '-f', '/etc/netsec-firewall/.incoming.json')
    print('Exported sanitized journal sample; UFW=', streams['ufw'], 'SSH=', streams['ssh'])
    import netsec_host_security_collect as HC
    extra=HC.collect(ctid)
    with tempfile.TemporaryDirectory(prefix='netsec-host-security-',dir='/run') as tmp:
        file=Path(tmp)/'host-security.json'
        file.write_bytes(extra);file.chmod(0o600)
        pct('push',ctid,str(file),'/etc/netsec-firewall/.host-incoming.json','--perms','0600')
        pct('exec',ctid,'--','install','-o','root','-g','statusdash','-m','0640',
            '/etc/netsec-firewall/.host-incoming.json','/etc/netsec-firewall/.host-ready.json')
        pct('exec',ctid,'--','mv','-f','/etc/netsec-firewall/.host-ready.json','/etc/netsec-firewall/host-security.json')
        pct('exec',ctid,'--','rm','-f','/etc/netsec-firewall/.host-incoming.json')
    print('Exported expanded host security sample:',json.loads(extra)['streams'])

if __name__ == '__main__':
    main()
