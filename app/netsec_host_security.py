"""Allowlisted host security events; never export raw journal text or credentials."""
import collections
import datetime as dt
import ipaddress
import json
from pathlib import Path
import re
import time

PATH=Path('/etc/netsec-firewall/host-security.json')
LIMIT=2500
MAX_BYTES=4_000_000
STALE=240
CLASSES={
 'pve_auth_failed':'pve_management','pve_auth_accepted':'pve_management',
 'pve_task_started':'pve_management','pve_task_failed':'pve_management','pve_task_finished':'pve_management',
 'pve_http_denied':'pve_proxy','pve_http_error':'pve_proxy','pve_api_write':'pve_proxy','pve_ticket_issued':'pve_proxy',
 'pve_firewall_drop':'pve_firewall','pve_firewall_reject':'pve_firewall',
 'sudo_used':'privilege','sudo_denied':'privilege','account_change':'privilege','local_auth_failed':'privilege',
 'apparmor_denied':'kernel','oom_kill':'kernel','storage_error':'kernel','kernel_fault':'kernel',
 'audit_denied':'audit','audit_auth_failed':'audit','audit_config_change':'audit',
 'security_service_error':'services','management_service_error':'services','backup_service_error':'services',
 'netsec_service_error':'netsec_lxc',
 'package_installed':'packages','package_removed':'packages','package_upgraded':'packages',
 'log_loss_warning':'logging','host_startup':'logging','host_shutdown':'logging',
}
STREAMS=tuple(dict.fromkeys(CLASSES.values()))
TASKS={'qmstart','qmstop','qmshutdown','qmdestroy','qmcreate','qmigrate','qmclone','qmconfig',
       'vzstart','vzstop','vzshutdown','vzdestroy','vzcreate','vzmigrate','vzclone','vzconfig',
       'vzdump','qmrestore','vzrestore','aptupdate','startall','stopall','imgdel','download','cephcreate','cephdestroy'}
UNITS={'pvedaemon','pveproxy','pvestatd','pve-cluster','pvescheduler','pve-firewall',
       'proxmox-firewall','pvefw-logger','corosync','crowdsec','crowdsec-firewall-bouncer',
       'fail2ban','nginx','ufw','ssh','sshd','auditd','systemd-journald','smartd','smartmontools',
       'zfs-zed','networking','systemd-networkd','NetworkManager','pve-ha-lrm','pve-ha-crm','proxmox-backup-proxy','proxmox-backup',
       'server-status','netsec-ai','netsec-auto-update','netsec-geoip-update','netsec-source-ai',
       'netsec-ban-worker','netsec-push','netsec-host-firewall','netsec-export-enforcement'}
SECURITY={'pve-firewall','proxmox-firewall','pvefw-logger','crowdsec','crowdsec-firewall-bouncer',
          'fail2ban','ufw','ssh','sshd','auditd','systemd-journald','nginx','netsec-host-firewall'}
NOTE=('Rolling 24-hour bounded samples; no raw messages, usernames, commands, paths, tokens or keys. '
      'Accepted login and privilege use may be authorized. Task starts are not proof of completion. '
      'HTTP denials and firewall drops do not prove intrusion. Streams are separate, not additive unique incidents. '
      'Quiet samples do not establish logging is enabled or complete.')

def ip(value):
    try:
        a=ipaddress.ip_address(value)
        return str(a.ipv4_mapped or a) if isinstance(a,ipaddress.IPv6Address) else str(a)
    except (ValueError,TypeError):
        return None

def port(value):
    try:
        n=int(value)
        return n if 0<=n<=65535 else None
    except (ValueError,TypeError):
        return None

def event(kind,when,source=None,destination=None,dport=None,detail=None):
    return {'kind':kind,'time':when,'ip':ip(source),'destination':ip(destination),
            'port':port(dport),'detail':detail if detail in TASKS|UNITS|{'TCP','UDP','ICMP','ICMPV6','other','POST','PUT','DELETE','PATCH'} else None}

def task_type(message):
    m=re.search(r'\bUPID:[^:\s]+:[0-9A-Fa-f]+:[0-9A-Fa-f]+:[0-9A-Fa-f]+:([a-zA-Z0-9_-]+):',message)
    return m[1] if m and m[1] in TASKS else 'other'

def journal_event(record,stream):
    if not isinstance(record,dict):return None
    msg=record.get('MESSAGE')
    if not isinstance(msg,str) or len(msg)>8192:return None
    try:when=int(record['__REALTIME_TIMESTAMP'])//1_000_000
    except (ValueError,TypeError,KeyError,OverflowError):return None
    lower=msg.lower()
    comm=record.get('_COMM','')
    unit=str(record.get('_SYSTEMD_UNIT','')).removesuffix('.service')
    if stream=='pve_management':
        if re.match(r'^(?:<[^>]+>\s+)?authentication failure\b',msg,re.I):
            m=re.search(r'\brhost=([^\s;]+)',msg)
            return event('pve_auth_failed',when,m[1] if m else None)
        if re.match(r'^(?:<[^>]+>\s+)?successful auth for user\b',msg,re.I):
            return event('pve_auth_accepted',when)
        if 'starting task UPID:' in msg:
            return event('pve_task_started',when,detail=task_type(msg))
        if 'end task UPID:' in msg:
            return event('pve_task_finished' if re.search(r':\s+OK\s*$',msg) else 'pve_task_failed',
                         when,detail=task_type(msg))
    elif stream=='privilege':
        if comm in ('useradd','userdel','usermod','groupadd','groupdel','groupmod','passwd','chpasswd','gpasswd'):
            # Only classify logged change outcomes, not mere command invocation.
            if re.search(r'new (?:user|group)|(?:user|group) .* (?:added|deleted|removed)|change user|password changed|changed password|add .* to group|remove .* from group',lower):
                return event('account_change',when)
        if comm=='sudo':
            if re.search(r'authentication failure|incorrect password|not in sudoers|command not allowed|a password is required',lower):
                return event('sudo_denied',when)
            if re.search(r'\bCOMMAND=',msg):
                return event('sudo_used',when)
        if re.search(r'pam_\w+\([^)]*:auth\): authentication failure',lower):
            return event('local_auth_failed',when)
    elif stream=='kernel':
        if re.search(r'apparmor="?denied"?|\bavc:\s+denied\b',lower):
            return event('apparmor_denied',when)
        if re.search(r'out of memory: killed process|oom-kill:|memory cgroup out of memory|invoked oom-killer',lower):
            return event('oom_kill',when)
        if re.search(r'\b(?:buffer )?i/o error\b|blk_update_request:.*error|ext4-fs error|xfs.*(?:corruption|metadata i/o error)|btrfs.*(?:error|corrupt)|zfs.*(?:checksum error|pool.*faulted)|nvme.*(?:i/o.*timeout|reset controller)|ata\d.*(?:failed command|uncorrectable)',lower):
            return event('storage_error',when)
        if re.search(r'\b(?:kernel panic|soft lockup|hard lockup|hardware error|machine check exception|general protection fault|kernel bug)\b|nvrm: xid',lower):
            return event('kernel_fault',when)
    elif stream=='logging':
        if re.search(r'\b(?:suppressed \d+ messages|dropped \d+ messages|audit_lost=[1-9]\d*|audit backlog limit exceeded|missed \d+ kernel messages|journal.*corrupt)\b',lower):
            return event('log_loss_warning',when)
        if record.get('_PID')=='1' and re.search(r'^startup finished in ',lower):return event('host_startup',when)
        if record.get('_PID')=='1' and re.search(r'^shutting down\b',lower):return event('host_shutdown',when)
    elif stream in ('services','netsec_lxc'):
        # systemd messages use UNIT, while daemon errors use _SYSTEMD_UNIT.
        service=str(record.get('UNIT','')).removesuffix('.service') or unit
        if service not in UNITS:return None
        try:priority=int(record.get('PRIORITY',6))
        except (ValueError,TypeError):priority=6
        failed=bool(re.search(r'failed with result|failed to start|main process exited.*status=[1-9]|start request repeated too quickly|entered failed state',lower))
        if priority<=3 or failed:
            if stream=='netsec_lxc':return event('netsec_service_error',when,detail=service)
            kind='security_service_error' if service in SECURITY else 'backup_service_error' if service.startswith('proxmox-backup') else 'management_service_error'
            return event(kind,when,detail=service)
    return None

def parse_file(line,stream):
    if not isinstance(line,str) or len(line)>8192:return None
    if stream=='pve_firewall':
        m=re.match(r'^\d+\s+\d+\s+\S+\s+(\d{1,2}/[A-Za-z]{3}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4})\s+(?:policy\s+)?(DROP|REJECT):\s*(.*)$',line,re.I)
        if not m:return None
        try:when=int(dt.datetime.strptime(m[1],'%d/%b/%Y:%H:%M:%S %z').timestamp())
        except ValueError:return None
        fields=dict(re.findall(r'\b(SRC|DST|DPT|PROTO)=([^\s]+)',m[3]))
        return event('pve_firewall_'+m[2].lower(),when,fields.get('SRC'),fields.get('DST'),fields.get('DPT'),fields.get('PROTO'))
    if stream=='pve_proxy':
        m=re.match(r'^(\S+)\s+\S+\s+\S+\s+\[([^]]+)\]\s+"([A-Z]+)\s+(\S+)\s+[^"]*"\s+(\d{3})\b',line)
        if not m:return None
        when=None
        for fmt in ('%d/%b/%Y:%H:%M:%S %z','%d/%m/%Y:%H:%M:%S %z'):
            try:when=int(dt.datetime.strptime(m[2],fmt).timestamp());break
            except ValueError:pass
        if when is None:return None
        code=int(m[5])
        if code in (401,403):return event('pve_http_denied',when,m[1])
        if code>=500:return event('pve_http_error',when,m[1])
        if 200<=code<300 and m[3]=='POST' and re.fullmatch(r'/api2/(?:json|extjs)/access/ticket(?:\?[^\s]*)?',m[4]):
            return event('pve_ticket_issued',when,m[1])
        if 200<=code<300 and m[3] in ('POST','PUT','DELETE','PATCH') and m[4].startswith('/api2/'):
            return event('pve_api_write',when,m[1],detail=m[3])
    if stream=='packages':
        m=re.match(r'^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) (install|upgrade|remove|purge)\s+',line)
        if not m:return None
        # dpkg.log uses host-local wall time; collector runs on that host.
        try:when=int(dt.datetime.strptime(m[1],'%Y-%m-%d %H:%M:%S').timestamp())
        except ValueError:return None
        return event({'install':'package_installed','upgrade':'package_upgraded','remove':'package_removed','purge':'package_removed'}[m[2]],when)
    if stream=='audit':
        m=re.match(r'^(?:node=\S+\s+)?type=([A-Z_]+)\s+msg=audit\((\d+)(?:\.\d+)?:\d+\):',line)
        if not m:return None
        kind=m[1];when=int(m[2])
        if kind in ('AVC','USER_AVC') and re.search(r'apparmor="?DENIED"?|\bavc:\s+denied\b',line,re.I):
            return event('audit_denied',when)
        if kind in ('USER_AUTH','USER_LOGIN','USER_ACCT') and re.search(r'\bres=(?:failed|no)\b',line,re.I):
            a=re.search(r'\baddr=([^\s]+)',line)
            return event('audit_auth_failed',when,a[1] if a else None)
        if kind in ('CONFIG_CHANGE','FEATURE_CHANGE') and re.search(r'\bres=1\b|\bres=success\b',line):
            return event('audit_config_change',when)
    return None

def validated(row,now):
    if not isinstance(row,dict) or row.get('kind') not in CLASSES:return None
    when=row.get('time')
    if type(when) is not int or not now-86400<=when<=now+5:return None
    detail=row.get('detail')
    if not isinstance(detail,str):detail=None
    return event(row['kind'],when,row.get('ip'),row.get('destination'),row.get('port'),detail)

def snapshot(path=None,now=None,source=None,window='24h'):
    now=int(time.time()) if now is None else int(now)
    hours={'1h':1,'24h':24,'7d':168,'14d':336}.get(window,24)
    out={'ok':True,'state':'not_configured','window':window,'coverage_window':'24h','note':NOTE+' Host collector retains at most 24h; longer requested periods are partial.'}
    try:
        with (PATH if path is None else Path(path)).open('rb') as f:raw=f.read(MAX_BYTES+1)
        if len(raw)>MAX_BYTES:raise ValueError('size')
        data=json.loads(raw)
        if not isinstance(data,dict) or data.get('schema')!=1:raise ValueError('schema')
        generated=data['generated_at']
        if type(generated) is not int or generated>now+30:raise ValueError('timestamp')
        states={}
        for stream in STREAMS:
            state=data['streams'][stream]
            if state not in ('sampled','truncated','unavailable','not_present'):raise ValueError('state')
            states[stream]=state
        rows=data['events']
        if not isinstance(rows,list) or len(rows)>LIMIT*len(STREAMS):raise ValueError('bounds')
        out.update(generated_at=generated,age_seconds=max(0,now-generated),streams=states)
        if now-generated>STALE:return dict(out,state='stale')
        active={k for k,v in states.items() if v in ('sampled','truncated')}
        if not active:return dict(out,state='unavailable')
        counts=collections.Counter();recent=collections.Counter();top=collections.Counter();valid=[]
        for item in rows:
            row=validated(item,now)
            if row is None or CLASSES[row['kind']] not in active or row['time']<now-hours*3600:continue
            if source is not None and row['ip'] != ip(source):continue
            valid.append(row);kind=row['kind'];counts[kind]+=1
            if row['time']>=now-900:recent[kind]+=1
            if row['ip']:top[(row['ip'],kind)]+=1
        out.update(state='ready' if hours<=24 and all(v=='sampled' for v in states.values()) else 'partial',
                   counts={k:counts[k] if CLASSES[k] in active else None for k in CLASSES},
                   recent_counts={k:recent[k] if CLASSES[k] in active else None for k in CLASSES},
                   recent_events=sorted(valid,key=lambda r:r['time'],reverse=True)[:120],
                   top_sources=[{'ip':k[0],'kind':k[1],'count':v} for k,v in top.most_common(25)])
        return out
    except FileNotFoundError:return out
    except (OSError,ValueError,TypeError,KeyError,OverflowError):return dict(out,state='unavailable')

def for_model(data):
    return {k:data[k] for k in ('state','generated_at','streams','counts','recent_counts','note','window','coverage_window') if k in data} | {
        'top_sources':data.get('top_sources',[])[:5],
        'recent_events':data.get('recent_events',[])[:5]}

def review(data):
    """Deterministic advisory signals; never infer compromise from these events."""
    if data.get('state') not in ('ready','partial'):return []
    c=data.get('recent_counts',{})
    groups=[
      ('host-auth','Proxmox authentication failures',('pve_auth_failed',),5,'authentication'),
      ('host-privilege','Privilege or audit denials',('sudo_denied','audit_auth_failed','local_auth_failed'),5,'authentication'),
      ('host-storage','Kernel, storage or memory warnings',('oom_kill','storage_error','kernel_fault'),1,'availability'),
      ('host-services','Security or management service errors',('security_service_error','management_service_error','backup_service_error','netsec_service_error'),1,'availability'),
      ('host-tasks','Non-OK Proxmox task endings',('pve_task_failed',),1,'infrastructure'),
      ('host-logging','Possible log loss or suppression',('log_loss_warning',),1,'visibility')]
    return [{'id':key,'title':title,'priority':'medium','summary':str(n)+' logged event(s) in the last 15 minutes; review host context. This does not establish compromise or ongoing failure.',
             'confidence':'medium','category':category,'lifecycle':'active','origin':'bounded verified telemetry'}
            for key,title,kinds,threshold,category in groups if (n:=sum(c.get(k) or 0 for k in kinds))>=threshold]
