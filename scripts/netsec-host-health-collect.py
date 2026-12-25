#!/usr/bin/env python3
"""Fixed read-only host probes; root-owned bounded state; sanitized atomic CT export."""
import datetime as dt
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time

STATE=Path('/var/lib/netsec-host-health')
CAP=1024*1024
COLLECTOR_REVISION=3
CUMULATIVE_COUNTERS=('unsafe_shutdowns','num_err_log_entries','media_errors','ata_199','ata_5')
SAFE=re.compile(r'^[A-Za-z0-9_.:+ /()-]{1,100}$')
FAULT=re.compile(r'Oops:|BUG:|general protection fault|Hardware Error|NVRM: Xid|I/O error|nvme.*(?:reset|timeout)|ata\d+(?:\.\d+)?:.*(?:failed command|hard resetting link|soft resetting link|exception.*frozen)|ext4_multi_mount_protect|soft lockup|hard lockup|Out of memory|WARNING:.*(?:kernel/|at )',re.I)

def clean(v):
    s=str(v or '')[:100]
    return s if SAFE.fullmatch(s) else None

def num(v):
    try:
        n=float(v)
        return round(n,2) if -1e15<n<1e15 else None
    except (ValueError,TypeError):
        return None

def run(*argv, timeout=8, accepted=(0,)):
    try:
        p=subprocess.run(argv,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=timeout,check=False)
        if p.returncode not in accepted or len(p.stdout)>4*CAP:return None
        return p.stdout.decode('utf-8','replace')
    except (OSError,subprocess.SubprocessError):
        return None

def jrun(*argv,**kwargs):
    try:return json.loads(run(*argv,**kwargs) or 'null')
    except (ValueError,TypeError):return None

def read(path):
    try:return Path(path).read_text()[:16384].strip()
    except OSError:return None

def group(data, key):
    return {'state':'ready' if data is not None else 'unavailable',key:data}

def mem():
    raw=read('/proc/meminfo')
    if raw is None:return None
    m={k:int(v) for k,v in re.findall(r'^(\w+):\s+(\d+)\s+kB',raw,re.M)}
    return {k:m.get(k) for k in ('MemTotal','MemAvailable','SwapTotal','SwapFree')}

def cpu_ticks():
    raw=read('/proc/stat')
    if not raw:return None
    try:
        fields=[int(x) for x in raw.splitlines()[0].split()[1:9]]
        if len(fields)!=8:return None
        # guest/guest_nice are already included in user/nice.
        return {'total':sum(fields),'idle':fields[3]+fields[4]}
    except (ValueError,IndexError):return None

def cpu_usage(before,after):
    if not before or not after:return None
    total=after['total']-before['total'];idle=after['idle']-before['idle']
    return round(100*(total-idle)/total,1) if total>0 and 0<=idle<=total else None

def hardware():
    raw=run('dmidecode','-t','17')
    dimms=None
    if raw is not None:
        dimms=[]
        for block in raw.split('Memory Device')[1:]:
            d=dict(re.findall(r'^\s*([^:\n]+):\s*(.*?)\s*$',block,re.M))
            m=re.fullmatch(r'(\d+) GB',d.get('Size',''))
            if not m:continue
            speed=re.match(r'(\d+)',d.get('Configured Memory Speed',''))
            dimms.append({'gb':int(m[1]),'locator':clean(d.get('Locator')),'bank':clean(d.get('Bank Locator')),
                          'part':clean(d.get('Part Number')),'rank':num(d.get('Rank')),
                          'mt_s':int(speed[1]) if speed else None,
                          'voltage':num(d.get('Configured Voltage','').split(' ')[0])})
    cpu=read('/proc/cpuinfo') or ''
    model=re.search(r'^model name\s*:\s*(.+)$',cpu,re.M)
    return {'cpu_model':clean(model[1]) if model else None,'dimms':dimms,
            'kernel':clean(os.uname().release),'bios':clean(read('/sys/class/dmi/id/bios_version')),
            'installed_kernels':[x.name[8:] for x in sorted(Path('/boot').glob('vmlinuz-*'))[:20] if clean(x.name[8:])]}

def thermals():
    obj=jrun('sensors','-j')
    if not isinstance(obj,dict):return None
    result=[]
    for chip,features in list(obj.items())[:24]:
        if not isinstance(features,dict):continue
        for label,values in features.items():
            if not isinstance(values,dict):continue
            for key,val in values.items():
                if re.fullmatch(r'temp\d+_input',key):
                    result.append({'sensor':clean(chip),'label':clean(label),'c':num(val)})
    return result[:40]

def gpu():
    s=run('nvidia-smi','--query-gpu=name,temperature.gpu,utilization.gpu,memory.used,memory.total,power.draw,driver_version','--format=csv,noheader,nounits')
    if s is None:return None
    out=[]
    for line in s.splitlines()[:16]:
        f=[v.strip() for v in line.split(',')]
        if len(f)==7:out.append(dict(name=clean(f[0]),temp_c=num(f[1]),util_pct=num(f[2]),vram_mib=num(f[3]),total_mib=num(f[4]),watts=num(f[5]),driver=clean(f[6])))
    return out

def ata_port(name):
    try:
        target=str((Path('/sys/block')/name/'device').resolve(strict=True))
        match=re.search(r'/(ata\d+)(?:/|$)',target)
        return match[1] if match else None
    except OSError:return None

def temperature_sample(fast,slow):
    # Stable sensor labels; retain only bounded numeric readings. No serials.
    result=[]
    for row in (fast.get('thermals') or [])[:8]:
        if row.get('c') is not None:
            result.append({'name':str(row.get('sensor') or 'sensor')+' / '+str(row.get('label') or 'temperature'),'c':row['c']})
    for i,row in enumerate((fast.get('gpu') or [])[:4]):
        if row.get('temp_c') is not None:result.append({'name':'GPU '+str(i)+' / '+str(row.get('name') or 'GPU'),'c':row['temp_c']})
    # Disk temperatures are only resampled in the slow collector. Avoid
    # duplicating an old reading as a new temperature observation.
    if slow.get('time')==fast.get('sample_time'):
        for row in (slow.get('disks') or [])[:4]:
            if row.get('temp_c') is not None:result.append({'name':'Drive '+str(row.get('device')),'c':row['temp_c']})
    return result[:16]

def disks():
    obj=jrun('lsblk','-J','-d','-o','NAME,TYPE,SIZE,MODEL','-b')
    if not isinstance(obj,dict):return None
    result=[]
    for d in obj.get('blockdevices',[])[:16]:
        name=d.get('name','')
        if d.get('type')!='disk' or not re.fullmatch(r'(?:sd[a-z]+|nvme\d+n\d+|vd[a-z]+|hd[a-z]+)',name):continue
        # smartctl bitmask includes health failures; retain structured output even then.
        a=jrun('smartctl','-a','-j','/dev/'+name,accepted=tuple(range(256)),timeout=12)
        row={'device':name,'model':clean(d.get('model')),'bytes':num(d.get('size')),'smart_state':'unavailable','ata_port':ata_port(name)}
        if isinstance(a,dict):
            row['smart_exit_status']=num((a.get('smartctl') or {}).get('exit_status'))
            if not isinstance(a.get('smart_status'),dict):row['smart_note']='No SMART health verdict returned; check drive/controller support and smartctl exit status.'
        else:row['smart_note']='SMART command unavailable, timed out or returned invalid JSON.'
        if isinstance(a,dict) and isinstance(a.get('smart_status'),dict):
            # Compare the same physical drive only. Identity stays in the
            # root-owned host baseline; it is never exported to the LXC.
            serial=a.get('serial_number')
            if isinstance(serial,str) and serial.strip() and len(serial)<=256:
                row['_identity']=hashlib.sha256((str(row.get('model'))+'\0'+str(row.get('bytes'))+'\0'+serial.strip()).encode()).hexdigest()
            row['smart_state']='passed' if a['smart_status'].get('passed') is True else 'failed' if a['smart_status'].get('passed') is False else 'unavailable'
            row['temp_c']=num((a.get('temperature') or {}).get('current'))
            n=a.get('nvme_smart_health_information_log') or {}
            for k in ('critical_warning','percentage_used','available_spare','media_errors','unsafe_shutdowns','num_err_log_entries'):
                if k in n:row[k]=num(n[k])
            attrs=(a.get('ata_smart_attributes') or {}).get('table') or []
            for attr in attrs:
                if attr.get('id') in (5,187,188,197,198,199):
                    row['ata_'+str(attr['id'])]=num((attr.get('raw') or {}).get('value'))
        result.append(row)
    return result

def counter_int(value):
    return int(value) if type(value) in (int,float) and 0<=value<1e15 and int(value)==value else None

def disk_counter_comparison(rows,prior,now,before):
    if rows is None:return None
    # Previous sample must have a private identity, unique on both sides,
    # and a bounded interval. No inference from device name alone.
    previous=[x for x in (prior or []) if isinstance(x,dict)]
    interval=now-before if type(before) is int else None
    for row in rows:
        identity=row.get('_identity')
        matches=[x for x in previous if identity and x.get('_identity')==identity]
        unique=identity and sum(x.get('_identity')==identity for x in rows)==1 and len(matches)==1
        totals={k:counter_int(row.get(k)) for k in CUMULATIVE_COUNTERS if counter_int(row.get(k)) is not None}
        if not totals:continue
        out={'state':'identity_unavailable' if not identity else 'baseline',
             'sample_time':now,'previous_sample_time':None,'deltas':{},'reset_or_unavailable':[]}
        if unique and interval is not None and 0<interval<=1800:
            old=matches[0];out.update(state='compared',previous_sample_time=before)
            for k,total in totals.items():
                earlier=counter_int(old.get(k))
                if earlier is None or total<earlier:out['reset_or_unavailable'].append(k)
                else:out['deltas'][k]=total-earlier
            if not out['deltas']:out['state']='baseline'
        elif unique:out['state']='gap'
        row['counter_comparison']=out
    return rows

def public_export(state):
    """Keep private drive fingerprints entirely on the Proxmox host."""
    slow=dict(state.get('slow') or {})
    if isinstance(slow.get('disks'),list):
        slow['disks']=[{k:v for k,v in disk.items() if k!='_identity'} for disk in slow['disks']]
    return {**state,'slow':slow}


def volumes():
    a=jrun('lvs','--reportformat','json','--units','b','--nosuffix','-o','vg_name,lv_name,lv_size,data_percent,metadata_percent,lv_attr')
    if not isinstance(a,dict):return None
    return [{'vg':clean(x.get('vg_name')),'name':clean(x.get('lv_name')),'bytes':num(x.get('lv_size')),
             'data_pct':num(x.get('data_percent')),'metadata_pct':num(x.get('metadata_percent')),
             'attr':clean(x.get('lv_attr'))} for r in a.get('report',[]) for x in r.get('lv',[])][:200]

def zfs():
    s=run('zpool','list','-H','-o','name,health,capacity')
    if s is None:return None
    return [{'pool':clean(f[0]),'health':clean(f[1]),'capacity_pct':num(f[2].rstrip('%'))}
            for l in s.splitlines()[:32] if len(f:=l.split('\t'))==3]

def guests(node):
    a=jrun('pvesh','get','/cluster/resources','--type','vm','--output-format','json')
    if not isinstance(a,list):return None
    result=[]
    for g in a[:500]:
        if g.get('node')!=node or g.get('type') not in ('lxc','qemu') or not isinstance(g.get('vmid'),int):continue
        id=g['vmid']; typ=g['type']
        cfg=read('/etc/pve/'+('lxc' if typ=='lxc' else 'qemu-server')+'/'+str(id)+'.conf') or ''
        cfg=cfg.split('\n[',1)[0]
        lock=re.search(r'^lock:\s*(\w+)',cfg,re.M)
        onboot=re.search(r'^onboot:\s*1\s*$',cfg,re.M)
        row={'id':id,'type':typ,'name':clean(g.get('name')),'status':clean(g.get('status')),
             'lock':clean(lock[1]) if lock else None,'onboot':bool(onboot),'cpu_pct':num((g.get('cpu') or 0)*100) if g.get('cpu') is not None else None}
        for k in ('mem','maxmem','disk','maxdisk','uptime'):row[k]=num(g.get(k))
        result.append(row)
    return result[:200]

def task_state(node):
    a=jrun('pvesh','get','/nodes/'+node+'/tasks','--limit','80','--output-format','json')
    if not isinstance(a,list):return None
    return [{'type':clean(x.get('type')),'id':num(x.get('id')),'start':num(x.get('starttime')),
             'end':num(x.get('endtime')),'status':('running' if not x.get('endtime') else 'ok' if x.get('status')=='OK' else 'failed' if x.get('status') else 'unknown')}
            for x in a[:80]]

def backup_inventory():
    # Local directory stores only; avoid polling remote backup systems.
    cfg=read('/etc/pve/storage.cfg') or ''
    stores=[]
    for block in re.split(r'\n(?=\S)',cfg):
        m=re.match(r'dir:\s*([A-Za-z0-9_.-]+)',block)
        path=re.search(r'^\s*path\s+(/[A-Za-z0-9_./-]+)\s*$',block,re.M)
        content=re.search(r'^\s*content\s+([A-Za-z,]+)\s*$',block,re.M)
        if m and path and content and 'backup' in content[1].split(','):
            stores.append((m[1],Path(path[1])/'dump'))
    latest={};available=0
    for name,path in stores[:12]:
        try:
            if not path.is_dir():continue
            available+=1
            for i,f in enumerate(path.iterdir()):
                if i>=10000:break
                m=re.fullmatch(r'vzdump-(lxc|qemu)-(\d+)-\d{4}_\d{2}_\d{2}-\d{2}_\d{2}_\d{2}\.(?:tar|vma)(?:\.(?:zst|gz|lzo))?',f.name)
                if not m or not f.is_file() or f.is_symlink():continue
                st=f.stat(); key=m[1]+':'+m[2]
                if st.st_size and st.st_mtime>latest.get(key,{}).get('mtime',0):
                    latest[key]={'id':int(m[2]),'type':m[1],'store':name,'mtime':int(st.st_mtime),'bytes':st.st_size}
        except OSError:continue
    return {'stores_checked':available,'latest':list(latest.values())[:200],
            'integrity':'unverified','scope':'local directory archive files only'} if available else None

def firewall():
    s=run('ufw','status','verbose')
    if s is None:return None
    status=re.search(r'^Status: (active|inactive)',s,re.M|re.I)
    logging=re.search(r'^Logging: (on|off)(?: \(([a-z]+)\))?',s,re.M|re.I)
    default=re.search(r'^Default: (.*)$',s,re.M)
    defaults={}
    if default:
        for action,direction in re.findall(r'(allow|deny|reject) \((incoming|outgoing|routed)\)',default[1]):defaults[direction]=action
    rules=[]
    for l in s.splitlines():
        l=l.split(' #',1)[0]
        m=re.match(r'^(.+?)\s{2,}(ALLOW|DENY|REJECT|LIMIT)(?:\s+(IN|OUT|FWD))?\s{2,}(.+?)\s*$',l)
        if m:rules.append({'to':clean(m[1].strip()),'action':m[2],'direction':m[3],'from':clean(m[4].strip())})
    return {'active':status[1].lower()=='active' if status else None,'logging':logging[1] if logging else None,'log_level':logging[2] if logging else None,'defaults':defaults,'rules':rules[:100]}

def vpn():
    s=jrun('ip','-j','link','show','type','wireguard')
    routes=jrun('ip','-j','route','show','table','all')
    if not isinstance(s,list):return None
    names=[clean(x.get('ifname')) for x in s if clean(x.get('ifname'))]
    return {'wireguard_interfaces':[{'name':clean(x.get('ifname')),'up':'UP' in (x.get('flags') or [])} for x in s[:20]],
            'wireguard_route_count':sum(1 for r in routes if r.get('dev') in names) if isinstance(routes,list) else None,
            'leak_test':'not_performed','scope':'host only'}

def kernel_events():
    # journalctl -k implies the current boot; match the transport explicitly
    # to retain earlier boot records when the journal has persistent history.
    cmd=['journalctl','--since','7 days ago','-o','json','--no-pager','--quiet','-n','513',
         '--output-fields=MESSAGE,__REALTIME_TIMESTAMP,_BOOT_ID','--grep=(?i)'+FAULT.pattern,'_TRANSPORT=kernel']
    try:
        p=subprocess.run(cmd,capture_output=True,timeout=15,check=False)
        if p.returncode!=0 and not (p.returncode==1 and not p.stdout.strip() and not p.stderr.strip()):return None
        if len(p.stdout)>4*CAP:return None
        s=p.stdout.decode('utf-8','replace')
    except (OSError,subprocess.SubprocessError):return None
    rows=s.splitlines(); out=[]
    for line in rows[-512:]:
        try:
            r=json.loads(line); msg=r.get('MESSAGE',''); ts=int(r['__REALTIME_TIMESTAMP'])//1000000
            if not isinstance(msg,str) or not FAULT.search(msg):continue
            if re.search(r'Oops:|BUG:|general protection fault',msg,re.I):kind='kernel_fault'
            elif re.search(r'Hardware Error',msg,re.I):
                if not re.search(r'Machine check events logged|System Fatal error|CPU:.*STATUS|Corrected error|Uncorrected error',msg,re.I):continue
                kind='machine_check'
            elif re.search(r'NVRM: Xid',msg,re.I):kind='gpu_fault'
            elif re.search(r'I/O error|nvme.*(?:reset|timeout)',msg,re.I):kind='storage_fault'
            elif re.search(r'ata\d+(?:\.\d+)?:',msg,re.I):kind='sata_transport'
            elif 'ext4_multi_mount_protect' in msg.lower():kind='filesystem_mount_warning'
            elif re.search(r'lockup',msg,re.I):kind='lockup'
            elif re.search(r'Out of memory',msg,re.I):kind='oom'
            else:kind='kernel_warning'
            boot=clean(r.get('_BOOT_ID'))
            sig=hashlib.sha256((str(ts)+kind+msg).encode()).hexdigest()[:16]
            event={'time':ts,'kind':kind,'boot':boot,'id':sig}
            if kind=='sata_transport':
                port=re.search(r'\b(ata\d+)(?:\.\d+)?:',msg,re.I)
                if port:event['device']=port[1].lower()
            elif kind=='filesystem_mount_warning':
                device=re.search(r'\(device ([A-Za-z0-9_-]+)\)',msg)
                if device:event['device']=device[1]
            out.append(event)
        except (ValueError,TypeError,KeyError):continue
    return {'events':out,'truncated':len(rows)>512,'window_days':7}

def services():
    names=('pveproxy','pvedaemon','pvestatd','pvescheduler','nginx','ssh','crowdsec','crowdsec-firewall-bouncer','netsec-host-firewall.timer')
    out=[]
    for name in names:
        s=run('systemctl','show',name,'--property=LoadState,ActiveState,SubState',timeout=3)
        if s is None:out.append({'unit':name,'state':'unavailable'});continue
        d=dict(l.split('=',1) for l in s.splitlines() if '=' in l)
        out.append({'unit':name,'state':clean(d.get('ActiveState')),'load':clean(d.get('LoadState')),'sub':clean(d.get('SubState'))})
    return out

def save(path,obj):
    b=json.dumps(obj,separators=(',',':'),allow_nan=False).encode()
    if len(b)>CAP:raise ValueError('state too large')
    fd,tmp=tempfile.mkstemp(dir=path.parent,prefix='.health-')
    try:
        with os.fdopen(fd,'wb') as f:f.write(b)
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)

def load(path):
    try:
        if path.stat().st_size>CAP:return {}
        d=json.loads(path.read_text())
        return d if isinstance(d,dict) else {}
    except (OSError,ValueError):return {}

def collect(previous,now,node):
    boot=(read('/proc/sys/kernel/random/boot_id') or '').replace('-','')
    taint=num(read('/proc/sys/kernel/tainted'))
    fast={'memory':mem(),'load':(read('/proc/loadavg') or '').split()[:3],
          'uptime_s':num((read('/proc/uptime') or ' ').split(' ')[0]),'logical_cpus':os.cpu_count(),
          'taint':int(taint) if taint is not None else None,'boot':clean(boot),
          'gpu':gpu(),'guests':guests(node),'kernel_events':kernel_events(),'thermals':thermals()}
    ticks=cpu_ticks()
    fast['cpu_pct']=cpu_usage(previous.get('cpu_ticks'),ticks) if previous.get('fast',{}).get('boot')==boot else None
    if fast['cpu_pct'] is None and ticks:
        # A brief first-run baseline avoids an empty CPU meter. Subsequent
        # samples use the actual elapsed interval between collector runs.
        time.sleep(1)
        later=cpu_ticks()
        fast['cpu_pct']=cpu_usage(ticks,later)
        ticks=later or ticks
    slow=previous.get('slow') or {}
    if not slow or now-slow.get('time',0)>=900 or previous.get('fast',{}).get('boot')!=boot or previous.get('collector_revision')!=COLLECTOR_REVISION:
        new_disks=disk_counter_comparison(disks(),slow.get('disks'),now,slow.get('time'))
        slow={'time':now,'hardware':hardware(),'disks':new_disks,'lvm':volumes(),'zfs':zfs(),
              'backup':backup_inventory(),'firewall':firewall(),'vpn':vpn(),'tasks':task_state(node),'services':services()}
    history=previous.get('history',[])
    events=previous.get('events',[])
    if fast['kernel_events'] is not None:
        merged={e['id']:e for e in events+fast['kernel_events']['events'] if now-30*86400<=e['time']<=now+5}
        events=sorted(merged.values(),key=lambda e:e['time'])[-400:]
    hw=slow.get('hardware') or {}
    dimms=hw.get('dimms')
    speed=sorted({d['mt_s'] for d in dimms if d.get('mt_s') is not None}) if dimms is not None else None
    sample={'time':now,'boot':fast['boot'],'ram_mt_s':speed,'taint':fast['taint'],
            'mem_available_kib':(fast['memory'] or {}).get('MemAvailable'),'cpu_pct':fast.get('cpu_pct'),
            'guests_running':sum(g['status']=='running' for g in fast['guests']) if fast['guests'] is not None else None}
    changes=previous.get('changes',[])
    baseline=previous.get('baseline') or {}
    for key,val in [('boot',fast['boot']),('ram_mt_s',speed),('kernel',hw.get('kernel'))]:
        if val is None:continue
        if key in baseline and baseline[key]!=val:
            changes.append({'time':now,'field':key,'before':baseline[key],'after':val})
        baseline[key]=val
    if not history or now-history[-1]['time']>=900 or previous.get('collector_revision')!=COLLECTOR_REVISION:
        sample['temperatures']=temperature_sample({**fast,'sample_time':now},slow)
        history.append(sample)
    return {'schema':1,'collector_revision':COLLECTOR_REVISION,'generated_at':now,'fast':fast,'slow':slow,
            'history':history[-288:], 'events':events,'changes':changes[-60:],'baseline':baseline,'cpu_ticks':ticks}

def main():
    if os.geteuid()!=0 or len(sys.argv)!=2 or not re.fullmatch(r'[1-9]\d{2,8}',sys.argv[1]):raise SystemExit('Usage: root collector CTID')
    ctid=sys.argv[1]; STATE.mkdir(mode=0o700,exist_ok=True)
    node=socket.gethostname().split('.')[0]
    if not re.fullmatch(r'[A-Za-z0-9_.-]+',node):raise SystemExit('Invalid node')
    state=collect(load(STATE/'latest.json'),int(time.time()),node)
    save(STATE/'latest.json',state)
    def pct(*args):subprocess.run(['/usr/sbin/pct',*args],check=True,timeout=45)
    with tempfile.TemporaryDirectory(prefix='netsec-health-',dir='/run') as temp:
        file=Path(temp)/'health.json';save(file,public_export(state))
        dest='/etc/netsec-health'
        pct('exec',ctid,'--','install','-d','-o','root','-g','statusdash','-m','0750',dest)
        pct('push',ctid,str(file),dest+'/.incoming.json','--perms','0600')
        pct('exec',ctid,'--','install','-o','root','-g','statusdash','-m','0640',dest+'/.incoming.json',dest+'/.ready.json')
        pct('exec',ctid,'--','mv','-f',dest+'/.ready.json',dest+'/latest.json')
        pct('exec',ctid,'--','rm','-f',dest+'/.incoming.json')
    print('Exported bounded host health sample')

if __name__=='__main__':main()
