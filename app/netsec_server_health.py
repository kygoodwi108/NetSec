"""Authenticated read-only infrastructure health. Distinct from security severity."""
import json
from pathlib import Path
import time

PATH=Path('/etc/netsec-health/latest.json')
AI_PATH=Path('/var/lib/server-status/ai/health-latest.json')
RUNTIME_PATH=Path('/var/lib/server-status/health-runtime.json')
MAX_BYTES=1024*1024
SEVERE={'kernel_fault','machine_check','gpu_fault','storage_fault','lockup'}

def load(path):
    try:
        if path.stat().st_size>MAX_BYTES:return None
        d=json.loads(path.read_text())
        return d if isinstance(d,dict) else None
    except (OSError,ValueError):return None

def snapshot(path=None,now=None):
    now=int(time.time()) if now is None else now
    d=load(Path(path) if path else PATH)
    if not d or d.get('schema')!=1 or not isinstance(d.get('generated_at'),int) or not isinstance(d.get('fast'),dict) or not isinstance(d.get('slow'),dict):
        return {'state':'unavailable','severity':'unknown','findings':[],'coverage':{},'limitations':['Host health exporter not installed, inaccessible or invalid. No data is not zero events.']}
    age=now-d['generated_at']
    fast=d['fast'];slow=d['slow']; slow_age=now-slow.get('time',0)
    current=0<=age<=240
    slow_current=0<=slow_age<=1800
    coverage={k:('ready' if v is not None and current else 'stale' if v is not None else 'unavailable') for k,v in fast.items()}
    coverage.update({k:('ready' if v is not None and current and slow_current else 'stale' if v is not None else 'unavailable') for k,v in slow.items() if k!='time'})
    findings=[]
    def finding(level,code,message):findings.append({'level':level,'code':code,'message':message})
    boot=fast.get('boot')
    events=[x for x in d.get('events',[]) if isinstance(x,dict) and isinstance(x.get('time'),int)]
    recent=[x for x in events if x.get('kind') in SEVERE and 0<=now-x['time']<=72*3600]
    active=[x for x in recent if boot and x.get('boot')==boot]
    taint=fast.get('taint')
    if current:
        transport=[x for x in events if x.get('kind')=='sata_transport' and x.get('boot')==boot and 0<=now-x['time']<=72*3600]
        if transport:
            ports=sorted({x.get('device') for x in transport if isinstance(x.get('device'),str)})
            mapped=[str(x.get('device'))+' ('+str(x.get('ata_port'))+')' for x in slow.get('disks') or [] if x.get('ata_port') in ports]
            finding('amber','sata_transport','SATA command failures or link resets on current boot: '+', '.join(mapped or ports or ['unmapped port'])+'. Check drive, cable, power and backup task outcome; disk failure not established.')
        mount=[x for x in events if x.get('kind')=='filesystem_mount_warning' and x.get('boot')==boot and 0<=now-x['time']<=72*3600]
        if mount:finding('amber','filesystem_mount_warning','EXT4 multi-mount protection warnings observed on current boot. Review storage and shutdown history; warning alone is not corruption.')
        if active or isinstance(taint,int) and taint&(128|512):
            finding('red','kernel_current','Kernel fault, warning taint or severe event on current boot. Preserve evidence and investigate; cause not proven.')
        elif recent:
            finding('amber','kernel_observation','Severe event in the last 72 hours; reboot does not establish resolution. Monitor recurrence.')
        for g in fast.get('guests') or []:
            if g.get('onboot') and g.get('status')!='running':
                finding('red','guest_down','Autostart guest '+str(g.get('id'))+' is not running; check maintenance and task history.')
            if g.get('lock') and g.get('status')!='running':
                finding('amber','guest_lock','Stopped guest '+str(g.get('id'))+' has a lock; do not unlock during an active task.')
        m=fast.get('memory') or {}
        if m.get('MemTotal') and m.get('MemAvailable') is not None and m['MemAvailable']/m['MemTotal']<.08:
            finding('amber','memory_pressure','Less than 8% host memory available.')
    if current and slow_current:
        if any(disk.get('smart_state')=='unavailable' for disk in slow.get('disks') or []):
            coverage['disks']='partial'
        if (slow.get('hardware') or {}).get('dimms') is None:coverage['hardware']='partial'
        hw=slow.get('hardware') or {};dimms=hw.get('dimms') or []
        if len(dimms)==4 and '5700X' in (hw.get('cpu_model') or ''):
            ranks=[x.get('rank') for x in dimms]
            limit=2933 if all(x==1 for x in ranks) else 2667 if all(x in (1,2) for x in ranks) else None
            if limit and any((x.get('mt_s') or 0)>limit for x in dimms):
                finding('amber','memory_config','Four-DIMM Ryzen 5700X configuration exceeds conservative documented speed for this rank arrangement; investigate stability.')
        for disk in slow.get('disks') or []:
            if disk.get('smart_state')=='failed' or disk.get('critical_warning',0):
                finding('red','disk_smart','Drive '+str(disk.get('device'))+' reports a critical SMART condition.')
            elif disk.get('media_errors',0) or disk.get('ata_197',0) or disk.get('ata_198',0):
                finding('amber','disk_media','Drive '+str(disk.get('device'))+' has reported media/pending errors; compare trends.')
        for v in slow.get('lvm') or []:
            if (v.get('attr') or '').startswith('t') and max(v.get('data_pct') or 0,v.get('metadata_pct') or 0)>=85:
                finding('red' if max(v.get('data_pct') or 0,v.get('metadata_pct') or 0)>=95 else 'amber','thin_pool','Thin pool '+str(v.get('name'))+' utilization is elevated.')
        for v in slow.get('zfs') or []:
            if v.get('health') not in ('ONLINE',None):finding('red','zfs_health','ZFS pool reports '+str(v.get('health'))+'.')
        b=slow.get('backup')
        if isinstance(b,dict):
            found={(x.get('type'),x.get('id')):x for x in b.get('latest',[])}
            for g in fast.get('guests') or []:
                x=found.get((g.get('type'),g.get('id')))
                if not x or now-x.get('mtime',0)>48*3600:
                    finding('amber','backup_age','Guest '+str(g.get('id'))+' lacks a recent local archive in sampled stores; remote backups may exist.')
        fw=slow.get('firewall')
        if isinstance(fw,dict) and fw.get('active') is False:
            finding('amber','ufw_inactive','UFW is inactive; other firewalls may be active.')
    essential=('memory','taint','guests','kernel_events','hardware','disks','backup')
    incomplete=any(coverage.get(k)!='ready' for k in essential) or bool((fast.get('kernel_events') or {}).get('truncated'))
    if not current:severity='unknown'
    elif any(x['level']=='red' for x in findings):severity='red'
    elif findings:severity='amber'
    elif incomplete:severity='unknown'
    else:severity='green'
    return {**d,'state':'ready' if current and not incomplete else 'partial' if current else 'stale',
            'age_seconds':age,'slow_age_seconds':slow_age,'severity':severity,'coverage':coverage,
            'findings':findings[:60],
            'limitations':['Host-local bounded journal and inventory; events are records, not unique incidents.',
                           'SMART pass is not a guarantee; backup archive presence is not restore verification.',
                           'VPN routes are host-only, not a leak test; guest application/edge firewall coverage is separate.',
                           'Thresholds are advisory, not root-cause proof. No automatic system changes.']}

def select_history(d,window='24h',now=None):
    # Preserve independent live health findings and inventory; only historical records are filtered.
    now=int(time.time()) if now is None else now
    hours={'1h':1,'24h':24,'7d':168,'14d':336}.get(window,24)
    out=dict(d,window=window)
    for key in ('events','changes','history'):
        out[key]=[x for x in d.get(key,[]) if isinstance(x,dict) and isinstance(x.get('time'),(int,float)) and now-hours*3600<=x['time']<=now]
    out['limitations']=[*(d.get('limitations') or []),'Historical events and resource samples are bounded by retained host data; live findings use independent safety windows.']
    return out


def for_model(d):
    """Compact evidence; strip guest names, rule addresses, serials and raw logs."""
    f=d.get('fast') or {};s=d.get('slow') or {};hw=s.get('hardware') or {}
    runtime=runtime_sample()
    return {'window':d.get('window','24h'),'state':d.get('state'),'severity':d.get('severity'),'generated_at':d.get('generated_at'),'netsec_runtime':runtime,
            'coverage':d.get('coverage',{}),'findings':d.get('findings',[])[:12],
            'memory':f.get('memory'),'taint':f.get('taint'),'load':f.get('load'),'cpu_pct':f.get('cpu_pct'),'cpu':hw.get('cpu_model'),
            'kernel':hw.get('kernel'),'dimms':[{k:x.get(k) for k in ('gb','rank','mt_s','voltage','part')} for x in (hw.get('dimms') or [])[:16]],
            'gpu':(f.get('gpu') or [])[:8],'thermals':(f.get('thermals') or [])[:12],
            'guests':[{k:x.get(k) for k in ('id','type','status','lock','onboot','cpu_pct','mem','maxmem')} for x in (f.get('guests') or [])[:30]],
            'disks':(s.get('disks') or [])[:10],'thin_pools':[x for x in (s.get('lvm') or []) if (x.get('attr') or '').startswith('t')][:8],
            'backup':{'state':(d.get('coverage') or {}).get('backup'),'archive_count':len((s.get('backup') or {}).get('latest',[])),'integrity':'unverified'},
            'ufw':{k:(s.get('firewall') or {}).get(k) for k in ('active','logging','defaults')},
            'vpn':{'state':(d.get('coverage') or {}).get('vpn'),'leak_test':'not_performed'},
            'events':[{k:x.get(k) for k in ('time','kind','device')} for x in d.get('events',[])[-12:]],
            'changes':[x for x in d.get('changes',[]) if x.get('field')!='boot'][-8:],
            'limitations':d.get('limitations',[])}

def runtime_sample():
    data=load(RUNTIME_PATH)
    if not data or not isinstance(data.get('time'),int) or not 0<=int(time.time())-data['time']<=240:return {'state':'unavailable_or_stale'}
    return data

def page(window='24h'):
    d=select_history(snapshot(),window)
    a=load(AI_PATH)
    if a and a.get('window','24h')==window:
        d['analyst']={'state':a.get('state'),'time':a.get('time'),'source_time':a.get('source_time'),
                      'summary':a.get('summary'),'observations':a.get('observations'),'recommended_actions':a.get('recommended_actions')}
    return d
