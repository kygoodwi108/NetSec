"""Authenticated read-only infrastructure health. Distinct from security severity."""
import json
from pathlib import Path
import time

PATH=Path('/etc/netsec-health/latest.json')
AI_PATH=Path('/var/lib/server-status/ai/health-latest.json')
RUNTIME_PATH=Path('/var/lib/server-status/health-runtime.json')
MAX_BYTES=1024*1024
SEVERE={'kernel_fault','machine_check','gpu_fault','storage_fault','lockup'}

# Linux kernel taint bitmask (docs.kernel.org/admin-guide/tainted-kernels.html).
# Module provenance flags by themselves are not kernel faults.
TAINT_FLAGS={
    0:('P','Proprietary module'),1:('F','Forced module load'),
    2:('S','Unsupported hardware/configuration'),3:('R','Forced module unload'),
    4:('M','Machine-check exception'),5:('B','Bad page or unexpected page flags'),
    6:('U','Userspace-requested taint'),7:('D','Kernel oops or bug'),
    8:('A','ACPI override'),9:('W','Kernel warning'),
    10:('C','Staging driver'),11:('I','Firmware workaround'),
    12:('O','Out-of-tree module'),13:('E','Unsigned module'),
    14:('L','Soft lockup'),15:('K','Live patch'),
    16:('X','Distribution-defined taint'),17:('T','Structure randomization'),
    18:('N','In-kernel test run'),19:('J','Mutating kernel debug operation')
}
PROVENANCE_MASK=(1<<0)|(1<<12)|(1<<13)
FAULT_MASK=(1<<4)|(1<<5)|(1<<7)|(1<<9)|(1<<14)
REVIEW_MASK=(1<<1)|(1<<2)|(1<<3)|(1<<16)|(1<<19)
COUNTERS={'unsafe_shutdowns':'Unsafe shutdowns','num_err_log_entries':'NVMe error-log entries',
          'media_errors':'NVMe media/data-integrity errors','ata_199':'ATA CRC errors','ata_5':'ATA reallocated sectors'}

def decode_taint(value):
    if type(value) is not int or not 0<=value<2**64:
        return {'state':'unavailable','value':None,'flags':[],'meaning':'Kernel taint unavailable.'}
    flags=[{'flag':flag,'meaning':meaning} for bit,(flag,meaning) in TAINT_FLAGS.items() if value&(1<<bit)]
    unknown=value&~sum(1<<bit for bit in TAINT_FLAGS)
    if not value:state='clear';meaning='No taint flags reported.'
    elif value&FAULT_MASK:state='fault_flags';meaning='Kernel fault/warning flags present; investigate current boot.'
    elif value&~PROVENANCE_MASK==0:state='module_provenance';meaning='Module provenance flags only; no force-load, fault or warning flags. Module identity and trust require separate verification.'
    elif unknown or value&REVIEW_MASK:state='review';meaning='Configuration, lifecycle or unknown taint flags require interpretation; not proof of compromise.'
    else:state='context';meaning='Taint flags describe kernel context, not proof of failure or compromise.'
    return {'state':state,'value':value,'flags':flags,'unknown_bits':unknown,'meaning':meaning}

def count(value):
    return int(value) if type(value) in (int,float) and 0<=value<1e15 and int(value)==value else None

def disk_counters(disk,sample_time,current):
    """Expose lifetime totals distinctly from bounded same-drive changes."""
    totals={k:count(disk.get(k)) for k in COUNTERS if count(disk.get(k)) is not None}
    cmp=disk.get('counter_comparison')
    out={'lifetime_totals':totals,'comparison_state':'unavailable' if totals else 'not_reported',
         'interval_start':None,'interval_end':sample_time,'observed_increases':{},
         'unchanged':[],'reset_or_unavailable':[]}
    if not totals:return out
    if not current:out['comparison_state']='stale';return out
    if not isinstance(cmp,dict) or cmp.get('sample_time')!=sample_time:return out
    state=cmp.get('state')
    if state in ('baseline','identity_unavailable','gap'):
        out['comparison_state']=state
        return out
    at=cmp.get('previous_sample_time')
    if state!='compared' or type(at) is not int or type(sample_time) is not int or not 0<sample_time-at<=1800:return out
    deltas=cmp.get('deltas')
    if not isinstance(deltas,dict):return out
    for k in totals:
        delta=count(deltas.get(k))
        if delta is None or delta>totals[k]:out['reset_or_unavailable'].append(k)
        elif delta:out['observed_increases'][k]=delta
        else:out['unchanged'].append(k)
    if out['observed_increases'] or out['unchanged']:
        out.update(comparison_state='compared',interval_start=at)
    else:out['comparison_state']='baseline'
    return out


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
    taint=decode_taint(fast.get('taint'))
    disk_samples=[{'device':x.get('device'),**disk_counters(x,slow.get('time'),current and slow_current)}
                  for x in slow.get('disks') or [] if isinstance(x,dict)]
    if current:
        transport=[x for x in events if x.get('kind')=='sata_transport' and x.get('boot')==boot and 0<=now-x['time']<=72*3600]
        if transport:
            ports=sorted({x.get('device') for x in transport if isinstance(x.get('device'),str)})
            mapped=[str(x.get('device'))+' ('+str(x.get('ata_port'))+')' for x in slow.get('disks') or [] if x.get('ata_port') in ports]
            finding('amber','sata_transport','SATA command failures or link resets on current boot: '+', '.join(mapped or ports or ['unmapped port'])+'. Check drive, cable, power and backup task outcome; disk failure not established.')
        mount=[x for x in events if x.get('kind')=='filesystem_mount_warning' and x.get('boot')==boot and 0<=now-x['time']<=72*3600]
        if mount:finding('amber','filesystem_mount_warning','EXT4 multi-mount protection warnings observed on current boot. Review storage and shutdown history; warning alone is not corruption.')
        if active or taint['state']=='fault_flags':
            finding('red','kernel_current','Kernel fault, warning taint or severe event on current boot. Preserve evidence and investigate; cause not proven.')
        elif recent:
            finding('amber','kernel_observation','Severe event in the last 72 hours; reboot does not establish resolution. Monitor recurrence.')
        if taint['state']=='review':
            finding('amber','kernel_taint_review','Kernel taint includes flags requiring interpretation. Review decoded flags and current journal; not proof of compromise.')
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
                finding('amber','disk_media','Drive '+str(disk.get('device'))+' has recorded media/pending/uncorrectable errors; cumulative counts alone do not establish timing. Compare verified trends.')
        for sample in disk_samples:
            if sample['observed_increases']:
                changes=', '.join(COUNTERS[k]+' +'+str(n) for k,n in sample['observed_increases'].items())
                finding('amber','disk_counter_increase','Drive '+str(sample['device'])+': '+changes+' between two comparable samples. Investigate; counter change alone is not drive failure.')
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
            'findings':findings[:60],'kernel_taint':taint,'disk_counters':disk_samples,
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
    # For legacy exporters too, label cumulative counts and lack of trend.
    samples=d.get('disk_counters')
    if not isinstance(samples,list):samples=[{'device':x.get('device'),**disk_counters(x,s.get('time'),False)} for x in s.get('disks') or []]
    disks=[{k:v for k,v in x.items() if k not in COUNTERS and k not in ('counter_comparison','_identity')} for x in (s.get('disks') or [])[:10]]
    return {'window':d.get('window','24h'),'state':d.get('state'),'severity':d.get('severity'),'generated_at':d.get('generated_at'),'netsec_runtime':runtime,
            'coverage':d.get('coverage',{}),'findings':d.get('findings',[])[:12],
            'memory':f.get('memory'),'taint':f.get('taint'),'kernel_taint':d.get('kernel_taint') or decode_taint(f.get('taint')),'disk_counters':samples[:10],'load':f.get('load'),'cpu_pct':f.get('cpu_pct'),'cpu':hw.get('cpu_model'),
            'kernel':hw.get('kernel'),'dimms':[{k:x.get(k) for k in ('gb','rank','mt_s','voltage','part')} for x in (hw.get('dimms') or [])[:16]],
            'gpu':(f.get('gpu') or [])[:8],'thermals':(f.get('thermals') or [])[:12],
            'guests':[{k:x.get(k) for k in ('id','type','status','lock','onboot','cpu_pct','mem','maxmem')} for x in (f.get('guests') or [])[:30]],
            'disks':disks,'thin_pools':[x for x in (s.get('lvm') or []) if (x.get('attr') or '').startswith('t')][:8],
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
                      'summary':a.get('summary'),'severity':a.get('severity'),'model_severity':a.get('model_severity'),'severity_basis':a.get('severity_basis'),'observations':a.get('observations'),'recommended_actions':a.get('recommended_actions')}
    return d
