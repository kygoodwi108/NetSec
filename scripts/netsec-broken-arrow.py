#!/usr/bin/env python3
"""Root-only, opt-in host containment. Model may propose one boolean, never commands."""
import argparse
import fcntl
import getpass
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
import time

ROOT=Path('/etc/netsec-broken-arrow')
CONF=ROOT/'config.json'
STATE=ROOT/'state.json'
EVIDENCE=ROOT/'verified-evidence.json'
TABLE='netsec_broken_arrow'
SOURCES={'endpoint_integrity','network_forensics'}
KINDS={'malicious_execution','verified_exfiltration','unauthorized_privileged_access'}
ID=re.compile(r'[a-zA-Z0-9_-]{1,64}')
N=16384

def load(path,limit=16384):
    try:
        with path.open('rb') as f:b=f.read(limit+1)
        if len(b)>limit:return {}
        d=json.loads(b)
        return d if isinstance(d,dict) else {}
    except (OSError,ValueError):return {}

def save(path,obj):
    fd,tmp=tempfile.mkstemp(dir=path.parent,prefix='.state-')
    try:
        with os.fdopen(fd,'w') as f:
            json.dump(obj,f,separators=(',',':'));f.flush();os.fsync(f.fileno())
        os.replace(tmp,path)
        fd=os.open(path.parent,os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)

def lan(value):
    net=ipaddress.ip_network(value,strict=True)
    if net.version!=4 or net.prefixlen<16 or net.prefixlen>30 or not any(net.subnet_of(ipaddress.ip_network(x)) for x in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')):
        raise ValueError('Use the exact private IPv4 LAN subnet (/16 to /30)')
    return str(net)

def derive(code,salt):
    return hashlib.scrypt(code.encode(),salt=bytes.fromhex(salt),n=N,r=8,p=1,dklen=32).hex()

def valid_request(r,now,cleared=0):
    return (r.get('schema')==1 and r.get('requested') is True and type(r.get('time')) is int
            and 0<=now-r['time']<=300 and r['time']>cleared
            and isinstance(r.get('cycle_id'),str) and bool(re.fullmatch(r'[a-f0-9]{32}',r['cycle_id'])))

def corroboration(e,now,cleared=0):
    # Root-managed, independently confirmed events only. The CT cannot write here.
    # Two independent sensors must attest the same incident, not duplicate alerts.
    if e.get('schema')!=1 or not isinstance(e.get('incident_id'),str) or not ID.fullmatch(e['incident_id']):return None
    if not isinstance(e.get('events'),list) or len(e['events'])>16:return None
    found={};event_ids=set()
    for row in e['events']:
        if not isinstance(row,dict):continue
        when=row.get('time');source=row.get('source');event_id=row.get('event_id')
        if (source not in SOURCES or row.get('kind') not in KINDS or row.get('verified') is not True
            or row.get('incident_id')!=e['incident_id'] or type(when) is not int or not 0<=now-when<=900 or when<=cleared
            or not isinstance(event_id,str) or not ID.fullmatch(event_id) or event_id in event_ids):continue
        event_ids.add(event_id);found[source]=row
    return e['incident_id'] if set(found)==SOURCES else None

def decision(mode,request,evidence,now,state):
    if state.get('active'):return 'latched',None
    if mode not in ('simulated','armed'):return 'disabled',None
    if not valid_request(request,now,state.get('cleared_at',0)):return 'no_current_request',None
    if request['cycle_id']==state.get('last_cycle'):return 'duplicate_request',None
    incident=corroboration(evidence,now,state.get('cleared_at',0))
    if incident and incident==state.get('last_cleared_incident'):incident=None
    if mode=='simulated':return ('would_activate' if incident else 'simulation_unverified'),incident
    return ('activate' if incident else 'denied_unverified'),incident

def rules(network,existing=()):
    network=lan(network)
    # Do not flush the ruleset, modify UFW, or change CrowdSec. Hooks are early
    # and unconditional; established WAN sessions are also dropped.
    prefix=''.join('delete table '+family+' '+TABLE+'\n' for family in ('inet','bridge') if family in existing)
    return prefix+f'''
table inet {TABLE} {{
 chain host_in {{ type filter hook input priority -310; policy drop;
  iifname "lo" accept
  ip saddr {network} ip daddr {network} accept
 }}
 chain host_out {{ type filter hook output priority -310; policy drop;
  oifname "lo" accept
  ip saddr {network} ip daddr {network} accept
 }}
 chain routed {{ type filter hook forward priority -310; policy drop;
  ip saddr {network} ip daddr {network} accept
 }}
}}
table bridge {TABLE} {{
 chain guests {{ type filter hook forward priority -310; policy drop;
  ether type arp accept
  ether type ip ip saddr {network} ip daddr {network} accept
 }}
}}
'''

def existing_tables():
    obj=json.loads(subprocess.check_output(['/usr/sbin/nft','-j','list','tables'],timeout=10))
    return {row['table']['family'] for row in obj.get('nftables',[]) if 'table' in row and row['table'].get('name')==TABLE and row['table'].get('family') in ('inet','bridge')}

def apply(conf):
    script=rules(conf['lan'],existing_tables())
    subprocess.run(['/usr/sbin/nft','-f','-'],input=script,text=True,check=True,timeout=15)
    if existing_tables()!={'inet','bridge'}:raise RuntimeError('Containment tables not present')

def remove():
    current=existing_tables()
    if current:
        script=''.join('delete table '+f+' '+TABLE+'\n' for f in sorted(current))
        subprocess.run(['/usr/sbin/nft','-f','-'],input=script,text=True,check=True,timeout=15)
    if existing_tables():raise RuntimeError('Containment tables still present')

def pct(conf,*args,**kwargs):
    return subprocess.run(['/usr/sbin/pct',*args],check=True,timeout=20,**kwargs)

def proposal(conf):
    try:
        x=pct(conf,'exec',str(conf['ctid']),'--','head','-c','2049','/var/lib/server-status/ai/broken-arrow-request.json',stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
        if len(x.stdout)>2048:return {}
        d=json.loads(x.stdout)
        return d if isinstance(d,dict) else {}
    except (OSError,ValueError,subprocess.SubprocessError):return {}

def export(conf,state):
    # Read-only CT status, never disclose recovery hash, code, detector data or config.
    out={k:state.get(k) for k in ('mode','active','rules_loaded','last_decision','last_request_time','activated_at','cleared_at')}
    out.update(schema=1,time=int(time.time()),coverage='configured IPv4 LAN only; IPv6 external blocked; bridge and routed hooks; end-to-end verification required')
    try:
        with tempfile.TemporaryDirectory(dir='/run',prefix='broken-arrow-') as td:
            path=Path(td)/'status.json';save(path,out)
            ct=str(conf['ctid']);dest='/etc/netsec-broken-arrow'
            pct(conf,'exec',ct,'--','install','-d','-o','root','-g','statusdash','-m','0750',dest)
            pct(conf,'push',ct,str(path),dest+'/.incoming','--perms','0600')
            pct(conf,'exec',ct,'--','install','-o','root','-g','statusdash','-m','0640',dest+'/.incoming',dest+'/.ready')
            pct(conf,'exec',ct,'--','mv','-f',dest+'/.ready',dest+'/status.json')
            pct(conf,'exec',ct,'--','rm','-f',dest+'/.incoming')
    except (OSError,subprocess.SubprocessError):print('BROKEN ARROW status export unavailable',flush=True)

def persist(s,action):
    save(STATE,s)
    print('BROKEN ARROW:',action,flush=True)

def latch(conf,s,incident=None):
    s.update(active=True,activated_at=int(time.time()),active_incident=incident,rules_loaded=False,last_decision='activation_pending')
    persist(s,'latched before applying rules')
    try:apply(conf)
    except Exception:
        s['last_decision']='enforcement_error';persist(s,'enforcement error');export(conf,s);raise
    s.update(rules_loaded=True,last_decision='active')
    persist(s,'containment tables loaded (end-to-end coverage not independently proved)')

def authenticate(conf,s):
    now=int(time.time())
    if now<s.get('retry_after',0):raise ValueError('Recovery temporarily rate limited')
    code=getpass.getpass('BROKEN ARROW recovery code: ')
    if len(code)>128 or not hmac.compare_digest(derive(code,conf['salt']),conf['hash']):
        failures=min(8,s.get('failures',0)+1)
        s.update(failures=failures,retry_after=now+min(900,2**failures*5))
        persist(s,'invalid recovery code')
        raise ValueError('Authorization failed')
    s.update(failures=0,retry_after=0)
    save(STATE,s)

def main():
    if os.geteuid()!=0:raise SystemExit('Root on the Proxmox host required')
    ap=argparse.ArgumentParser()
    ap.add_argument('action',choices=('init','arm','simulate','activate','restore','poll','boot','status'))
    ap.add_argument('--ctid',type=int);ap.add_argument('--lan');ap.add_argument('--verified-topology',action='store_true')
    args=ap.parse_args()
    ROOT.mkdir(mode=0o700,exist_ok=True)
    os.chmod(ROOT,0o700)
    with (ROOT/'lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        if args.action=='init':
            if CONF.exists() or STATE.exists():raise ValueError('Already initialized; existing latch and code preserved')
            if existing_tables():raise ValueError('Dedicated table names already exist; investigate before initialization')
            if not args.ctid or not 100<=args.ctid<=999999999:raise ValueError('Invalid CTID')
            network=lan(args.lan)
            code=getpass.getpass('Set a strong recovery code (at least 12 characters): ')
            if not 12<=len(code)<=128 or code!=getpass.getpass('Repeat code: '):raise ValueError('Code length or confirmation invalid')
            salt=secrets.token_hex(16)
            save(CONF,{'ctid':args.ctid,'lan':network,'salt':salt,'hash':derive(code,salt)})
            save(STATE,{'mode':'simulated','active':False,'rules_loaded':False,'last_decision':'initialized'})
            return
        conf=load(CONF);s=load(STATE)
        if not conf or not s:raise ValueError('Missing or corrupt configuration/latch; do not assume safe')
        lan(conf['lan'])
        if args.action=='status':print(json.dumps({k:v for k,v in s.items() if k not in ('failures','retry_after')},indent=2));return
        if args.action=='boot':
            if s.get('active'):
                apply(conf);s['rules_loaded']=True;persist(s,'boot reapplication')
            return
        if args.action in ('arm','simulate'):
            if s.get('active'):raise ValueError('Restore with recovery code first')
            if args.action=='arm' and not args.verified_topology:raise ValueError('Arm only after verifying topology and local recovery from a physical console')
            authenticate(conf,s)
            s['mode']='armed' if args.action=='arm' else 'simulated'
            persist(s,s['mode'])
        elif args.action=='activate':
            if not s.get('active'):
                authenticate(conf,s);latch(conf,s)
        elif args.action=='restore':
            if not s.get('active'):raise ValueError('No active latch')
            authenticate(conf,s)
            remove()
            s.update(active=False,rules_loaded=False,mode='simulated',cleared_at=int(time.time()),last_cleared_incident=s.get('active_incident'),active_incident=None,last_decision='restored_disarmed')
            persist(s,'operator restored; simulation mode')
        elif args.action=='poll':
            if s.get('active'):
                # Atomically reassert the entire dedicated ruleset, not only table names.
                # No auto clear. A failed reapplication is never reported as confirmed.
                s['rules_loaded']=False;save(STATE,s)
                try:apply(conf)
                except Exception:
                    s['last_decision']='enforcement_error';save(STATE,s);export(conf,s);raise
                s['rules_loaded']=True;s['last_decision']='active';save(STATE,s)
            else:
                req=proposal(conf);out,incident=decision(s.get('mode'),req,load(EVIDENCE),int(time.time()),s)
                if out in ('activate','would_activate','simulation_unverified','denied_unverified'):
                    s.update(last_cycle=req['cycle_id'],last_request_time=req['time'],last_decision=out)
                    persist(s,out)
                    if out=='activate':latch(conf,s,incident)
        export(conf,s)

if __name__=='__main__':
    try:main()
    except Exception as exc:raise SystemExit('BROKEN ARROW failed: '+type(exc).__name__+' '+str(exc)[:200])
