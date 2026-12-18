#!/usr/bin/env python3
"""Opt-in host-side inventory. Fixed read-only commands; no model-supplied path or command."""
import datetime as dt
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys
import tempfile

CAP=250_000
DENY=re.compile(r'(?:^|[/._-])(?:private|htpasswd|env|secrets?|credentials?|passwords?|tokens?|shadow|auth|keys?|recovery|broken-arrow|ssh|ssl|pki|\.env)(?:$|[/._-])|\.(?:key|pem|p12|pfx|db|sqlite3?|crt)$',re.I)
SAFE_PATH=re.compile(r'^/(?:etc|opt|var/log)/[A-Za-z0-9_./@+ -]{1,180}$')
PACKAGE=('nginx*','libnginx-mod*','crowdsec*','pve-manager','proxmox-ve','mergerfs','ollama','open-webui')
APPROVED=Path('/etc/netsec-investigation-approved')

def command(*args, timeout=8):
    try:
        p=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=timeout,check=False)
        return p.stdout[:CAP].decode('utf-8','replace') if p.returncode in (0,1) else ''
    except (OSError,subprocess.SubprocessError):return ''

def paths(raw):
    return sorted({x for x in raw.splitlines() if SAFE_PATH.fullmatch(x) and not DENY.search(x) and '..' not in Path(x).parts})[:180]

def packages(prefix=()):
    out=[]
    for line in command(*prefix,'dpkg-query','-W','-f=${Package}\t${Version}\n',*PACKAGE).splitlines():
        f=line.split('\t')
        if len(f)==2 and re.fullmatch(r'[a-z0-9.+:-]{1,80}',f[0]) and re.fullmatch(r'[a-zA-Z0-9.+:~_-]{1,100}',f[1]):out.append(dict(name=f[0],version=f[1]))
    return out[:60]

def catalog(prefix=()):
    return [p for root in ('/etc','/opt','/var/log') for p in paths(command(*prefix,'find',root,'-xdev','-maxdepth','3','-type','f','-print',timeout=8))[:60]]

def units(prefix=()):
    raw=command(*prefix,'systemctl','list-units','--type=service','--all','--no-legend','--plain','--no-pager')
    out=[]
    for line in raw.splitlines():
        f=line.split()
        if len(f)>=4 and re.fullmatch(r'[a-zA-Z0-9_.@:-]+\.service',f[0]):
            out.append(dict(unit=f[0],load=f[1],active=f[2],sub=f[3]))
    out.sort(key=lambda x:(not any(k in x['unit'] for k in ('crowdsec','nginx','netsec','ollama','open-webui')),x['active']!='failed',x['unit']))
    out=out[:70 if not prefix else 24]
    if not out:return out
    props='Id,Type,Result,ExecMainStatus,RemainAfterExit,After,Requires,PartOf'
    details=command(*prefix,'systemctl','show','--no-pager','--property='+props,*[x['unit'] for x in out])
    by_name={x['unit']:x for x in out}
    for block in details.split('\n\n'):
        fields=dict(line.split('=',1) for line in block.splitlines() if '=' in line)
        unit=by_name.get(fields.get('Id'))
        if unit is None:continue
        for k in ('Type','Result','ExecMainStatus','RemainAfterExit'):
            if re.fullmatch(r'[A-Za-z0-9_-]{1,40}',fields.get(k,'')):unit[k]=fields[k]
        for k in ('After','Requires','PartOf'):
            unit[k]=[v for v in fields.get(k,'').split() if re.fullmatch(r'[A-Za-z0-9_.@:-]{1,100}',v)][:10]
    return out

def config_for(ctid):
    raw=command('/usr/sbin/pct','config',str(ctid))
    out={'id':ctid,'networks':[],'mounts':[]}
    for line in raw.splitlines():
        key,sep,value=line.partition(': ')
        if not sep:continue
        if key=='hostname' and re.fullmatch(r'[A-Za-z0-9_.-]{1,100}',value):out['hostname']=value
        if key=='rootfs' and re.fullmatch(r'[A-Za-z0-9_.:/-]+',value.split(',')[0]):out['root_storage']=value.split(',')[0]
        if re.fullmatch(r'net\d+',key):
            row={}
            for part in value.split(','):
                k,_,v=part.partition('=')
                if k in ('ip','ip6'):
                    try:row[k]=str(ipaddress.ip_interface(v))
                    except ValueError:
                        if v in ('dhcp','auto','manual'):row[k]=v
                if k=='bridge' and re.fullmatch(r'[A-Za-z0-9_.-]+',v):row[k]=v
            out['networks'].append(row)
        if re.fullmatch(r'mp\d+',key):
            source=value.split(',')[0]
            if re.fullmatch(r'[A-Za-z0-9_./:-]{1,150}',source) and not DENY.search(source):
                target=next((part[3:] for part in value.split(',') if part.startswith('mp=')),None)
                if target and re.fullmatch(r'/[A-Za-z0-9_./-]{1,150}',target) and not DENY.search(target):out['mounts'].append({'source':source,'target':target})
    return out

def fstab():
    rows=[]
    try:
        for line in Path('/etc/fstab').read_text()[:30000].splitlines():
            f=line.split()
            if len(f)>=3 and not f[0].startswith('#') and re.fullmatch(r'(?:UUID=[A-Fa-f0-9-]+|/dev/[A-Za-z0-9_./-]+)',f[0]) and re.fullmatch(r'/[A-Za-z0-9_./-]*',f[1]) and not DENY.search(f[1]):
                rows.append({'source':f[0],'target':f[1],'type':f[2]})
    except OSError:pass
    return rows[:40]

def nginx_routes():
    """Do not read arbitrary config or return raw contents; extract only host and IP/port."""
    rows=[]
    root=Path('/etc/nginx')
    for folder in ('sites-enabled','conf.d'):
        for path in sorted((root/folder).glob('*'))[:80]:
            try:
                real=path.resolve(strict=True)
                if not real.is_relative_to(root) or DENY.search(str(real)) or not real.is_file() or real.stat().st_size>100000:continue
                raw=real.read_text(errors='replace')
                servers=re.findall(r'^\s*server_name\s+([A-Za-z0-9_. -]+);',raw,re.M)[:8]
                endpoints=re.findall(r'^\s*proxy_pass\s+https?://([A-Za-z0-9_.-]+(?::\d{1,5})?)(?:/[A-Za-z0-9_./-]*)?\s*;',raw,re.M)[:12]
                if endpoints:rows.append({'config':str(path),'server_names':servers,'upstreams':endpoints})
            except OSError:continue
    return rows[:50]

def approved():
    """Only explicit, root-reviewed, already sanitized text excerpts in a root-only directory."""
    out=[]
    try:
        if APPROVED.stat().st_uid!=0 or APPROVED.stat().st_mode&0o077:return []
        for p in sorted(APPROVED.glob('*.txt'))[:20]:
            if p.is_symlink() or DENY.search(p.name):continue
            st=p.stat()
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode&0o077 or st.st_size>12000:continue
            raw=p.read_text(errors='replace')
            # Reject rather than attempt broad credential redaction.
            if re.search(r'(?i)(?:-----BEGIN .*PRIVATE KEY|(?:password|secret|token|api[_-]?key|authorization|recovery[_-]?code)\s*[:=]|\bBearer\s+[A-Za-z0-9_-]+|https?://[^/\s]+:[^/\s]+@)',raw):continue
            out.append({'name':p.name,'text':raw[:4000]})
    except OSError:pass
    return out

def nginx_modules():
    # Filenames and build module flags only; never nginx -T or arbitrary config content.
    enabled=[p.name for p in sorted(Path('/etc/nginx/modules-enabled').glob('*.conf'))[:60]
             if re.fullmatch(r'[A-Za-z0-9_.-]{1,100}',p.name)]
    try:
        r=subprocess.run(['nginx','-V'],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=5,check=False)
        flags=sorted(set(re.findall(r'--with-[a-z0-9_]+module(?:=dynamic)?',r.stdout[:24000].decode('utf8','replace'))))[:70]
    except (OSError,subprocess.SubprocessError):return {'state':'unavailable','enabled_files':enabled}
    return {'state':'build_observed','build_module_flags':flags,'enabled_files':enabled,'limitation':'Build/module inventory does not establish feature use or vendor patch applicability.'}

def collect():
    guests=[]
    for line in command('/usr/sbin/pct','list').splitlines():
        f=line.split()
        if not f or not re.fullmatch(r'[1-9]\d{2,8}',f[0]):continue
        ctid=f[0];item=config_for(ctid)
        item['status']=f[1] if len(f)>1 else 'unknown'
        if item['status']=='running':
            prefix=('/usr/sbin/pct','exec',ctid,'--')
            item['files']=catalog(prefix)
            item['packages']=packages(prefix)
            item['units']=units(prefix)
            # No guest shell, no arbitrary content selected by model.
        guests.append(item)
        if len(guests)>=24:break
    return {'schema':1,'generated_at':dt.datetime.now(dt.timezone.utc).isoformat(),
            'host':socket.gethostname()[:80],'host_packages':packages(),'host_units':units(),'nginx_modules':nginx_modules(),
            'storage_mounts':fstab(),'nginx_routes':nginx_routes(),'host_files':catalog(),
            'guests':guests,'approved_excerpts':approved(),
            'limits':'Fixed host and running-LXC inventory; file names only except structured allowlisted configuration and manually sanitized excerpts. No arbitrary file access, VM guest filesystem, secret or recovery data.'}

def main():
    if os.geteuid()!=0 or len(sys.argv)!=2 or not re.fullmatch(r'[1-9]\d{2,8}',sys.argv[1]):raise SystemExit('Usage: root collector CTID')
    ctid=sys.argv[1];data=collect()
    raw=json.dumps(data,ensure_ascii=False,separators=(',',':')).encode()
    # Prefer service and topology evidence over path breadth; report any coverage reduction.
    while len(raw)>CAP:
        lists=[data['host_files']]+[g.get('files',[]) for g in data['guests']]
        largest=max(lists,key=len)
        if not largest:raise SystemExit('Inventory exceeds bounded export')
        del largest[-min(20,len(largest)):]
        data['coverage_note']='Path catalogue reduced to fit export budget.'
        raw=json.dumps(data,ensure_ascii=False,separators=(',',':')).encode()
    def pct(*args):subprocess.run(['/usr/sbin/pct',*args],check=True,timeout=45)
    dest='/etc/netsec-investigation'
    with tempfile.TemporaryDirectory(prefix='netsec-inventory-',dir='/run') as temp:
        p=Path(temp)/'inventory.json';p.write_bytes(raw);p.chmod(0o600)
        pct('exec',ctid,'--','install','-d','-o','root','-g','statusdash','-m','0750',dest)
        pct('push',ctid,str(p),dest+'/.incoming.json','--perms','0600')
        pct('exec',ctid,'--','install','-o','root','-g','statusdash','-m','0640',dest+'/.incoming.json',dest+'/.ready.json')
        pct('exec',ctid,'--','mv','-f',dest+'/.ready.json',dest+'/latest.json')
        pct('exec',ctid,'--','rm','-f',dest+'/.incoming.json')
    print(f'Exported host inventory: {len(data["guests"])} guests; {len(raw)} bytes; no unapproved file contents')

if __name__=='__main__':main()
