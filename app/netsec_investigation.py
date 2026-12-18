"""Read only a bounded root-exported inventory. Never return extras to cloud providers."""
import datetime as dt
import ipaddress
import json
import os
from pathlib import Path
import re
from urllib.parse import urlsplit

PATH=Path(os.getenv('NETSEC_INVESTIGATION_EXPORT','/etc/netsec-investigation/latest.json'))
CAP=250000

def local_provider(base):
    try:
        p=urlsplit(base)
        if p.scheme not in ('http','https') or p.username or p.password:return False
        if p.hostname=='localhost':return True
        addr=ipaddress.ip_address(p.hostname)
        return addr.is_loopback or any(addr in ipaddress.ip_network(n) for n in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','fc00::/7') if addr.version==ipaddress.ip_network(n).version)
    except (ValueError,TypeError):return False

def snapshot(path=None):
    path=Path(path or PATH)
    try:
        if path.is_symlink() or path.stat().st_size>CAP:return {'state':'invalid'}
        data=json.loads(path.read_text())
        if data.get('schema')!=1:return {'state':'invalid'}
        age=(dt.datetime.now(dt.timezone.utc)-dt.datetime.fromisoformat(data['generated_at'])).total_seconds()
        if not -60<=age<=900:return {'state':'stale','generated_at':data.get('generated_at')}
        return {**data,'state':'ready'}
    except (OSError,ValueError,TypeError,KeyError,AttributeError):return {'state':'unavailable'}

def for_model(base,question='',path=None):
    if not local_provider(base):return {'state':'disabled','reason':'Extended host inventory is restricted to local AI providers.'}
    data=snapshot(path)
    if data.get('state')!='ready':return data
    words=set(re.findall(r'[a-z0-9_.-]{3,80}',str(question).lower()))-{'the','and','for','what','where','find','files','file','server','jimmy','show','with','that','this'}
    def matches(value):
        return sum(term in str(value).lower() for term in words)
    files=[{'node':'host','path':p} for p in data.get('host_files',[])[:180]]
    guests=[]
    for g in data.get('guests',[])[:24]:
        guests.append({k:g.get(k) for k in ('id','hostname','status','networks','root_storage','mounts','packages')})
        files.extend({'node':'CT '+str(g.get('id')),'path':p} for p in g.get('files',[])[:180])
    files.sort(key=lambda x:matches(x),reverse=True)
    excerpts=sorted(data.get('approved_excerpts',[])[:20],key=matches,reverse=True)
    result={'state':'ready','generated_at':data.get('generated_at'),'host':data.get('host'),
            'guests':guests,'host_packages':data.get('host_packages',[]),
            'storage_mounts':data.get('storage_mounts',[]),'nginx_routes':data.get('nginx_routes',[]),
            'matching_file_paths':[f for f in files if matches(f)>0][:24],
            'matching_units':sorted(data.get('host_units',[])[:100],key=matches,reverse=True)[:12],
            'approved_excerpts':[ex for ex in excerpts if matches(ex)>0][:2],
            'limits':data.get('limits')}
    # Bound even unusually large operator inventories; never slice invalid JSON.
    while len(json.dumps(result,ensure_ascii=False))>12000:
        for k in ('approved_excerpts','matching_file_paths','matching_units','nginx_routes','guests','storage_mounts','host_packages'):
            if result[k]:result[k].pop();break
        else:break
    return result
