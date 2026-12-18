#!/usr/bin/env python3
"""Authenticated, bounded per-source request explorer.

Only returns sanitized fields from the existing NetSec log reader. It never
exposes URI queries, HTTP headers, request bodies or credentials. A missing
log is reported as missing coverage rather than silently invented history.
"""
import datetime as dt
import ipaddress
import os
from collections import Counter, OrderedDict
import threading
import time
import heapq

MAX_SCAN=300000
MAX_RESULTS=20000
PAGE_SIZE=100
WINDOWS={'1h':1,'24h':24,'7d':168,'14d':336}

def explore(files,lines,parse,ip,window='24h',offset=0,limit=100,status='all',search='',*,_full=False):
    try:
        ip=str(ipaddress.ip_address(ip))
    except (ValueError,TypeError):
        raise ValueError('Invalid single source IP') from None
    if window not in WINDOWS:raise ValueError('Invalid investigation window')
    if status not in ('all','2xx','3xx','4xx','5xx'):raise ValueError('Invalid HTTP status filter')
    if not isinstance(search,str) or len(search)>100:raise ValueError('Invalid path filter')
    try:
        offset=int(offset);limit=int(limit)
    except (TypeError,ValueError):raise ValueError('Invalid pagination') from None
    if offset<0 or offset>MAX_RESULTS or not 1<=limit<=PAGE_SIZE:
        raise ValueError('Pagination out of range')
    now=dt.datetime.now(dt.timezone.utc)
    cutoff=now-dt.timedelta(hours=WINDOWS[window])
    scan=0;matched=0;records=[];errors=[];readable=0;truncated=False
    codes=Counter();hours=Counter();paths=Counter();byte_total=0;probes=0;seq=0
    for filename in files():
        try:
            if not os.path.isfile(filename):continue
            readable+=1
            for raw in lines(filename):
                scan+=1
                if scan>MAX_SCAN:
                    truncated=True;break
                row=parse(raw)
                if not row:continue
                if row.get('ip')!=ip:
                    try:
                        if ':' not in ip or str(ipaddress.ip_address(row.get('ip')))!=ip:continue
                    except (ValueError,TypeError):continue
                when=row.get('when')
                if when is None or not cutoff<=when<=now+dt.timedelta(minutes=3):continue
                code=int(row.get('status',0))
                path=str(row.get('path') or '/').split('?',1)[0].split('#',1)[0][:190]
                codes[str(code//100)+'xx']+=1;hours[when.strftime('%Y-%m-%dT%H:00Z')]+=1;paths[path]+=1
                byte_total+=int(row.get('bytes') or 0);probes+=bool(row.get('probe_like'))
                if status!='all' and code//100!=int(status[0]):continue
                if search and search.lower() not in path.lower():continue
                matched+=1
                seq+=1
                entry=(when.isoformat(),seq,{'at':when.isoformat(),'method':str(row.get('method') or '')[:10],
                        'path':path,'status':code,'bytes':int(row.get('bytes') or 0),
                        'probe_like':bool(row.get('probe_like'))})
                if len(records)<MAX_RESULTS:heapq.heappush(records,entry)
                else:
                    truncated=True
                    if entry[:2]>records[0][:2]:heapq.heapreplace(records,entry)
            if scan>MAX_SCAN:break
        except (OSError,EOFError,UnicodeError,ValueError) as ex:
            errors.append(os.path.basename(filename)+': '+type(ex).__name__)
    records=[r[2] for r in sorted(records,reverse=True)]
    page=records if _full else records[offset:offset+limit]
    return {'ok':True,'ip':ip,'window':window,'status':status,'search':search,
            'offset':offset,'limit':limit,'matching_records':matched,
            'summary':{'requests':sum(codes.values()),'status_classes':dict(codes),'bytes':byte_total,'probe_like':probes,'hours':[{ 'hour':h,'count':n} for h,n in sorted(hours.items())],'top_paths':[{'path':p,'count':n} for p,n in paths.most_common(10)]},
            'records':page,'next_offset':offset+limit if offset+limit<len(records) else None,
            'coverage':{'log_files_readable':readable,'records_scanned':min(scan,MAX_SCAN),
                        'complete':bool(readable) and not truncated and not errors,
                        'truncated':truncated,'warnings':errors[:8],
                        'note':'Bounded retained Nginx log sample, not packet capture or complete retention. Queries and headers excluded.'}}


_CACHE=OrderedDict()
_LOCK=threading.Lock()
_TTL=40

def cached_explore(files,lines,parse,ip,window='24h',offset=0,limit=100,status='all',search=''):
    ip=str(ipaddress.ip_address(ip))
    offset=int(offset);limit=int(limit)
    if window not in WINDOWS or status not in ('all','2xx','3xx','4xx','5xx') or not isinstance(search,str) or len(search)>100 or offset<0 or offset>MAX_RESULTS or not 1<=limit<=PAGE_SIZE:
        raise ValueError('Invalid source explorer query')
    key=(ip,window,status,search)
    with _LOCK:
        hit=_CACHE.get(key)
        if hit and time.monotonic()-hit[0]<_TTL:data=hit[1];_CACHE.move_to_end(key)
        else:data=None
    if data is None:
        data=explore(files,lines,parse,ip,window,status=status,search=search,_full=True)
        with _LOCK:
            _CACHE[key]=(time.monotonic(),data);_CACHE.move_to_end(key)
            while len(_CACHE)>4:_CACHE.popitem(last=False)
    stored=data['records'];page=stored[offset:offset+limit]
    return {**data,'records':page,'offset':offset,'limit':limit,'next_offset':offset+limit if offset+limit<len(stored) else None}
