"""Read-only status; no recovery code or firewall writes in the application."""
import json
import re
import time
from pathlib import Path

PATH=Path('/etc/netsec-broken-arrow/status.json')
REQUEST=Path('/var/lib/server-status/ai/broken-arrow-request.json')
REQUEST_MAX_AGE=300  # Same freshness limit as the independent host controller.
HOST_MAX_AGE=180

def _read(path,limit):
    with Path(path).open('rb') as f:raw=f.read(limit+1)
    if len(raw)>limit:raise ValueError('oversize')
    d=json.loads(raw)
    if not isinstance(d,dict):raise ValueError('schema')
    return d

def request_status(path,now):
    """Guest advisory only. Never interpret it as a host decision or latch."""
    try:
        d=_read(path,2048)
        if (d.get('schema')!=1 or type(d.get('requested')) is not bool
                or type(d.get('time')) is not int or not isinstance(d.get('cycle_id'),str)
                or not re.fullmatch('[a-f0-9]{32}',d['cycle_id'])):
            raise ValueError('schema')
        age=now-d['time']
        state='unknown' if age<0 else 'expired' if age>REQUEST_MAX_AGE else 'requested' if d['requested'] else 'none'
        return {'state':state,'time':d['time']}
    except (OSError,ValueError,TypeError,AttributeError):
        return {'state':'unknown','time':None}

def status(path=None,request_path=None,now=None):
    now=int(time.time()) if now is None else now
    advisory=request_status(request_path or REQUEST,now)
    try:
        d=_read(path or PATH,8192)
        if (d.get('schema')!=1 or d.get('mode') not in ('simulated','armed')
                or type(d.get('active')) is not bool or type(d.get('time')) is not int):raise ValueError('schema')
        stale=not 0<=now-d['time']<=HOST_MAX_AGE
        out={k:d.get(k) for k in ('mode','active','rules_loaded','last_decision','last_request_time','activated_at','cleared_at','time','coverage')}
        # A missing rule-verification field must not erase a known latch.
        if type(out['rules_loaded']) is not bool:out['rules_loaded']=None
        out.update(state='stale' if stale else 'ready',current_request=advisory)
        at=out['last_request_time']
        out['last_request_age_seconds']=now-at if type(at) is int and 0<=now-at else None
        return out
    except (OSError,ValueError,TypeError,AttributeError):
        return {'state':'not_configured_or_unavailable','mode':'unknown','active':None,'rules_loaded':None,'current_request':advisory}
