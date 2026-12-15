"""Read-only status; no recovery code or firewall writes in the application."""
import json
import time
from pathlib import Path
PATH=Path('/etc/netsec-broken-arrow/status.json')

def status():
    try:
        with PATH.open('rb') as f:raw=f.read(8193)
        if len(raw)>8192:raise ValueError('oversize')
        d=json.loads(raw)
        if d.get('schema')!=1 or d.get('mode') not in ('simulated','armed') or type(d.get('active')) is not bool or type(d.get('time')) is not int:raise ValueError('schema')
        stale=not 0<=int(time.time())-d['time']<=180
        return {**{k:d.get(k) for k in ('mode','active','rules_loaded','last_decision','last_request_time','activated_at','cleared_at','time','coverage')},'state':'stale' if stale else 'ready'}
    except (OSError,ValueError,TypeError,AttributeError):
        return {'state':'not_configured_or_unavailable','mode':'unknown','active':None,'rules_loaded':None}
