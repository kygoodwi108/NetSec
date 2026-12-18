"""Deterministic synchronization health, independent of AI and traffic volume."""
import datetime as dt
import json
from pathlib import Path

UTC=dt.timezone.utc
PATH=Path('/var/lib/server-status/enforcement-health.json')
MAX_AGE=100
LATE=120
LOST=300
GAP=100

def stamp(v):
    try:
        t=dt.datetime.fromisoformat(str(v).replace('Z','+00:00'))
        return t.astimezone(UTC) if t.tzinfo else None
    except (ValueError,TypeError):return None

def evaluate(core,relay,bouncers,now=None):
    now=now or dt.datetime.now(UTC)
    def result(level,reason,last=None):
        return {'level':level,'reason':reason,'observed_at':now.isoformat(),
                'last_pull':last.isoformat() if last else None,
                'pull_age_seconds':max(0,int((now-last).total_seconds())) if last else None,
                'core':core,'relay':relay,'bouncers':bouncers if isinstance(bouncers,list) else [],
                'limitation':'Synchronization only; blocking effectiveness requires a controlled HTTP test.'}
    # Never allow an unrelated fresh bouncer to mask a stale Nginx bouncer.
    nginx=[b for b in bouncers or [] if isinstance(b,dict) and b.get('web_bouncer')] if isinstance(bouncers,list) else []
    expected=nginx or (bouncers if isinstance(bouncers,list) and len(bouncers)==1 and relay.get('load')=='loaded' else [])
    times=[stamp(b.get('last_pull')) for b in expected if b.get('valid')]
    times=[t for t in times if t and t<=now+dt.timedelta(seconds=30)]
    last=min(times) if times else None
    if core.get('load')=='loaded' and core.get('active') in ('failed','inactive','deactivating'):
        return result('red','CrowdSec engine is not running',last)
    if relay.get('load')=='loaded' and relay.get('active') in ('failed','inactive','deactivating'):
        return result('red','Configured LAPI relay is not running',last)
    if core.get('active')!='active':return result('unknown','CrowdSec service state unavailable',last)
    if relay.get('load') not in ('loaded','not-found'):return result('unknown','Relay service state unavailable',last)
    if relay.get('load')=='loaded' and relay.get('active')!='active':return result('amber','LAPI relay is transitioning',last)
    if bouncers is None:return result('unknown','Bouncer API query unavailable',last)
    if not bouncers:return result('red','No registered remediation component',last)
    if not expected:return result('unknown','No identifiable Nginx remediation component',last)
    if any(not b.get('valid') for b in expected):return result('red','Nginx bouncer registration invalid',last)
    if len(times)!=len(expected):return result('unknown','Nginx bouncer pull time unavailable',last)
    age=(now-last).total_seconds()
    if age>LOST:return result('red','Nginx decision synchronization overdue by more than 5 minutes',last)
    if age>LATE:return result('amber','Nginx decision synchronization overdue',last)
    return result('green','Nginx decision synchronization current',last)

def advance(previous,current):
    """Persist observed state transitions; never impute downtime across missing samples."""
    previous=previous if isinstance(previous,dict) else {}
    history=list(previous.get('history') or [])[-199:]
    old=previous.get('current') or {}
    now=stamp(current['observed_at']);before=stamp(old.get('observed_at'))
    gap=max(0,(now-before).total_seconds()) if before else 0
    contiguous=bool(before and 0<gap<=GAP)
    confirmed=float(previous.get('confirmed_red_seconds') or 0)
    if contiguous and old.get('level')==current['level']=='red':confirmed+=gap
    level=current['level']
    old_level=old.get('level')
    if old_level!=level or not contiguous:
        event={'at':current['observed_at'],'level':level,'previous':old_level if contiguous else 'unknown',
               'reason':current['reason'],'kind':'recovered' if contiguous and old_level in ('red','amber') and level=='green' else 'state'}
        history.append(event)
    since=old.get('since') if contiguous and old_level==level else current['observed_at']
    return {'schema':1,'current':{**current,'since':since},'history':history[-200:],
            'confirmed_red_seconds':round(confirmed,1),'monitor_since':previous.get('monitor_since') or current['observed_at']}

def read(path=None,now=None):
    now=now or dt.datetime.now(UTC)
    try:
        p=Path(path or PATH)
        if p.stat().st_size>150000:raise ValueError('oversized')
        d=json.loads(p.read_text())
        if d.get('schema')!=1:raise ValueError('schema')
        c=d['current'];t=stamp(c.get('observed_at'))
        if not t or not -30<=(now-t).total_seconds()<=MAX_AGE:
            return {**d,'current':{'level':'unknown','reason':'Enforcement monitor is stale','observed_at':c.get('observed_at'),'last_pull':c.get('last_pull')}}
        return d
    except (OSError,ValueError,TypeError,KeyError,AttributeError):
        return {'schema':1,'current':{'level':'unknown','reason':'Enforcement monitor unavailable'},'history':[],'confirmed_red_seconds':None}

def public(path=None,now=None):
    d=read(path,now)
    c=d['current']
    return {'current':{k:c.get(k) for k in ('level','reason','observed_at','since','last_pull','pull_age_seconds','limitation')},
            'history':(d.get('history') or [])[-12:],'confirmed_red_seconds':d.get('confirmed_red_seconds'),
            'monitor_since':d.get('monitor_since')}
