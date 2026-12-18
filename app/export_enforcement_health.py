#!/usr/bin/env python3
"""Root-run, bounded independent collector; no model-driven commands or secrets."""
import datetime as dt
import grp
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import netsec_enforcement_health as EH
import export_enforcement as EX

def unit(name):
    properties={'Id':'unit','LoadState':'load','ActiveState':'active','SubState':'sub','Type':'type',
                'Result':'result','ExecMainStatus':'exit_status','RemainAfterExit':'remain_after_exit',
                'Restart':'restart','After':'after','Requires':'requires','PartOf':'part_of','Wants':'wants'}
    try:
        p=subprocess.run(['systemctl','show',name,*['--property='+k for k in properties]],
                           stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=4,check=False)
        out={}
        for line in p.stdout[:16000].decode(errors='replace').splitlines():
            k,sep,v=line.partition('=')
            if sep and k in properties:out[properties[k]]=v[:600]
        return out
    except (OSError,subprocess.SubprocessError):return {'unit':name,'load':'unknown'}

def bouncers():
    try:
        rows=EX.call('bouncers')
        out=[]
        for row in rows[:30]:
            if not isinstance(row,dict):continue
            name=EX.safe(EX.first(row,'name','Name'),80)
            typ=EX.safe(EX.first(row,'type','Type'),60)
            valid=(str(row['revoked']).lower() in ('false','0','no') if 'revoked' in row else str(EX.first(row,'valid','Valid') or '').lower() in ('true','yes','✓','✔','✔️','1'))
            out.append({'name':name,'valid':valid,'last_pull':EX.safe(EX.first(row,'last_pull','last_api_pull','LastPull','last_pull_at','last_pull_time'),60),
                        'web_bouncer':('nginx' in (name+' '+typ).lower())})
        return out
    except (OSError,ValueError,TypeError,subprocess.SubprocessError):return None

def lifecycle_journal(name):
    # Only PID 1 lifecycle entries, not arbitrary application messages or credentials.
    try:
        p=subprocess.run(['journalctl','-u',name,'_PID=1','-n','12','--since','24 hours ago','-o','json','--no-pager'],
                           stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=4,check=False)
        rows=[]
        for line in p.stdout[:60000].splitlines():
            try:
                item=json.loads(line);msg=item.get('MESSAGE','')
                if not isinstance(msg,str):continue
                # Return lifecycle event classification, not the original text.
                if 'Main process exited' in msg:kind='process_exited'
                elif 'Failed with result' in msg:kind='failed'
                elif msg.startswith('Started '):kind='started'
                elif msg.startswith('Stopped '):kind='stopped'
                elif 'Deactivated successfully' in msg:kind='clean_exit'
                else:continue
                ts=dt.datetime.fromtimestamp(int(item['__REALTIME_TIMESTAMP'])/1e6,dt.timezone.utc).isoformat()
                rows.append({'at':ts,'event':kind})
            except (ValueError,TypeError,KeyError,OverflowError):continue
        return rows
    except (OSError,subprocess.SubprocessError):return []

def main():
    core=unit('crowdsec.service'); relay=unit('netsec-lapi-relay.service')
    latest=EH.evaluate(core,relay,bouncers())
    latest['service_events']={name:lifecycle_journal(name) for name in ('crowdsec.service','netsec-lapi-relay.service')}
    try:
        if EH.PATH.stat().st_size>150000:raise ValueError()
        before=json.loads(EH.PATH.read_text())
    except (OSError,ValueError):before={}
    obj=EH.advance(before,latest)
    fd,name=tempfile.mkstemp(dir=EH.PATH.parent,prefix='.enforcement-health-')
    try:
        with os.fdopen(fd,'w') as f:json.dump(obj,f,separators=(',',':'));f.flush();os.fsync(f.fileno())
        os.chmod(name,0o640);os.chown(name,0,grp.getgrnam('statusdash').gr_gid);os.replace(name,EH.PATH)
    finally:
        if os.path.exists(name):os.unlink(name)
    print('Enforcement health:',latest['level'],latest['reason'])

if __name__=='__main__':main()
