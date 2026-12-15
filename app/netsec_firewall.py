"""Bounded, read-only Proxmox UFW/SSH evidence. No raw journal messages exported."""
import collections
import datetime as dt
import ipaddress
import json
from pathlib import Path
import re
import time

PATH = Path('/etc/netsec-firewall/latest.json')
LIMIT = 12000
MAX_BYTES = 4_000_000
STALE = 180
KINDS = ('ufw_block', 'ssh_failed', 'ssh_accepted')
NOTE = ('Sampled logged events, not all packets or connections. UFW may rate-limit logs; '
        'a block is not a compromise, an SSH acceptance is not proof of unauthorized access. '
        'SSH failures are authentication events, not unique login attempts. '
        'IP overlap is not proof of the same actor or session. Local RFC1918 IGMP to 224.0.0.1 is routine multicast-compatible noise, retained in total blocks but omitted from source rankings. Global SSH address is not proof of an external interface or compromise.')

def ip(value):
    try:
        return str(ipaddress.ip_address(value))
    except (ValueError, TypeError):
        return None

def port(value):
    try:
        n = int(value)
        return n if 0 <= n <= 65535 else None
    except (ValueError, TypeError):
        return None

def event(kind, when, source, destination=None, protocol=None, dport=None):
    return {'kind': kind, 'time': when, 'ip': source, 'destination': destination,
            'protocol': protocol, 'port': dport}

def parse_record(record, stream):
    """Journal JSON metadata provides time and stream provenance; ignore user names."""
    if not isinstance(record, dict):
        return None
    message = record.get('MESSAGE')
    if not isinstance(message, str) or len(message) > 8192:
        return None
    try:
        when = int(record['__REALTIME_TIMESTAMP']) // 1_000_000
    except (KeyError, ValueError, TypeError, OverflowError):
        return None
    if stream == 'ufw':
        if '[UFW BLOCK]' not in message:
            return None
        fields = dict(re.findall(r'\b(SRC|DST|PROTO|DPT)=([^\s]+)', message))
        source = ip(fields.get('SRC'))
        if not source:
            return None
        proto = fields.get('PROTO', '').upper()
        if proto=='2':proto='IGMP'
        if not re.fullmatch(r'[A-Z0-9]{1,12}', proto):
            proto = None
        return event('ufw_block', when, source, ip(fields.get('DST')), proto, port(fields.get('DPT')))
    if stream == 'ssh':
        match = re.match(r'^(Failed|Accepted) (?:password|publickey|keyboard-interactive(?:/pam)?|hostbased|none) for .+? from ([0-9A-Fa-f:.]+) port \d+\b', message)
        if match and ip(match[2]):
            return event('ssh_failed' if match[1] == 'Failed' else 'ssh_accepted',
                         when, ip(match[2]), protocol='TCP')
    return None

def _valid(raw, now):
    if not isinstance(raw, dict) or raw.get('kind') not in KINDS:
        return None
    when = raw.get('time')
    if not isinstance(when, int) or not now - 86400 <= when <= now + 5:
        return None
    source = ip(raw.get('ip'))
    if not source:
        return None
    proto = raw.get('protocol')
    if not isinstance(proto, str) or not re.fullmatch(r'[A-Z0-9]{1,12}', proto):
        proto = None
    if proto=='2':proto='IGMP'
    return event(raw['kind'], when, source, ip(raw.get('destination')), proto, port(raw.get('port')))

def local_igmp(row):
    if row['kind']!='ufw_block' or row['protocol']!='IGMP' or row['destination']!='224.0.0.1':return False
    src=ipaddress.ip_address(row['ip'])
    return any(src in net for net in (ipaddress.ip_network('10.0.0.0/8'),ipaddress.ip_network('172.16.0.0/12'),ipaddress.ip_network('192.168.0.0/16')))

def summarize(rows, now):
    counters = collections.Counter()
    sources = {}
    ports = collections.Counter()
    # A rolling 15-minute scan heuristic, grouped by source and destination.
    recent_ports = collections.defaultdict(set)
    recent_failures = collections.Counter()
    recent_accepts = collections.Counter()
    for raw in rows:
        row = _valid(raw, now)
        if row is None:
            continue
        kind, source = row['kind'], row['ip']
        counters[kind] += 1
        recent = row['time'] >= now - 900
        if recent:
            counters[kind + '_15m'] += 1
        if local_igmp(row):
            counters['routine_igmp_candidates']+=1
            if recent:counters['routine_igmp_candidates_15m']+=1
            # Keep the raw event and total block count; exclude this narrow
            # local multicast pattern from suspicious-source rankings.
            continue
        if kind.startswith('ssh_'):
            addr=ipaddress.ip_address(source)
            counters[kind+('_global' if addr.is_global else '_non_global')]+=1
        s = sources.setdefault(source, {'ip': source, 'ufw_block': 0, 'ssh_failed': 0,
                                        'ssh_accepted': 0, 'last_seen': 0})
        s[kind] += 1
        s['last_seen'] = max(s['last_seen'], row['time'])
        if kind == 'ufw_block' and row['port'] is not None:
            ports[(row['protocol'] or 'UNKNOWN', row['port'])] += 1
            if recent and row['protocol'] in ('TCP', 'UDP'):
                recent_ports[(source, row['destination'], row['protocol'])].add(row['port'])
        if recent and kind == 'ssh_failed':
            recent_failures[source] += 1
        if recent and kind == 'ssh_accepted':
            recent_accepts[source] += 1
    scans = [{'ip': key[0], 'destination': key[1], 'protocol': key[2],
              'distinct_ports': len(values)}
             for key, values in recent_ports.items() if len(values) >= 8]
    scans.sort(key=lambda row: (-row['distinct_ports'], row['ip']))
    repeated = [{'ip': source, 'failed': count, 'accepted': recent_accepts[source]}
                for source, count in recent_failures.most_common() if count >= 5]
    top = sorted(sources.values(), key=lambda row: (-sum(row[k] for k in KINDS), row['ip']))
    return {'counts': {k: counters[k] for k in KINDS + tuple(k + '_15m' for k in KINDS) + ('routine_igmp_candidates','routine_igmp_candidates_15m','ssh_failed_global','ssh_failed_non_global','ssh_accepted_global','ssh_accepted_non_global')},
            'unique_sources': len(sources), 'top_sources': top[:30],
            'top_ports': [{'protocol': key[0], 'port': key[1], 'count': n}
                          for key, n in ports.most_common(20)],
            'scan_candidates': scans[:20], 'scan_candidate_count': len(scans),
            'repeated_ssh_failures': repeated[:20], 'repeated_ssh_source_count': len(repeated)}

def snapshot(path=None, now=None, source=None, window='24h'):
    """Do not equate absent, malformed, stale, or partial data with zero attacks."""
    path = PATH if path is None else Path(path)
    now = int(time.time()) if now is None else int(now)
    hours={'1h':1,'24h':24,'7d':168,'14d':336}.get(window,24)
    base = {'ok': True, 'state': 'not_configured', 'window':window, 'coverage_window':'24h', 'note': NOTE+' Host collector retains at most 24h; longer requested periods are partial.'}
    try:
        with path.open('rb') as handle:
            raw = handle.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ValueError('oversize')
        data = json.loads(raw)
        if not isinstance(data, dict) or data.get('schema') != 1:
            raise ValueError('schema')
        generated = data['generated_at']
        if type(generated) is not int or generated > now + 30:
            raise ValueError('timestamp')
        streams = data['streams']
        if not isinstance(streams, dict):
            raise ValueError('streams')
        state = {}
        for key in ('ufw', 'ssh'):
            val = streams[key]
            if not isinstance(val, dict) or type(val.get('ok')) is not bool or type(val.get('truncated')) is not bool:
                raise ValueError('stream')
            state[key] = {'ok': val['ok'], 'truncated': val['truncated']}
        rows = data['events']
        if not isinstance(rows, list) or len(rows) > LIMIT * 2:
            raise ValueError('event bounds')
        age = max(0, now - generated)
        base.update(generated_at=generated, age_seconds=age, streams=state)
        if age > STALE:
            base['state'] = 'stale'
            return base
        if not any(v['ok'] for v in state.values()):
            base['state'] = 'unavailable'
            return base
        base['state'] = 'ready' if all(v['ok'] and not v['truncated'] for v in state.values()) else 'partial'
        valid = [row for row in (_valid(r, now) for r in rows) if row is not None
                 and state['ufw' if row['kind'] == 'ufw_block' else 'ssh']['ok']]
        valid=[row for row in valid if row['time']>=now-hours*3600]
        if hours>24: base['state']='partial'
        if source is not None:
            valid = [r for r in valid if r['ip'] == ip(source)]
        base.update(summarize(valid, now))
        base['recent_events'] = sorted(valid, key=lambda r: r['time'], reverse=True)[:100]
        return base
    except FileNotFoundError:
        return base
    except (OSError, ValueError, TypeError, KeyError, OverflowError):
        base['state'] = 'unavailable'
        return base

def correlate(data, status):
    """Match exact normalized IPs in bounded existing Nginx and CrowdSec lists."""
    if data.get('state') not in ('ready', 'partial'):
        return data
    if not isinstance(status, dict):
        return dict(data, correlation_note='Nginx/CrowdSec correlation sample unavailable.')
    http = {ip(r.get('ip')): r.get('requests') for r in
            (status.get('traffic') or {}).get('top_ips', []) if isinstance(r, dict)}
    alerts = collections.Counter(ip(r.get('source_ip')) for r in
            (status.get('crowdsec') or {}).get('alerts', []) if isinstance(r, dict))
    out = dict(data)
    out['top_sources'] = [dict(r, nginx_top_sample_requests=http.get(r['ip']),
                               crowdsec_alert_sample=alerts[r['ip']])
                          for r in data.get('top_sources', [])]
    out['correlation_note'] = ('Exact IP overlap with Nginx top-source and CrowdSec alert samples; '
                               'null or zero does not rule out activity. Windows and scopes can differ.')
    return out

def for_model(data):
    out = {k: data[k] for k in ('state', 'generated_at', 'age_seconds', 'streams', 'counts',
                               'unique_sources', 'scan_candidate_count', 'repeated_ssh_source_count',
                               'note', 'correlation_note','window','coverage_window') if k in data}
    for key in ('top_sources', 'top_ports', 'scan_candidates', 'repeated_ssh_failures'):
        if key in data:
            out[key] = data[key][:5]
    return out
