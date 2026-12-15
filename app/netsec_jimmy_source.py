"""Exact source IP lookup across sanitized host samples; no network probes."""
import ipaddress
import re
import netsec_firewall as FW
import netsec_host_security as HS

def requested_ips(question):
    found=[]
    for token in re.findall(r'(?<![\w.:])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])|(?<![\w:])[0-9A-Fa-f:]{2,}(?![\w:])',question):
        if ':' not in token and '.' not in token:continue
        try:address=str(ipaddress.ip_address(token))
        except ValueError:continue
        if address not in found:found.append(address)
        if len(found)>=3:break
    return found

def collect(question,status=None):
    window=((status or {}).get('traffic') or {}).get('window','24h')
    out=[]
    for address in requested_ips(question):
        fw=FW.correlate(FW.snapshot(source=address,window=window),status)
        hs=HS.snapshot(source=address,window=window)
        http=(status or {}).get('traffic') or {}
        cs=(status or {}).get('crowdsec') or {}
        http_row=next((r for r in http.get('top_ips',[]) if isinstance(r,dict) and FW.ip(r.get('ip'))==address),None)
        alerts=[r for r in cs.get('alerts',[]) if isinstance(r,dict) and FW.ip(r.get('source_ip'))==address]
        out.append({'ip':address,'firewall':FW.for_model(fw),'host':HS.for_model(hs),
                    'recent_firewall_events':fw.get('recent_events',[])[:8],
                    'nginx_top_sample_requests':http_row.get('requests') if http_row else None,
                    'crowdsec_alert_sample_matches':len(alerts) if 'alerts' in cs else None,
                    'limitations':'Exact source IP filter across bounded host exports. Nginx top-source and CrowdSec alert samples are incomplete. Missing records do not prove no access. No MAC, DHCP or device inventory.'})
    return out

def fallback(records):
    sections=['Jimmy could not obtain a complete model response. Direct read-only source evidence follows.']
    for r in records:
        f=r['firewall'];h=r['host'];c=f.get('counts',{});hc=h.get('counts',{})
        def count(key,stream):
            return str(c.get(key,0)) if f.get('state') in ('ready','partial') and f.get('streams',{}).get(stream,{}).get('ok') else 'unavailable'
        def host_count(key):
            n=hc.get(key)
            return str(n) if n is not None else 'unavailable'
        ports=', '.join(str(p['protocol'])+'/'+str(p['port'])+' ('+str(p['count'])+' blocks)' for p in f.get('top_ports',[])) or 'No destination ports in the available matching sample.'
        sections.append('\n'.join([
            '**Source '+r['ip']+'**',
            '- UFW blocks ('+str(f.get('window','24h'))+'; retained sample): '+count('ufw_block','ufw')+'; last 15m: '+count('ufw_block_15m','ufw'),
            '- Blocked ports: '+ports,
            '- SSH failed / accepted: '+count('ssh_failed','ssh')+' / '+count('ssh_accepted','ssh'),
            '- Proxmox firewall drop / reject: '+host_count('pve_firewall_drop')+' / '+host_count('pve_firewall_reject'),
            '- Proxmox authentication failures / HTTP denials: '+host_count('pve_auth_failed')+' / '+host_count('pve_http_denied'),
            '- Nginx top sample requests: '+str(r['nginx_top_sample_requests'] if r['nginx_top_sample_requests'] is not None else 'not in available top sample'),
            '- CrowdSec alert sample matches: '+str(r['crowdsec_alert_sample_matches'] if r['crowdsec_alert_sample_matches'] is not None else 'unavailable'),
            '- Coverage: firewall '+f['state']+'; host '+h['state']+'.',
            'These are sampled records, not proof of compromise. Device identity requires DHCP/ARP or local inventory. Missing logs cannot rule out successful access.']))
    return '\n\n'.join(sections)
