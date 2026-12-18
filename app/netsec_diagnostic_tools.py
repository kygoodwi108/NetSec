"""Model-selected, bounded read-only evidence lookups. No shell or arbitrary files."""
import ipaddress
import json
import re
import netsec_investigation as INV
import netsec_enforcement_health as EH
import netsec_security_intel as SEC
import netsec_jimmy_source as SOURCE

GUIDANCE = '''
If the supplied evidence is insufficient, you may request ONE additional local evidence lookup.
Return only [[NETSEC_LOOKUP]] followed by a JSON object with kind and query.
Kinds: service (service name or search term), path (indexed filename/path fragment),
inventory (host/service/guest search term), enforcement (current CrowdSec state and lifecycle),
source (exact IP), advisories (configured catalogue). The lookup cannot read arbitrary file contents,
execute a command or contact an arbitrary endpoint. Then answer the original question using the actual result.
'''
KINDS={'service','path','inventory','enforcement','source','advisories'}

def parse(text):
    if not isinstance(text,str) or len(text)>400 or not text.strip().startswith('[[NETSEC_LOOKUP]]'):return None
    try:
        d=json.loads(text.strip()[len('[[NETSEC_LOOKUP]]'):])
        if not isinstance(d,dict) or set(d)!={'kind','query'} or d['kind'] not in KINDS:return None
        q=d['query']
        if not isinstance(q,str) or len(q)>100 or not re.fullmatch(r'[A-Za-z0-9_.:/@+ -]*',q):return None
        if d['kind']=='source':q=str(ipaddress.ip_address(q))
        return {'kind':d['kind'],'query':q.strip()}
    except (TypeError,ValueError,KeyError):return None

def lookup(request,window,base,source_provider=None):
    if not INV.local_provider(base):return {'state':'disabled'}
    kind,q=request['kind'],request['query'].lower()
    if kind=='enforcement':
        d=EH.read();d['history']=d.get('history',[])[-12:];return d
    if kind=='advisories':return SEC.advisory_watch(SEC.inventory())
    if kind=='source':
        if source_provider:
            try:return {'state':'bounded','source':source_provider(q,window)}
            except (ValueError,OSError,TypeError):pass
        return {'state':'bounded','source':SOURCE.collect(q,{'traffic':{'window':window}})}
    d=INV.snapshot()
    if d.get('state')!='ready':return d
    def matches(x):return not q or q in json.dumps(x,ensure_ascii=False).lower()
    if kind=='service':
        rows=[{'node':'host',**x} for x in d.get('host_units',[]) if matches(x)]
        rows += [{'node':'CT '+str(g.get('id')),**x} for g in d.get('guests',[]) for x in g.get('units',[]) if matches(x)]
        result={'units':rows[:18],'guest_units_available':any('units' in g for g in d.get('guests',[]))}
    elif kind=='path':
        result={'paths':([{'node':'host','path':p} for p in d.get('host_files',[]) if matches(p)]+[{'node':'CT '+str(g.get('id')),'path':p} for g in d.get('guests',[]) for p in g.get('files',[]) if matches(p)])[:32],'contents_available':False}
    else:
        result={'inventory':INV.for_model(base,q),'nginx_modules':d.get('nginx_modules')}
    return {'state':'ready','collected_at':d.get('generated_at'),'limits':d.get('limits'),**result}
