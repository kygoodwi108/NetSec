/* Server Health — DOM text nodes only, no model HTML, no privileged actions. */
(()=>{
'use strict';
const root=document.getElementById('hub-tab-health');
const targets={services:document.getElementById('hub-tab-services'),defense:document.getElementById('hub-tab-defense'),investigate:document.getElementById('hub-tab-investigate'),jimmy:document.getElementById('hub-tab-jimmy')};
if(!root)return;
const el=(tag,text,cls)=>{const n=document.createElement(tag);if(text!==undefined&&text!==null)n.textContent=String(text);if(cls)n.className=cls;return n;};
const fmt=v=>v===null||v===undefined?'—':String(v);
const ts=v=>typeof v==='number'?new Date(v*1000).toISOString().replace('T',' ').slice(0,19)+'Z':'—';
const gb=v=>v==null?'—':(v/1073741824).toFixed(1)+' GiB';
const kib=v=>gb(v==null?null:v*1024);
const sec=v=>v==null?'—':Math.floor(v/3600)+'h '+Math.floor(v%3600/60)+'m';
const heading=el('div',null,'hub-sectionhead');
heading.append(el('h2','Infrastructure status'));
const buttons=el('div',null,'row'),refresh=el('button','Refresh','btn'),ask=el('button','Discuss with Jimmy','btn');
refresh.type=ask.type='button';buttons.append(refresh,ask);heading.append(buttons);
const info=el('p','Awaiting host telemetry','subtle health-info'),body=el('div');
info.setAttribute('role','status');info.setAttribute('aria-live','polite');root.append(heading,info,body);
const detailBodies={};for(const [key,target] of Object.entries(targets)){if(target){const section=el('div',null,'health-linked');section.setAttribute('aria-label','Host health evidence');target.append(section);detailBodies[key]=section;}}
function panel(name,detail,target='health'){const s=el('section',null,'panel health-section');s.append(el('h3',name));if(detail)s.append(el('p',detail,'subtle tiny'));(detailBodies[target]||body).append(s);return s;}
function table(parent,headers,rows){
 const wrap=el('div',null,'table-scroll'),t=el('table',null,'health-table'),head=el('thead'),hr=el('tr');
 for(const h of headers){const cell=el('th',h);cell.scope='col';hr.append(cell);}head.append(hr);t.append(head);
 const b=el('tbody');
 for(const r of rows){const tr=el('tr');for(const v of r)tr.append(el('td',fmt(v)));b.append(tr);}
 if(!rows.length){const tr=el('tr'),c=el('td','No records in available sample.');c.colSpan=headers.length;tr.append(c);b.append(tr);}
 t.append(b);wrap.append(t);parent.append(wrap);
}
function kv(p,rows){table(p,['Metric','Value'],rows);}
function render(d){
 body.replaceChildren();for(const x of Object.values(detailBodies))x.replaceChildren();const f=d.fast||{},s=d.slow||{},h=s.hardware||{},m=f.memory||{},b=s.backup||{},fw=s.firewall||{},rt=d.netsec_runtime||{};
 const valid=d.state==='ready'||d.state==='partial';
 info.textContent=(d.state||'unavailable').toUpperCase()+' | HOST EXPORT '+ts(d.generated_at)+' | HARDWARE SAMPLE '+ts(s.time);
 const status=panel('Readiness assessment','Infrastructure readiness is independent of the network threat posture.');
 const sev=['red','amber','green','unknown'].includes(d.severity)?d.severity:'unknown';
 status.append(el('strong',sev.toUpperCase(),'health-verdict '+sev));
 const cards=el('div',null,'health-metrics');
 const gs=f.guests;
 for(const [label,value] of [['Guests online',Array.isArray(gs)?gs.filter(g=>g.status==='running').length+' / '+gs.length:'—'],['Available memory',kib(m.MemAvailable)],['Host uptime',sec(f.uptime_s)],['Kernel taint',fmt(f.taint)]]){
  const card=el('div',null,'health-metric');card.append(el('small',label),el('strong',value));cards.append(card);}
 status.append(cards);
 if(!valid)status.append(el('p','Current telemetry unavailable. Any retained values below are historical, not live.','health-alert'));
 if(d.findings?.length)table(status,['Priority','Finding'],d.findings.map(x=>[x.level.toUpperCase(),x.message]));
 else status.append(el('p',valid?'No threshold findings in the available sample; review coverage.':'No current assessment.','subtle'));
 const a=d.analyst||{},ap=panel('Jimmy / Infrastructure assessment','Advisory analysis; deterministic readiness remains authoritative.','jimmy');
 if(a.summary){
  const stale=Date.now()/1000-(a.time||0)>4500;
  ap.append(el('p',(stale?'STALE | ':'')+'Reviewed '+ts(a.time)+' | Evidence '+ts(a.source_time),'subtle tiny'),el('p',a.summary));
  for(const [label,items] of [['Observations',a.observations],['Recommended actions',a.recommended_actions]]){
   if(!Array.isArray(items)||!items.length)continue;ap.append(el('h4',label));const list=el('ul');for(const x of items)list.append(el('li',x));ap.append(list);}
 }else ap.append(el('p','Awaiting scheduled model assessment or AI configuration.','subtle'));
 const cp=panel('Host / Compute','Hardware inventory and current samples.');
 kv(cp,[['Processor',h.cpu_model],['Kernel',h.kernel],['BIOS',h.bios],['Logical CPUs',f.logical_cpus],['CPU utilization %',f.cpu_pct],['Load averages',(f.load||[]).join(' / ')||'—'],['Memory total',kib(m.MemTotal)],['Swap used',m.SwapTotal==null||m.SwapFree==null?'—':kib(m.SwapTotal-m.SwapFree)],['Installed kernels',(h.installed_kernels||[]).join(', ')||'—']]);
 table(cp,['Slot','Capacity','Part','Rank','MT/s','Voltage'],(h.dimms||[]).map(x=>[x.bank+' / '+x.locator,x.gb+' GB',x.part,x.rank,x.mt_s,x.voltage]));
 table(cp,['Sensor','Reading °C'],(f.thermals||[]).map(x=>[x.sensor+' / '+x.label,x.c]));
 table(cp,['GPU','Temperature °C','Utilization %','VRAM MiB','Driver'],(f.gpu||[]).map(x=>[x.name,x.temp_c,x.util_pct,fmt(x.vram_mib)+' / '+fmt(x.total_mib),x.driver]));
 const gp=panel('Guest readiness','Stopped autostart guests and operation locks require review; a lock is not proof of failure.');
 table(gp,['ID','Type','Name','Status','Lock','CPU %','Memory','Uptime'],(gs||[]).map(x=>[x.id,x.type,x.name,x.status,x.lock,x.cpu_pct,gb(x.mem)+' / '+gb(x.maxmem),sec(x.uptime)]));
 const sv=panel('Application reachability','Existing configured service checks; not a full application audit.','services');
 table(sv,['Service','Status','Latency ms'],(d.service_checks||[]).map(x=>[x.name,x.status,x.latency_ms]));
 const sp=panel('Storage / Sustainment','SMART, capacity and archive inventory; backup integrity is not verified.');
 table(sp,['Drive','Model','Capacity','SMART','°C','Wear %','Media errors','Pending sectors'],(s.disks||[]).map(x=>[x.device,x.model,gb(x.bytes),x.smart_state,x.temp_c,x.percentage_used,x.media_errors,x.ata_197]));
 table(sp,['Volume','Size','Data %','Metadata %','Type'],(s.lvm||[]).map(x=>[x.vg+'/'+x.name,gb(x.bytes),x.data_pct,x.metadata_pct,x.attr]));
 table(sp,['ZFS pool','Health','Capacity %'],(s.zfs||[]).map(x=>[x.pool,x.health,x.capacity_pct]));
 table(sp,['Guest','Store','Latest archive mtime','Archive size'],(b.latest||[]).map(x=>[x.type+' '+x.id,x.store,ts(x.mtime),gb(x.bytes)]));
 sp.append(el('p','Archive coverage: '+fmt(b.scope)+' | restore verification: '+fmt(b.integrity),'subtle tiny'));
 const op=panel('Operations log','Recent Proxmox tasks and fixed host services.','investigate');
 table(op,['Task','Guest ID','Started','Ended','Status'],(s.tasks||[]).map(x=>[x.type,x.id,ts(x.start),ts(x.end),x.status]));
 table(op,['Unit','State','Load'],(s.services||[]).map(x=>[x.unit,x.state,x.load]));
 const vp=panel('Host VPN status','Host routing only; no end-to-end leak test.');
 kv(vp,[['WireGuard interfaces',(s.vpn?.wireguard_interfaces||[]).map(x=>x.name+' '+(x.up?'UP':'DOWN')).join(', ')||'—'],['WireGuard routes',s.vpn?.wireguard_route_count],['VPN leak test',s.vpn?.leak_test]]);
 const np=panel('Network / Coverage','Host firewall configuration; direct guest, edge and VPN leak coverage are not implied.','defense');
 kv(np,[['UFW active',fw.active],['UFW logging',fw.logging],['Defaults',fw.defaults?Object.entries(fw.defaults).map(([k,v])=>k+': '+v).join(' / '):'—'],['WireGuard routes',s.vpn?.wireguard_route_count],['VPN leak test',s.vpn?.leak_test],['Host security feed',d.host_security?.state],['Firewall event feed',d.firewall_events?.state]]);
 table(np,['Destination','Action','Direction','Source'],(fw.rules||[]).map(x=>[x.to,x.action,x.direction,x.from]));
 if(d.firewall_events?.counts)kv(np,Object.entries(d.firewall_events.counts));
 const pp=panel('NetSec performance','Process-local counters reset on restart. P95 covers status API computation/serialization only, not browser rendering.','services');
 const cache=rt.parsed_cache||{};
 kv(pp,[['Dashboard sample age (s)',rt.snapshot_age_seconds],['Parsed cache hits',cache.hits],['Parsed cache misses',cache.misses],['Cached rows',cache.cached_rows],['Cached files',cache.cached_files],['Status API samples',rt.status_api_samples],['Status API p95 (ms)',rt.status_api_p95_ms],['CrowdSec enforcement feed',rt.crowdsec?.enforcement_state],['CrowdSec decision sample',rt.crowdsec?.decision_sample_count],['CrowdSec alert sample',rt.crowdsec?.alert_sample_count]]);
 const ep=panel('Incident and configuration history','Bounded event records retained across reboot; grouped faults can represent one incident.','investigate');
 table(ep,['UTC time','Event'],(d.events||[]).slice(-60).reverse().map(x=>[ts(x.time),x.kind.replaceAll('_',' ')]));
 table(ep,['UTC time','Configuration','Before','After'],(d.changes||[]).slice(-30).reverse().map(x=>[ts(x.time),x.field==='boot'?'Reboot / boot ID':x.field,Array.isArray(x.before)?x.before.join(', '):x.field==='boot'?'Previous boot':x.before,Array.isArray(x.after)?x.after.join(', '):x.field==='boot'?'New boot':x.after]));
 const history=(d.history||[]).slice(-96);
 if(history.length){const hp=panel('Last 24h / Available memory','15-minute samples, GiB. Gaps are not interpolated.');
  const svg=document.createElementNS('http://www.w3.org/2000/svg','svg');svg.setAttribute('viewBox','0 0 600 125');svg.setAttribute('role','img');svg.setAttribute('aria-label','Available host memory history');
  const peak=Math.max(1,...history.map(x=>Number(x.mem_available_kib)||0));let segment=[];
  function flush(){if(segment.length){const line=document.createElementNS(svg.namespaceURI,'polyline');line.setAttribute('points',segment.join(' '));line.setAttribute('fill','none');line.setAttribute('stroke','var(--cyan)');line.setAttribute('stroke-width','2');svg.append(line);segment=[];}}
  for(const [i,x] of history.entries()){if(x.mem_available_kib==null||(i&&x.time-history[i-1].time>1800))flush();if(x.mem_available_kib!=null)segment.push((8+i*584/Math.max(1,history.length-1))+','+(115-100*x.mem_available_kib/peak));}flush();
  hp.append(svg,el('p',ts(history[0].time)+' — '+ts(history.at(-1).time)+' | Peak '+kib(peak),'subtle tiny'));}
 const cv=panel('Telemetry coverage / Limitations');
 table(cv,['Source','State'],Object.entries(d.coverage||{}));
 for(const note of d.limitations||[])cv.append(el('p',note,'subtle tiny'));
}
let busy=false,last=0,saved=null,rendered=false;
const active=()=>['command','health','services','defense','investigate','jimmy'].some(k=>!document.getElementById('hub-tab-'+k)?.hidden);
const detailVisible=()=>!root.hidden||Object.keys(targets).some(k=>!targets[k]?.hidden);
async function load(force=false){
 if(busy||(!force&&Date.now()-last<60000))return;
 busy=true;refresh.disabled=true;
 try{const r=await fetch('/api/integrations/server-health',{credentials:'same-origin',cache:'no-store'});if(!r.ok)throw Error('HTTP '+r.status);saved=await r.json();window.dispatchEvent(new CustomEvent('netsec:health',{detail:saved}));rendered=false;if(detailVisible()){render(saved);rendered=true;}last=Date.now();}
 catch(e){info.textContent='Health feed unavailable: '+e.message;body.replaceChildren();saved=null;rendered=false;for(const x of Object.values(detailBodies))x.replaceChildren(el('p','Host health evidence unavailable.','subtle'));window.dispatchEvent(new CustomEvent('netsec:health',{detail:{state:'unavailable',severity:'unknown'}}));}
 finally{busy=false;refresh.disabled=false;}
}
refresh.addEventListener('click',()=>load(true));
ask.addEventListener('click',()=>{document.querySelector('.nav [data-hub-tab="jimmy"]')?.click();const q=document.getElementById('jimmyQuestion');if(q){q.value='Review current server health, historical faults, configuration changes, service and backup readiness. Distinguish observed evidence from hypotheses and missing coverage. Prioritize safe investigations.';q.focus();}});
window.addEventListener('netsec:tab',()=>{if(saved&&!rendered&&detailVisible()){render(saved);rendered=true;}if(active())load();});
setInterval(()=>{if(active())load();},60000);
if(active())load();
})();
