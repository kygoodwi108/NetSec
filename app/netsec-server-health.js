/* Server Health — DOM text nodes only, no model HTML, no privileged actions. */
(()=>{
'use strict';
const root=document.getElementById('hub-tab-health');
const targets={services:document.getElementById('hub-tab-services'),defense:document.getElementById('hub-tab-defense'),investigate:document.getElementById('hub-tab-investigate'),jimmy:document.getElementById('hub-tab-jimmy')};
if(!root)return;
const el=(tag,text,cls)=>{const n=document.createElement(tag);if(text!==undefined&&text!==null)n.textContent=String(text);if(cls)n.className=cls;return n;};
const fmt=v=>v===null||v===undefined?'—':String(v);
const numeric=v=>typeof v==='number'&&Number.isFinite(v);
const pct=v=>numeric(v)?v.toFixed(1)+'%':'—';
const degrees=v=>numeric(v)?v.toFixed(1)+' °C':'—';
const openDetails=new Map();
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
 for(const r of rows){const tr=el('tr');for(const [i,v] of r.entries()){const td=el('td');td.dataset.healthLabel=headers[i]||'';td.append(el('span',fmt(v)));tr.append(td);}b.append(tr);}
 if(!rows.length){const tr=el('tr',null,'health-empty'),c=el('td','No records in available sample.');c.colSpan=headers.length;tr.append(c);b.append(tr);}
 t.append(b);wrap.append(t);parent.append(wrap);
}
function kv(p,rows){const list=el('dl',null,'health-kv');for(const [k,v] of rows){const item=el('div');item.append(el('dt',k),el('dd',fmt(v)));list.append(item);}p.append(list);}

function disclosure(parent,key,title,initial=false){
 const d=el('details',null,'health-details');d.dataset.healthKey=key;d.open=openDetails.has(key)?openDetails.get(key):initial;d.append(el('summary',title));
 d.addEventListener('toggle',()=>{if(d.isConnected)openDetails.set(key,d.open);});parent.append(d);return d;
}
function tone(state){return ['ready','passed','running','online','ok','green'].includes(String(state).toLowerCase())?'green':['partial','stale','amber','locked'].includes(String(state).toLowerCase())?'amber':['failed','red','stopped','degraded','faulted'].includes(String(state).toLowerCase())?'red':'unknown';}
function labelState(parent,state,display=null){const value=state||'unavailable';parent.append(el('span',display||String(value).replaceAll('_',' ').toUpperCase(),'health-chip '+tone(value)));}
function meter(parent,label,value,max,description,kind='neutral'){
 const box=el('div',null,'health-meter'),row=el('div',null,'health-meter-label');row.append(el('span',label),el('strong',description));box.append(row);
 const track=el('div',null,'health-track');const fill=el('div',null,'health-fill '+kind);
 if(numeric(value)&&numeric(max)&&max>0){const fraction=Math.max(0,Math.min(100,100*value/max));fill.style.width=fraction+'%';track.setAttribute('role','meter');track.setAttribute('aria-label',label);track.setAttribute('aria-valuemin','0');track.setAttribute('aria-valuemax','100');track.setAttribute('aria-valuenow',String(Math.round(fraction)));}else{track.classList.add('no-data');fill.style.width='0%';}
 track.append(fill);box.append(track);parent.append(box);
}
function card(parent,title,subtitle,state){
 const c=el('article',null,'health-resource'),head=el('div',null,'health-resource-head'),names=el('div');names.append(el('h4',title));if(subtitle)names.append(el('p',subtitle,'subtle tiny'));head.append(names);if(state)labelState(head,state);c.append(head);parent.append(c);return c;
}
function chart(parent,title,rows,accessor,unit,format){
 const block=el('div',null,'health-history-chart');block.append(el('h4',title));
 const valid=rows.map(x=>({time:x.time,value:accessor(x)})).filter(x=>numeric(x.time)&&numeric(x.value));
 if(!valid.length){block.append(el('p','No recorded samples yet.','subtle tiny'));parent.append(block);return;}
 const values=valid.map(x=>x.value),low=Math.min(...values),high=Math.max(...values),pad=Math.max(1,(high-low)*.15),min=unit==='°C'?low-pad:Math.max(0,low-pad),max=Math.max(min+1,unit==='%'?Math.min(100,high+pad):high+pad);
 const end=rows.at(-1).time,start=rows[0].time,span=end-start;
 const svg=document.createElementNS('http://www.w3.org/2000/svg','svg');svg.setAttribute('viewBox','0 0 360 112');svg.setAttribute('role','img');svg.setAttribute('aria-label',title+'; '+valid.length+' samples, latest '+format(valid.at(-1).value));
 const shape=(tag,attrs)=>{const n=document.createElementNS(svg.namespaceURI,tag);for(const [k,v] of Object.entries(attrs))n.setAttribute(k,String(v));svg.append(n);return n;};
 for(const v of [min,(min+max)/2,max]){const y=90-(v-min)*76/(max-min);shape('line',{x1:38,x2:350,y1:y,y2:y,stroke:'var(--edge)','stroke-width':.6});const text=shape('text',{x:2,y:y+3,fill:'var(--muted)','font-size':9});text.textContent=v.toFixed(unit==='°C'?0:1);}
 let segment=[],last=null;
 function flush(){if(segment.length>1)shape('polyline',{points:segment.map(p=>p.join(',')).join(' '),fill:'none',stroke:'var(--cyan)','stroke-width':1.7});for(const p of segment)shape('circle',{cx:p[0],cy:p[1],r:segment.length===1?3:1.7,fill:'var(--cyan)'});segment=[];}
 for(const row of rows){const v=accessor(row);if(!numeric(v)){flush();last=null;continue;}if(last!==null&&row.time-last>1800)flush();segment.push([span?38+(row.time-start)*312/span:194,90-(v-min)*76/(max-min)]);last=row.time;}flush();
 const timeAxis=el('div',null,'health-chart-axis');timeAxis.append(el('span',ts(start)),el('span',ts(end)));block.append(svg,timeAxis,el('p',valid.length+' sample'+(valid.length===1?' (collecting baseline)':'s')+' · Latest '+format(valid.at(-1).value)+' · Range '+format(low)+'–'+format(high),'subtle tiny'));parent.append(block);
}

function render(d){
 for(const x of document.querySelectorAll('details.health-details[data-health-key]'))openDetails.set(x.dataset.healthKey,x.open);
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
 const taint=d.kernel_taint;
 if(taint?.flags?.length){
  const flags=taint.flags.map(x=>x.flag+' '+x.meaning).join(' · ');
  status.append(el('p','Kernel flags: '+flags,'subtle tiny'),el('p',taint.meaning,'subtle tiny'));
 }
 if(!valid)status.append(el('p','Host telemetry unavailable or stale. Check the Proxmox netsec-host-health.timer and collector service; any retained values below are historical.','health-alert'));
 if(valid&&d.coverage?.cpu_pct!=='ready')status.append(el('p','CPU utilization requires valid consecutive samples on the same boot; check the collector if it remains unavailable.','subtle tiny'));
 if(d.findings?.length){for(const x of d.findings){const line=el('div',null,'health-finding');labelState(line,x.level);line.append(el('p',x.message));status.append(line);}}
 else status.append(el('p',valid?'No threshold findings in the available sample; review coverage.':'No current assessment.','subtle'));
 const a=d.analyst||{},ap=panel('Jimmy / Infrastructure assessment','Advisory analysis; deterministic readiness remains authoritative.','jimmy');
 if(a.summary){
  const stale=Date.now()/1000-(a.time||0)>4500;
  if(a.severity_basis==='deterministic_host_readiness')ap.append(el('p','Host readiness: '+String(a.severity||'unknown').toUpperCase()+' · Jimmy advisory: '+String(a.model_severity||'unknown').toUpperCase(),'subtle tiny'));
  ap.append(el('p',(stale?'STALE | ':'')+'Reviewed '+ts(a.time)+' | Evidence '+ts(a.source_time),'subtle tiny'),el('p',a.summary));
  for(const [label,items] of [['Observations',a.observations],['Recommended actions',a.recommended_actions]]){
   if(!Array.isArray(items)||!items.length)continue;ap.append(el('h4',label));const list=el('ul');for(const x of items)list.append(el('li',x));ap.append(list);}
 }else ap.append(el('p','Awaiting scheduled model assessment or AI configuration.','subtle'));
 const cp=panel('Host / Compute','Hardware inventory and sampled resource utilization.');
 const compute=card(cp,h.cpu_model||'Host processor',fmt(f.logical_cpus)+' logical CPUs · '+fmt(h.kernel),null);
 const cpuSensor=(f.thermals||[]).find(x=>String(x.sensor).startsWith('k10temp')&&x.label==='Tctl')||(f.thermals||[]).find(x=>x.label==='Package id 0');
 kv(compute,[['CPU temperature',degrees(cpuSensor?.c)],['Load averages',(f.load||[]).join(' / ')||'—'],['RAM speed',[...new Set((h.dimms||[]).map(x=>x.mt_s).filter(numeric))].join(' / ')||'—']]);
 meter(compute,'CPU utilization',f.cpu_pct,100,pct(f.cpu_pct));
 const memUsed=numeric(m.MemTotal)&&numeric(m.MemAvailable)?m.MemTotal-m.MemAvailable:null;
 meter(compute,'RAM used',memUsed,m.MemTotal,kib(memUsed)+' / '+kib(m.MemTotal));
 const swapUsed=numeric(m.SwapTotal)&&numeric(m.SwapFree)?m.SwapTotal-m.SwapFree:null;
 meter(compute,'Swap used',swapUsed,m.SwapTotal,kib(swapUsed)+' / '+kib(m.SwapTotal));
 const hw=disclosure(cp,'hardware','Hardware and firmware details');
 kv(hw,[['BIOS',h.bios],['Installed kernels',(h.installed_kernels||[]).join(', ')||'—'],['Memory total',kib(m.MemTotal)],['Available memory',kib(m.MemAvailable)]]);
 table(hw,['Slot','Capacity','Part','Rank','MT/s','Voltage'],(h.dimms||[]).map(x=>[x.bank+' / '+x.locator,x.gb+' GB',x.part,x.rank,x.mt_s,x.voltage]));
 const sensors=disclosure(cp,'sensors','All temperature sensors');
 table(sensors,['Sensor','Reading °C'],(f.thermals||[]).map(x=>[x.sensor+' / '+x.label,x.c]));
 const gpup=panel('Graphics / Accelerators','VRAM allocation is distinct from GPU utilization; high allocation may be normal for a resident model.');
 const gpuGrid=el('div',null,'health-resource-grid');gpup.append(gpuGrid);
 for(const [i,x] of (f.gpu||[]).entries()){
  const c=card(gpuGrid,x.name||'GPU '+i,'Driver '+fmt(x.driver),null);
  kv(c,[['Temperature',degrees(x.temp_c)],['Power',numeric(x.watts)?x.watts+' W':'—']]);
  meter(c,'GPU utilization',x.util_pct,100,pct(x.util_pct));
  meter(c,'VRAM allocation',x.vram_mib,x.total_mib,gb(numeric(x.vram_mib)?x.vram_mib*1048576:null)+' / '+gb(numeric(x.total_mib)?x.total_mib*1048576:null));
 }
 if(!f.gpu?.length)gpup.append(el('p','No GPU samples available.','subtle'));
 const gp=panel('Guest readiness','Stopped autostart guests and operation locks require review; a lock is not proof of failure.');
 const guestGrid=el('div',null,'health-resource-grid');gp.append(guestGrid);
 for(const x of gs||[]){
  const c=card(guestGrid,fmt(x.id)+' — '+fmt(x.name),fmt(x.type)+' · Uptime '+sec(x.uptime),valid?x.status:'stale');
  if(x.lock)labelState(c,'locked','LOCK: '+String(x.lock).toUpperCase());
  meter(c,'CPU utilization',x.cpu_pct,100,pct(x.cpu_pct));
  meter(c,'Memory used',x.mem,x.maxmem,gb(x.mem)+' / '+gb(x.maxmem));
  const detail=disclosure(c,'guest-'+x.id,'Guest details');kv(detail,[['Autostart',x.onboot==null?'Unknown':x.onboot?'Enabled':'Disabled'],['Operation lock',x.lock||'None reported']]);
 }
 if(!gs?.length)gp.append(el('p','No guest inventory available.','subtle'));
 const sv=panel('Application reachability','Existing configured service checks; not a full application audit.','services');
 table(sv,['Service','Status','Latency ms'],(d.service_checks||[]).map(x=>[x.name,x.status,x.latency_ms]));
 const sp=panel('Storage / Sustainment','SMART, capacity and archive inventory; backup integrity is not verified.');
 const diskGrid=el('div',null,'health-resource-grid');sp.append(diskGrid);
 for(const x of s.disks||[]){
  const state=!valid||d.coverage?.disks==='stale'?'stale':x.smart_state;
  const warning=(x.media_errors||0)>0||(x.ata_197||0)>0||(x.ata_198||0)>0||(x.critical_warning||0)>0;
  const c=card(diskGrid,fmt(x.device)+' · '+fmt(x.model),gb(x.bytes),state);
  if(warning)labelState(c,state==='stale'?'stale':x.critical_warning?'red':'amber',state==='stale'?'HISTORICAL SMART ALERT':'SMART ATTRIBUTE ALERT');
  if(x.smart_note)c.append(el('p',x.smart_note,'subtle tiny'));
  kv(c,[['Temperature',degrees(x.temp_c)],['Media errors (lifetime)',x.media_errors],['Pending sectors',x.ata_197]]);
  meter(c,'Reported wear',x.percentage_used,100,pct(x.percentage_used));
  const details=disclosure(c,'disk-'+x.device,'SMART details');
  const counters=(d.disk_counters||[]).find(z=>z.device===x.device);
  if(counters&&Object.keys(counters.lifetime_totals||{}).length){
   const delta=counters.observed_increases||{},labels={unsafe_shutdowns:'Unsafe shutdowns',num_err_log_entries:'NVMe error-log entries',media_errors:'Media errors',ata_199:'CRC errors',ata_5:'Reallocated sectors'};
   if(counters.comparison_state==='compared'){
    const changes=Object.entries(delta).map(([k,v])=>(labels[k]||k)+' +'+v).join(' · ');
    details.append(el('p',(changes||'No increase among comparable counters')+' | '+ts(counters.interval_start)+' → '+ts(counters.interval_end),'subtle tiny'));
    if(counters.reset_or_unavailable?.length)details.append(el('p','Some counters could not be compared.','subtle tiny'));
   }else details.append(el('p','Counter trend unavailable ('+String(counters.comparison_state).replaceAll('_',' ')+'); lifetime totals only.','subtle tiny'));
  }
  kv(details,[['SMART status',x.smart_state],['Reallocated sectors',x.ata_5],['Uncorrectable errors',x.ata_198],['SATA CRC errors (lifetime)',x.ata_199],['Command timeout raw',x.ata_188],['Unsafe shutdowns (lifetime)',x.unsafe_shutdowns],['NVMe error-log entries (lifetime)',x.num_err_log_entries],['ATA port',x.ata_port],['SMART command exit status',x.smart_exit_status],['Diagnostic note',x.smart_note]]);
 }
 if(!s.disks?.length)sp.append(el('p','No drive inventory available.','subtle'));
 const lv=disclosure(sp,'lvm','Logical volumes and thin pools');
 table(lv,['Volume','Size','Data %','Metadata %','Type'],(s.lvm||[]).map(x=>[x.vg+'/'+x.name,gb(x.bytes),x.data_pct,x.metadata_pct,x.attr]));
 const zp=disclosure(sp,'zfs','ZFS pools');
 table(zp,['ZFS pool','Health','Capacity %'],(s.zfs||[]).map(x=>[x.pool,x.health,x.capacity_pct]));
 const bp=disclosure(sp,'archives','Local backup archives');
 table(bp,['Guest','Store','Latest archive mtime','Archive size'],(b.latest||[]).map(x=>[x.type+' '+x.id,x.store,ts(x.mtime),gb(x.bytes)]));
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
 const pp=panel('NetSec performance','Historical analytics are demand-driven. CPU times measure the dashboard process, not all container services.','services');
 const cache=rt.parsed_cache||{},snap=rt.snapshot_performance||{},geo=rt.geoip_cache||{},conn=rt.connection_analytics||{},proc=rt.dashboard_process||{};
 kv(pp,[['Dashboard sample age (s)',rt.snapshot_age_seconds],['Dashboard mean CPU (one core %)',proc.average_one_core_percent],['Status API p95 (ms)',rt.status_api_p95_ms],['Indexed records',cache.cached_rows],['Indexed files',cache.cached_files],['Unchanged-file hits',cache.hits],['Append-only updates',cache.incremental_updates],['Full file rebuilds',cache.misses],['Fallback reads',cache.fallback_reads],['Index MiB',numeric(cache.database_bytes)?(cache.database_bytes/1048576).toFixed(1):null],['Last index error',cache.last_error]]);
 table(pp,['Component','Runs / misses','Last CPU ms','Total CPU ms'],[
  ['Log ingestion',cache.ingestion_runs,cache.last_ingestion_cpu_ms,cache.ingestion_cpu_ms],
  ['Shared snapshots',snap.snapshot_rebuilds,snap.snapshot_last_cpu_ms,snap.snapshot_total_cpu_ms],
  ['Connection analytics',conn.rebuilds,conn.last_cpu_ms,conn.total_cpu_ms],
  ['GeoIP lookups',geo.misses,null,null]]);
 kv(pp,[['GeoIP cache hits',geo.hits],['Snapshot cache hits',snap.snapshot_fresh_hits],['Snapshot stale responses',snap.snapshot_stale_hits],['Last snapshot rows',snap.snapshot_last_rows],['CrowdSec enforcement feed',rt.crowdsec?.enforcement_state],['CrowdSec decision sample',rt.crowdsec?.decision_sample_count],['CrowdSec alert sample',rt.crowdsec?.alert_sample_count]]);
 const ep=panel('Incident and configuration history','Bounded event records retained across reboot; grouped faults can represent one incident.','investigate');
 table(ep,['UTC time','Event'],(d.events||[]).slice(-60).reverse().map(x=>[ts(x.time),x.kind.replaceAll('_',' ')+(x.device?' · '+x.device:'')]));
 table(ep,['UTC time','Configuration','Before','After'],(d.changes||[]).slice(-30).reverse().map(x=>[ts(x.time),x.field==='boot'?'Reboot / boot ID':x.field,Array.isArray(x.before)?x.before.join(', '):x.field==='boot'?'Previous boot':x.before,Array.isArray(x.after)?x.after.join(', '):x.field==='boot'?'New boot':x.after]));
 const history=(d.history||[]).filter(x=>numeric(x.time)).sort((a,b)=>a.time-b.time);
 const hp=panel('Last '+(d.window||'24h')+' / Resource history','15-minute stored samples; gaps are not interpolated. Earlier temperatures cannot be reconstructed.');
 chart(hp,'Available RAM',history,x=>numeric(x.mem_available_kib)?x.mem_available_kib/1048576:null,'GiB',v=>v.toFixed(1)+' GiB');
 chart(hp,'CPU utilization',history,x=>x.cpu_pct,'%',v=>v.toFixed(1)+'%');
 const tp=disclosure(hp,'temperature-history','Temperature history',true);
 const names=new Set();for(const x of history)for(const t of x.temperatures||[])if(t&&typeof t.name==='string')names.add(t.name);
 for(const name of [...names].slice(0,12))chart(tp,name,history,x=>(x.temperatures||[]).find(t=>t.name===name)?.c,'°C',degrees);
 if(!names.size)tp.append(el('p','Temperature history requires the updated host exporter; samples accumulate automatically.','subtle tiny'));
 const cv=panel('Telemetry coverage / Limitations');
 const coverage=el('div',null,'health-coverage');cv.append(coverage);
 for(const [key,state] of Object.entries(d.coverage||{})){const row=el('div',null,'health-coverage-row');row.append(el('span',key.replaceAll('_',' ')));labelState(row,state);coverage.append(row);}
 if(!Object.keys(d.coverage||{}).length)coverage.append(el('p','No telemetry sources reporting.','health-alert'));
 for(const note of d.limitations||[])cv.append(el('p',note,'subtle tiny'));
}
let busy=false,last=0,saved=null,rendered=false;
const active=()=>['command','health','services','defense','investigate','jimmy'].some(k=>!document.getElementById('hub-tab-'+k)?.hidden);
const detailVisible=()=>!root.hidden||Object.keys(targets).some(k=>!targets[k]?.hidden);
async function load(force=false){
 if(busy||(!force&&Date.now()-last<60000))return;
 busy=true;refresh.disabled=true;
 try{const r=await fetch('/api/integrations/server-health?window='+encodeURIComponent(window.netsecPeriod?.()||'24h'),{credentials:'same-origin',cache:'no-store'});if(!r.ok)throw Error('HTTP '+r.status);saved=await r.json();window.dispatchEvent(new CustomEvent('netsec:health',{detail:saved}));rendered=false;if(detailVisible()){render(saved);rendered=true;}last=Date.now();}
 catch(e){info.textContent='Health feed unavailable: '+e.message;body.replaceChildren();saved=null;rendered=false;for(const x of Object.values(detailBodies))x.replaceChildren(el('p','Host health evidence unavailable.','subtle'));window.dispatchEvent(new CustomEvent('netsec:health',{detail:{state:'unavailable',severity:'unknown'}}));}
 finally{busy=false;refresh.disabled=false;}
}
refresh.addEventListener('click',()=>load(true));
ask.addEventListener('click',()=>{document.querySelector('.nav [data-hub-tab="jimmy"]')?.click();const q=document.getElementById('jimmyQuestion');if(q){q.value='Review current server health, historical faults, configuration changes, service and backup readiness. Distinguish observed evidence from hypotheses and missing coverage. Prioritize safe investigations.';q.focus();}});
window.addEventListener('netsec:tab',()=>{if(saved&&!rendered&&detailVisible()){render(saved);rendered=true;}if(active())load();});
document.addEventListener('netsec:period',()=>{last=0;saved=null;rendered=false;if(active())load(true);});
setInterval(()=>{if(active())load();},60000);
if(active())load();
})();
