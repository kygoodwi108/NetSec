/* Operational overview: shared samples; no duplicate fetches or privileged actions. */
(()=>{
'use strict';
const root=document.getElementById('missionStatus'),detail=document.getElementById('overviewDetails'),geo=document.getElementById('intelligenceGeography');
if(!root||!detail)return;
const node=(tag,text,cls)=>{const e=document.createElement(tag);if(text!=null)e.textContent=String(text);if(cls)e.className=cls;return e;};
const n=v=>typeof v==='number'&&Number.isFinite(v)?v:null;
const fmt=v=>n(v)===null?'—':v.toLocaleString();
const date=v=>{if(v==null)return '—';const d=new Date(typeof v==='number'?v*1000:v);return Number.isNaN(d.getTime())?'—':d.toISOString().slice(0,16).replace('T',' ')+'Z';};
const nav=key=>document.querySelector('.nav [data-hub-tab="'+key+'"]')?.click();
let status=null,health=null,patch=null;
const prior=new Map(),levels=['green','amber','red','unknown'];
function tile(title,level,description,key,stamp,signature){
 level=levels.includes(level)?level:'unknown';
 const e=node('button',null,'mission-tile '+level);e.type='button';e.addEventListener('click',()=>nav(key));
 const before=prior.get(title);
 if(before?.signature!==signature)prior.set(title,{signature,time:Date.now(),changed:!!before});
 const p=prior.get(title);
 e.append(node('small',title),node('strong',level.toUpperCase()),node('span',description),node('span',date(stamp)+(p?.changed&&Date.now()-p.time<120000?' · CHANGED':''),'mission-stamp'));
 return e;
}
function bar(parent,label,value,total,caption,color=''){
 const p=node('div',null,'readiness-meter'),row=node('div',null,'readiness-label');
 row.append(node('span',label),node('strong',caption));p.append(row);
 const track=node('div',null,'readiness-track'),f=node('div',null,color);
 if(n(value)!==null&&n(total)!==null&&total>0){f.style.width=Math.min(100,Math.max(0,100*value/total))+'%';track.setAttribute('role','meter');track.setAttribute('aria-label',label);track.setAttribute('aria-valuemin','0');track.setAttribute('aria-valuemax',String(total));track.setAttribute('aria-valuenow',String(Math.min(total,Math.max(0,value))));}
 else{track.classList.add('no-data');f.style.width='0%';}
 track.append(f);p.append(track);parent.append(p);
}
function mini(parent,label,rows,key){
 const wrap=node('div',null,'overview-mini'),numbers=rows.map(x=>n(x[key]));
 wrap.append(node('small',label));
 const svg=document.createElementNS('http://www.w3.org/2000/svg','svg');svg.setAttribute('viewBox','0 0 220 42');svg.setAttribute('role','img');svg.setAttribute('aria-label',label+' hourly values');
 const peak=Math.max(1,...numbers.filter(v=>v!==null));
 if(numbers.some(v=>v!==null)){for(const [i,val] of numbers.entries()){if(val===null)continue;const rect=document.createElementNS(svg.namespaceURI,'rect'),w=220/Math.max(1,numbers.length),h=36*val/peak;for(const [k,v] of Object.entries({x:i*w,y:40-h,width:Math.max(1,w-2),height:h,fill:'currentColor'}))rect.setAttribute(k,String(v));const tip=document.createElementNS(svg.namespaceURI,'title');tip.textContent=date(rows[i].time)+': '+fmt(val);rect.append(tip);svg.append(rect);}wrap.append(svg,node('span','Hourly sample','subtle tiny'));}
 else wrap.append(node('p','No hourly series','subtle tiny'));
 parent.append(wrap);
}
function panel(label,key){const p=node('section',null,'panel overview-panel'),head=node('div',null,'panelhead');head.append(node('h2',label));if(key){const b=node('button','Details','btn');b.type='button';b.addEventListener('click',()=>nav(key));head.append(b);}p.append(head);return p;}
function renderGeo(){if(!geo||!status)return;geo.replaceChildren(node('h2','Geographic distribution'),node('p','Approximate country attribution; not device location.','subtle tiny'));const rows=(status.geo?.countries||[]).slice(0,30),max=Math.max(1,...rows.map(x=>n(x.requests)||0));for(const x of rows)bar(geo,x.country,x.requests,max,fmt(x.requests)+' requests');if(!rows.length)geo.append(node('p','No country records available.','subtle'));}
function render(){
 if(document.getElementById('hub-tab-command')?.hidden)return;
 const d=status||{},t=d.traffic||{},h=health||{},f=h.fast||{},s=h.slow||{},cov=h.coverage||{},p=patch||{},ai=d.ai||{};
 const live=!!status&&t.log_files_readable>0&&Date.now()-new Date(d.generated_at).getTime()<180000;
 const healthy=['ready','partial'].includes(h.state),ss=d.services||[],up=ss.filter(x=>x.status==='up').length,down=ss.filter(x=>x.status==='down').length;
 const serviceState=d.service_source==='homepage'?d.homepage?.state:d.service_monitor?.state;
 const serviceFresh=!!status&&ss.length>0&&!['stale','unavailable','not_configured'].includes(serviceState);
 const serviceLevel=serviceFresh?(down?'amber':up===ss.length?'green':'unknown'):'unknown';
 const patchReady=p.state==='ready',patchPartial=p.partial||p.detail_fetch_failures>0||p.hosts_stale_or_overdue>0;
 const patchLevel=!patchReady?'unknown':p.security_updates>0||p.hosts_need_reboot>0?'amber':patchPartial?'unknown':n(p.security_updates)!==null?'green':'unknown';
 const risk=live?d.risk?.level||'unknown':'unknown',healthLevel=healthy?h.severity||'unknown':'unknown';
 root.replaceChildren();const ribbon=node('div',null,'mission-ribbon');
 ribbon.append(tile('Observed traffic risk',risk,live?(d.risk?.label||'Observed web traffic'):'Web evidence unavailable','defense',d.generated_at,risk),
 tile('Infrastructure readiness',healthLevel,healthy?fmt((h.findings||[]).length)+' current finding(s)':(h.state==='stale'?'Host telemetry stale':'Host exporter missing, inaccessible or not reporting'),'health',h.generated_at,healthLevel),
 tile('Service availability',serviceLevel,serviceFresh?up+' / '+ss.length+' responding':'No current reachability sample','services',d.generated_at,serviceLevel+':'+up+'/'+ss.length),
 tile('Patch posture',patchLevel,patchReady?fmt(p.security_updates)+' security updates · '+fmt(p.hosts_stale_or_overdue)+' stale/overdue':'No authenticated inventory','services',p.checked_at,patchLevel+':'+p.security_updates+':'+p.hosts_stale_or_overdue));root.append(ribbon);
 const activity=document.querySelector('.overview-activity');
 if(activity){activity.querySelectorAll('.overview-mini').forEach(x=>x.remove());const cards=activity.querySelectorAll('.hub-ribbon-card');if(live&&cards[0])mini(cards[0],'Hourly requests',t.hourly||[],'requests');if(live&&cards[3])mini(cards[3],'Hourly probe matches',t.hourly||[],'probes');if(cards[1])cards[1].append(node('span','Distinct IPs in sampled logs','overview-mini subtle tiny'));if(cards[2])cards[2].append(node('span','HTTP responses, not verified blocks','overview-mini subtle tiny'));}
 detail.replaceChildren();const grid=node('div',null,'overview-grid');
 const readiness=panel('Platform readiness','health'),m=f.memory||{},guests=Array.isArray(f.guests)?f.guests:null,disks=Array.isArray(s.disks)?s.disks:null,archives=s.backup?.latest;
 const memoryOk=healthy&&cov.memory==='ready'&&n(m.MemTotal)!==null&&n(m.MemAvailable)!==null&&m.MemTotal>0;
 bar(readiness,'Host RAM used',memoryOk?m.MemTotal-m.MemAvailable:null,memoryOk?m.MemTotal:null,memoryOk?((m.MemTotal-m.MemAvailable)/1048576).toFixed(1)+' / '+(m.MemTotal/1048576).toFixed(1)+' GiB':'Unknown');
 const cpuOk=healthy&&cov.cpu_pct==='ready'&&n(f.cpu_pct)!==null;
 bar(readiness,'Host CPU utilization',cpuOk?f.cpu_pct:null,100,cpuOk?f.cpu_pct+'%':'Unknown');
 const guestOk=healthy&&cov.guests==='ready'&&guests!==null,running=guestOk?guests.filter(x=>x.status==='running').length:null;
 bar(readiness,'Guests running',running,guestOk?guests.length:null,guestOk?running+' / '+guests.length:'Unknown');
 const diskOk=healthy&&cov.disks==='ready'&&disks!==null,passed=diskOk?disks.filter(x=>x.smart_state==='passed').length:null;
 bar(readiness,'SMART pass reports',passed,diskOk?disks.length:null,diskOk?passed+' / '+disks.length:'Unknown');
 const backupOk=healthy&&cov.backup==='ready'&&guestOk&&Array.isArray(archives),backed=backupOk?guests.filter(g=>archives.some(a=>a.id===g.id&&a.type===g.type&&Date.now()/1000-a.mtime<=48*3600)).length:null;
 bar(readiness,'Local archives ≤48h',backed,backupOk?guests.length:null,backupOk?backed+' / '+guests.length+' · unverified':'Unknown');
 const pool=healthy&&cov.lvm==='ready'?(s.lvm||[]).filter(x=>(x.attr||'').startsWith('t')&&n(x.data_pct)!==null).sort((a,b)=>b.data_pct-a.data_pct)[0]:null;
 bar(readiness,'Highest thin-pool data use',pool?.data_pct??null,100,pool?pool.data_pct+'%':'Unknown',pool?.data_pct>=85?'amber':'');
 readiness.append(node('p',healthy?'Host sample '+date(h.generated_at):'Collector not reporting current data.','subtle tiny'));
 const defense=panel('Defense picture','defense'),fw=h.firewall_events||{},counts=fw.counts||{},cs=d.crowdsec||{},en=d.enforcement||{};
 const vals=[['Probe-like HTTP paths',live?t.probe_like_requests:null],['HTTP 401 / 403',live?(t.http_401||0)+(t.http_403||0):null],['CrowdSec alert sample',cs.configured&&!cs.error&&Array.isArray(cs.alerts)?cs.alerts.length:null],['Active decision sample',en.state&&en.state!=='unavailable'&&Array.isArray(en.decisions)?en.decisions.length:null],['Logged UFW blocks',counts.ufw_block],['Routine IGMP candidates',counts.routine_igmp_candidates],['SSH failures',counts.ssh_failed]];
 const max=Math.max(1,...vals.map(x=>n(x[1])||0));for(const [label,value] of vals)bar(defense,label,n(value),max,fmt(value));defense.append(node('p','Different sources and windows; counts are not additive and decisions are not verified blocks.','subtle tiny'));
 const analyst=panel('Jimmy / Situation report','jimmy');
 for(const [label,report,stamp] of [['Command synthesis',ai.command_assessment||{},ai.command_assessment?.time],['Verified security posture',ai,ai.updated_at],['Infrastructure',h.analyst||{},h.analyst?.time]]){analyst.append(node('h3',label),node('p',report.summary||'No completed assessment.','overview-brief'),node('p',(report.state==='stale'||(label==='Infrastructure'&&stamp&&Date.now()/1000-stamp>4500)?'STALE · ':'')+date(stamp),'subtle tiny'));for(const text of (report.recommended_actions||[]).slice(0,2))analyst.append(node('p','• '+text,'overview-action'));}
 const changes=panel('Change watch','investigate'),items=[...(h.changes||[]).map(x=>({time:x.time,label:x.field==='boot'?'Reboot observed':x.field+': '+String(x.before)+' → '+String(x.after)})),...(h.events||[]).map(x=>({time:x.time,label:String(x.kind).replaceAll('_',' ')}))].sort((a,b)=>b.time-a.time).slice(0,5);
 for(const x of items){const row=node('div',null,'overview-change');row.append(node('span',date(x.time),'subtle tiny'),node('strong',x.label));changes.append(row);}
 if(!items.length)changes.append(node('p',healthy?'No recorded changes or events in retained sample.':'Historical evidence unavailable.','subtle'));changes.append(node('p','Records are not necessarily unique incidents.','subtle tiny'));
 grid.append(readiness,defense,analyst,changes);detail.append(grid);
}
window.addEventListener('netsec:status',e=>{status=e.detail;renderGeo();render();});
window.addEventListener('netsec:health',e=>{health=e.detail;render();});
window.addEventListener('netsec:patch',e=>{patch=e.detail;render();});
window.addEventListener('netsec:tab',()=>render());
if(typeof data!=='undefined'&&data){status=data;renderGeo();}
render();
})();
