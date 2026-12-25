/* Read-only containment state and per-domain reports. No code entry or restoration over HTTP. */
(()=>{
'use strict';
const el=(tag,text,cls)=>{const n=document.createElement(tag);if(text!=null)n.textContent=String(text);if(cls)n.className=cls;return n;};
const overview=document.getElementById('hub-tab-command'),defense=document.getElementById('hub-tab-defense'),jimmy=document.getElementById('hub-tab-jimmy');
if(!overview||!defense||!jimmy)return;
const banner=el('section',null,'panel ba-banner'),headline=el('strong','BROKEN ARROW / UNKNOWN'),caption=el('p','Host controller not reporting.','subtle tiny'),button=el('button','Containment status','btn');
button.type='button';button.addEventListener('click',()=>document.querySelector('.nav [data-hub-tab="defense"]')?.click());
banner.append(headline,caption,button);overview.prepend(banner);
const detail=el('section',null,'panel ba-detail'),body=el('div');detail.append(el('h2','BROKEN ARROW / Emergency containment'),body);defense.prepend(detail);
const domains=el('details',null,'panel ba-domains');jimmy.append(domains);
function when(t){if(typeof t!=='number'||!Number.isFinite(t))return '—';const date=new Date(t*1000);return Number.isNaN(date.getTime())?'—':date.toISOString().slice(0,19)+'Z';}
function ageText(seconds){
 if(typeof seconds!=='number'||!Number.isFinite(seconds)||seconds<0)return 'Time unknown';
 if(seconds<60)return 'Just now';
 if(seconds<3600)return Math.floor(seconds/60)+' min ago';
 if(seconds<86400)return Math.floor(seconds/3600)+' hr ago';
 const days=Math.floor(seconds/86400);return days+' day'+(days===1?'':'s')+' ago';
}
const decisionLabels={simulation_unverified:'Simulation: independent evidence insufficient',would_activate:'Simulation: evidence gate passed; no isolation applied',denied_unverified:'Request denied: independent evidence insufficient',initialized:'Controller initialized',restored_disarmed:'Restored and disarmed',enforcement_error:'Host enforcement error',active:'Containment reported active',activation_pending:'Activation pending',simulated:'Simulation mode selected',armed:'Armed mode selected'};
function render(s){
 const live=s.state==='ready',active=s.active===true,known=s.active===true||s.active===false;
 const mode=s.mode==='simulated'?'Simulation':s.mode==='armed'?'Armed':'Unknown';
 const conflict=live&&!active&&s.rules_loaded===true;
 const state=live?(active?'LATCHED':conflict?'RULE STATE INCONSISTENT':'INACTIVE'):known?(active?'LAST KNOWN LATCHED · STALE':'LAST KNOWN INACTIVE · STALE'):'UNKNOWN';
 const rules=live?(s.rules_loaded===true?'Reported loaded':s.rules_loaded===false?'Not loaded':'Unknown'):'Not currently verified';
 const req=s.current_request||{};
 const requestLabel=({requested:'Fresh advisory request (not activation)',none:'None',expired:'No fresh request · prior request file expired',unknown:'Unknown / unavailable'})[req.state]||'Unknown / unavailable';
 headline.textContent='BROKEN ARROW / '+state;
 banner.classList.toggle('ba-active',active);
 banner.classList.toggle('ba-unknown',!live||conflict);
 caption.textContent=!live?'Host report stale or unavailable. Do not infer connectivity.':conflict?'Host reports an inactive latch but loaded rules; verify locally.':active?(s.rules_loaded?'Rules reported loaded; verify isolation locally.':'Latch active; rules not confirmed.'):(mode+' mode · '+(s.rules_loaded===false?'No containment rules reported loaded':'Review rule status'));
 const latest=el('dl',null,'ba-status-grid');
 function field(label,value){const pair=el('div');pair.append(el('dt',label),el('dd',value));latest.append(pair);}
 field('Containment',state);field('Mode',mode+(live?'':' (last known)'));field('Rules',rules);field('Current Jimmy request',requestLabel);
 field('Host report',when(s.time));
 field('Last host-evaluated request',typeof s.last_request_time==='number'?when(s.last_request_time)+' · '+ageText(s.last_request_age_seconds):'None recorded');
 field('Last decision (historical)',decisionLabels[s.last_decision]||'Unknown');
 body.replaceChildren(latest);
 if(typeof req.time==='number')body.append(el('p','Latest Jimmy request file: '+when(req.time),'subtle tiny'));
 if(s.coverage)body.append(el('p','Configured containment scope (only when applied): '+s.coverage,'subtle tiny'));
 body.append(el('p','Recovery is local to the Proxmox host; no Jimmy or dashboard restore action.','subtle tiny'));
}

let busy=false,last=0;
async function load(){
 if(busy||Date.now()-last<30000)return;busy=true;
 try{const r=await fetch('/api/integrations/broken-arrow',{credentials:'same-origin',cache:'no-store'});if(!r.ok)throw Error('Unavailable');render(await r.json());last=Date.now();}
 catch(e){render({state:'unavailable'});}
 finally{busy=false;}
}
function reports(d){
 const a=d.ai||{},progress=a.domain_progress||{},items=progress.domains||a.domain_reports||{},command=progress.state==='running'?{}:progress.command||a.command_assessment||{};
 domains.replaceChildren(el('summary','Independent assessments · '+Object.keys(items).length+' / 5'),el('p','Cycle: '+String(progress.state||a.state||'unavailable').toUpperCase(),'subtle tiny'));
 const summary=el('div',null,'ba-domain-grid');
 for(const key of ['defense','infrastructure','services','intelligence','investigations']){
  const r=items[key]||{},card=el('article',null,'ba-domain '+(['green','amber','red'].includes(r.severity)?r.severity:'unknown'));card.append(el('h3',key.toUpperCase()),el('strong',String(r.severity||'unknown').toUpperCase()),el('p',r.summary||'No completed domain report'),el('p',String(progress.state==='stale'?'stale':r.state||'unavailable').toUpperCase()+' · '+when(r.time),'subtle tiny'));
  if(key==='infrastructure'&&r.severity_basis==='deterministic_host_readiness')card.append(el('p','Host readiness · Jimmy advisory: '+String(r.model_severity||'unknown').toUpperCase()+(r.model_severity!==r.severity?' (verify discrepancy)':''),'subtle tiny'));
  if(r.recommended_actions?.length){const more=el('details');more.append(el('summary','Recommended checks'));for(const action of r.recommended_actions.slice(0,3))more.append(el('p',action,'subtle tiny'));card.append(more);}summary.append(card);
 }
 domains.append(summary,el('h3','COMMAND ASSESSMENT'),el('p',command.summary||'Awaiting synthesis'),el('p',String(command.state||'unavailable').toUpperCase()+' · '+when(command.time),'subtle tiny'));
 for(const action of command.recommended_actions||[])domains.append(el('p',action));
}
window.addEventListener('netsec:status',e=>reports(e.detail));
window.addEventListener('netsec:tab',e=>{if(['command','defense'].includes(e.detail))load();});
setInterval(()=>{if(!overview.hidden||!defense.hidden)load();},30000);
if(typeof data!=='undefined'&&data)reports(data);
if(!overview.hidden||!defense.hidden)load();
})();
