/* Read-only containment state and per-domain reports. No code entry or restoration over HTTP. */
(()=>{
'use strict';
function classify(s){
 const known=s&&typeof s==='object'?s:{};
 const live=known.state==='ready'&&['armed','simulated'].includes(known.mode)&&typeof known.active==='boolean';
 const active=known.active===true, loaded=known.rules_loaded===true;
 const readiness=known.mode==='armed'?'ARMED':known.mode==='simulated'?'SIMULATION / NOT ARMED':'UNKNOWN';
 const decision=typeof known.last_decision==='string'?known.last_decision.replaceAll('_',' '):'No decision reported';
 const evidence=known.last_decision==='simulation_unverified'||known.last_decision==='denied_unverified'?'Request lacked verified independent evidence.':known.last_decision==='would_activate'?'Simulation passed the evidence gate; no activation.':null;
 if(!live)return {label:'OFFLINE / UNKNOWN',tone:active?'bad':'muted',caption:active?'Last known latch ACTIVE; current enforcement unknown. Do not infer connectivity.':'No current host confirmation; do not infer connectivity.',readiness:'UNKNOWN',activation:active?'UNKNOWN — LAST KNOWN ACTIVE':'UNKNOWN',verification:'UNKNOWN',decision};
 if((active&&!loaded&&known.last_decision!=='activation_pending')||known.last_decision==='enforcement_error'||(!active&&loaded))return {label:'CONTAINMENT FAILURE',tone:'bad',caption:'Reported latch and rule state do not establish enforcement. Verify locally.',readiness,activation:active?'LATCHED':'NOT LATCHED',verification:'FAILED / UNCONFIRMED',decision};
 if(active)return {label:loaded?'BROKEN ARROW — ACTIVE':'BROKEN ARROW — ACTIVATING',tone:'bad',caption:loaded?'Latch active; rules reported loaded. End-to-end isolation remains unverified.':'Latch active; rule enforcement pending or unconfirmed.',readiness,activation:'LATCHED',verification:loaded?'RULES LOADED — ISOLATION UNVERIFIED':'RULES NOT CONFIRMED',decision};
 if(known.mode==='simulated')return {label:'SIMULATION — NOT ARMED',tone:'warn',caption:evidence||'Automatic containment is not armed. No active latch reported.',readiness,activation:'INACTIVE',verification:'LIVE ISOLATION UNVERIFIED',decision};
 return {label:'ARMED — STANDBY',tone:'warn',caption:evidence||'Automatic containment armed; no active latch reported. Live isolation is not independently verified.',readiness,activation:'INACTIVE',verification:'OPERATOR TOPOLOGY ATTESTATION ONLY',decision};
}
if(typeof module==='object'&&module.exports){module.exports=classify;return;}
const el=(tag,text,cls)=>{const n=document.createElement(tag);if(text!=null)n.textContent=String(text);if(cls)n.className=cls;return n;};
const overview=document.getElementById('hub-tab-command'),defense=document.getElementById('hub-tab-defense'),jimmy=document.getElementById('hub-tab-jimmy');
if(!overview||!defense||!jimmy)return;
const banner=el('section',null,'panel ba-banner'),headline=el('strong','BROKEN ARROW / UNKNOWN'),caption=el('p','Host controller not reporting.','subtle tiny'),button=el('button','Containment status','btn');
button.type='button';button.addEventListener('click',()=>document.querySelector('.nav [data-hub-tab="defense"]')?.click());
banner.append(headline,caption,button);overview.prepend(banner);
const detail=el('section',null,'panel ba-detail'),body=el('div');detail.append(el('h2','BROKEN ARROW / Emergency containment'),body);defense.prepend(detail);
const domains=el('section',null,'panel ba-domains');jimmy.prepend(domains);
function when(t){if(typeof t!=='number')return '—';return new Date(t*1000).toISOString().slice(0,19)+'Z';}
function render(s){
 const view=classify(s);
 headline.textContent=view.label;
 banner.classList.remove('ba-ok','ba-warn','ba-bad','ba-muted','ba-active');
 banner.classList.add('ba-'+view.tone);
 if(s.active===true)banner.classList.add('ba-active');
 caption.textContent=view.caption;
 const summary=el('strong',view.label,'ba-state '+view.tone);
 summary.setAttribute('role','status');
 const grid=el('div',null,'ba-status-grid');
 for(const [name,value] of [['Readiness',view.readiness],['Activation',view.activation],['Verification',view.verification]]){
  const item=el('div',null,'ba-status-item');item.append(el('span',name,'subtle tiny'),el('strong',value));grid.append(item);
 }
 body.replaceChildren(summary,el('p',view.caption),grid,el('p','Last controller decision: '+view.decision,'subtle tiny'),el('p','Last host report: '+when(s.time),'subtle tiny'),el('p',s.coverage||'Host controller must be installed explicitly.','subtle tiny'),el('p','Only the Proxmox operator can restore connectivity using the locally stored recovery code. No recovery action is available through Jimmy or this dashboard.'));
}
let busy=false,last=0,lastReport={};
async function load(){
 if(busy||Date.now()-last<30000)return;busy=true;
 try{const r=await fetch('/api/integrations/broken-arrow',{credentials:'same-origin',cache:'no-store'});if(!r.ok)throw Error('Unavailable');lastReport=await r.json();render(lastReport);last=Date.now();}
 catch(e){render({...lastReport,state:'unavailable'});}
 finally{busy=false;}
}
function reports(d){
 const a=d.ai||{},progress=a.domain_progress||{},items=progress.domains||a.domain_reports||{},command=progress.state==='running'?{}:progress.command||a.command_assessment||{};
 domains.replaceChildren(el('h2','Jimmy / Independent domain assessments'),el('p','Cycle: '+String(progress.state||a.state||'unavailable').toUpperCase()+' · '+Object.keys(items).length+' / 5 domain reports','subtle tiny'));
 const summary=el('div',null,'ba-domain-grid');
 for(const key of ['defense','infrastructure','services','intelligence','investigations']){
  const r=items[key]||{},card=el('article',null,'ba-domain');card.append(el('h3',key.toUpperCase()),el('strong',String(r.severity||'unknown').toUpperCase()),el('p',r.summary||'No completed domain report'),el('p',String(progress.state==='stale'?'stale':r.state||'unavailable').toUpperCase()+' · '+when(r.time),'subtle tiny'));
  for(const action of (r.recommended_actions||[]).slice(0,3))card.append(el('p',action,'subtle tiny'));summary.append(card);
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
