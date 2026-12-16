/* Read-only containment state and per-domain reports. No code entry or restoration over HTTP. */
(()=>{
'use strict';
function classify(s){
 const live=s.state==='ready'&&['simulated','armed'].includes(s.mode)&&typeof s.active==='boolean'&&typeof s.rules_loaded==='boolean';
 const active=s.active===true,rules=s.rules_loaded===true,d=s.last_decision;
 if(!live)return active||rules?['danger','LAST KNOWN CONTAINMENT · STATUS UNKNOWN','Host confirmation unavailable. Treat containment as potentially active.']:['unknown','STATUS UNKNOWN','No current host confirmation; do not infer connectivity.'];
 if(active)return rules?['danger','BROKEN ARROW · CONTAINMENT ACTIVE','Latch active; firewall rules reported loaded. End-to-end isolation not verified.']:['danger','CONTAINMENT NOT CONFIRMED','Latch active; firewall enforcement pending or failed. Verify locally immediately.'];
 if(rules)return ['danger','INCONSISTENT HOST STATUS','Rules reported loaded without an active latch. Verify locally.'];
 if(s.mode==='simulated'){
   if(d==='would_activate')return ['warning','SIMULATION · WOULD ACTIVATE','Evidence gate passed in simulation; no real containment is active.'];
   if(d==='simulation_unverified')return ['warning','SIMULATION · REQUEST UNVERIFIED','Evidence gate not satisfied; no real containment is active.'];
   if(d==='restored_disarmed')return ['warning','RESTORED · SIMULATION MODE','Operator restored containment; automatic isolation is disabled.'];
   return ['warning','SIMULATION MODE · NOT ARMED','Automatic network isolation is disabled. No active containment reported.'];
 }
 if(d==='denied_unverified')return ['warning','ARMED · REQUEST DENIED','Independent evidence requirements were not met. No active containment reported.'];
 return ['armed','ARMED · STANDBY','Live mode selected; automatic activation requires independent verified evidence. No active containment reported.'];
}
if(typeof module!=='undefined'&&module.exports){module.exports={classify};return;}
const el=(tag,text,cls)=>{const n=document.createElement(tag);if(text!=null)n.textContent=String(text);if(cls)n.className=cls;return n;};
const overview=document.getElementById('hub-tab-command'),defense=document.getElementById('hub-tab-defense'),jimmy=document.getElementById('hub-tab-jimmy'),main=document.querySelector('main.main');
if(!overview||!defense||!jimmy||!main)return;
const banner=el('section',null,'panel ba-banner ba-unknown'),heading=el('div',null,'ba-heading'),headline=el('strong','STATUS UNKNOWN'),caption=el('p','Host controller not reporting.','subtle tiny'),button=el('button','Containment details','btn');
heading.append(el('small','BROKEN ARROW / EMERGENCY CONTAINMENT'),headline);
headline.setAttribute('role','status');
button.type='button';button.addEventListener('click',()=>document.querySelector('.nav [data-hub-tab="defense"]')?.click());
banner.append(heading,caption,button);main.prepend(banner);
const detail=el('section',null,'panel ba-detail'),body=el('div');detail.append(el('h2','BROKEN ARROW / Emergency containment'),body);defense.prepend(detail);
const domains=el('section',null,'panel ba-domains');jimmy.prepend(domains);
function when(t){if(typeof t!=='number'||!Number.isFinite(t))return 'None recorded';const dt=new Date(t*1000);return Number.isNaN(dt.getTime())?'Unknown':dt.toLocaleString()+' (local)';}
function metric(label,value){const n=el('div',null,'ba-metric');n.append(el('small',label),el('strong',value));return n;}
function render(s){
 const [tone,title,message]=classify(s),fresh=s.state==='ready'&&['simulated','armed'].includes(s.mode)&&typeof s.active==='boolean'&&typeof s.rules_loaded==='boolean';
 const known=v=>typeof v==='boolean';
 const observed=(v,yes,no)=>known(v)?(fresh?'':'Last known: ')+(v?yes:no):'Unknown';
 banner.className='panel ba-banner ba-'+tone;detail.className='panel ba-detail ba-'+tone;
 if(headline.textContent!==title)headline.textContent=title;
 caption.textContent=message;
 const grid=el('div',null,'ba-status-grid');
 const mode=['armed','simulated'].includes(s.mode)?(fresh?'':'Last known: ')+(s.mode==='armed'?'Armed':'Simulation'):'Unknown';
 grid.append(metric('Host controller',fresh?'Reporting':s.state==='stale'?'Stale':'Unavailable / invalid'),metric('Operating mode',mode),metric('Containment latch',observed(s.active,'Active','Inactive')),metric('Isolation rules',observed(s.rules_loaded,'Reported loaded','Not loaded')),metric('Last host report',when(s.time)),metric('Last request',when(s.last_request_time)),metric('Last activation',when(s.activated_at)),metric('Last restoration',when(s.cleared_at)));
 body.replaceChildren(el('strong',title,'ba-detail-verdict'),el('p',message),grid,el('p','Last controller decision: '+(typeof s.last_decision==='string'?s.last_decision.replaceAll('_',' '):'Unknown'),'subtle tiny'),el('p',s.coverage||'Host controller must be installed explicitly.','subtle tiny'),el('p','Rule presence does not prove end-to-end isolation. Automatic activation requires independent evidence detectors; this status feed does not verify detector readiness.','subtle tiny'),el('p','Only the Proxmox operator can restore connectivity using the locally stored recovery code. No recovery action is available through Jimmy or this dashboard.'));
}
let busy=false,last=0,lastReport=null;
render({state:'unavailable'});
async function load(){
 if(busy||Date.now()-last<30000)return;busy=true;last=Date.now();
 const controller=new AbortController(),timeout=setTimeout(()=>controller.abort(),8000);
 try{
  const r=await fetch('/api/integrations/broken-arrow',{credentials:'same-origin',cache:'no-store',signal:controller.signal});
  if(!r.ok)throw Error('Unavailable');
  const s=await r.json();
  if(!s||typeof s!=='object'||!['ready','stale'].includes(s.state))throw Error('Invalid or unavailable report');
  if(['armed','simulated'].includes(s.mode)&&typeof s.active==='boolean'&&typeof s.rules_loaded==='boolean'){lastReport=s;render(s);}
  else throw Error('Invalid report');
 }catch(e){render(lastReport?{...lastReport,state:'unavailable'}:{state:'unavailable'});}
 finally{clearTimeout(timeout);busy=false;}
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

window.addEventListener('netsec:tab',()=>load());
document.addEventListener('visibilitychange',()=>{if(!document.hidden)load();});
setInterval(load,30000);
if(typeof data!=='undefined'&&data)reports(data);
load();
})();
