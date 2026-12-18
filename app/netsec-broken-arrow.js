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
function when(t){if(typeof t!=='number')return '—';return new Date(t*1000).toISOString().slice(0,19)+'Z';}
function render(s){
 const live=s.state==='ready',active=s.active===true;
 headline.textContent='BROKEN ARROW / '+(active?(live?'LATCHED':'LAST KNOWN LATCHED · STALE'):live?String(s.mode).toUpperCase():'UNKNOWN');
 banner.classList.toggle('ba-active',active);
 caption.textContent=live?(active?(s.rules_loaded?'Containment rules reported loaded. Verify isolation locally.':'Latch active; rule enforcement not confirmed.'):String(s.last_decision||'No containment request').replaceAll('_',' ')):'No current host confirmation; do not infer connectivity.';
 body.replaceChildren(el('p',caption.textContent),el('p','Last host report: '+when(s.time),'subtle tiny'),el('p',s.coverage||'Host controller must be installed explicitly.','subtle tiny'),el('p','Only the Proxmox operator can restore connectivity using the locally stored recovery code. No recovery action is available through Jimmy or this dashboard.'));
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
