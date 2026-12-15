/* Authenticated host firewall intelligence; never insert log-derived HTML. */
(() => {
'use strict';
const parent=document.getElementById('hub-tab-defense');
if(!parent)return;
const make=(tag,text='',cls='')=>{
 const node=document.createElement(tag);node.textContent=String(text??'');if(cls)node.className=cls;return node;
};
const panel=make('section','','panel');panel.id='firewallHubPanel';panel.style.marginBottom='15px';
const title=make('h2','Firewall Intelligence · Proxmox host');
const state=make('p','Loading…','subtle tiny');
const refresh=make('button','↻ Refresh','btn');refresh.type='button';
const ask=make('button','✦ Ask Jimmy','btn');ask.type='button';
const controls=make('div','','row');controls.append(refresh,ask);
const body=make('div');panel.append(title,state,controls,body);parent.append(panel);
function table(headers,rows){
 const wrap=make('div','','table-scroll'),t=make('table','','hub-table');
 const head=make('thead'),hr=make('tr');headers.forEach(h=>hr.append(make('th',h)));head.append(hr);t.append(head);
 const tb=make('tbody');for(const row of rows){const tr=make('tr');row.forEach(v=>tr.append(make('td',v??'—')));tb.append(tr);}t.append(tb);wrap.append(t);return wrap;
}
const fmt=t=>Number.isFinite(t)?new Date(t*1000).toLocaleString():'—';
let busy=false,last=0;
async function load(force=false){
 if(busy||(!force&&Date.now()-last<55000))return;busy=true;refresh.disabled=true;
 try{
  const response=await fetch('/api/integrations/firewall?window='+encodeURIComponent(window.netsecPeriod?.()||'24h'),{cache:'no-store',credentials:'same-origin'});
  if(!response.ok)throw new Error('HTTP '+response.status);
  const d=await response.json();body.replaceChildren();
  state.textContent=(d.state||'unavailable').toUpperCase()+' · '+(d.generated_at?'Last export '+fmt(d.generated_at):'Host collector not installed or unavailable');
  body.append(make('p',d.note||'Firewall coverage unavailable.','subtle tiny'));
  if(d.streams)body.append(make('p',Object.entries(d.streams).map(([k,v])=>k+': '+(!v.ok?'unavailable':v.truncated?'truncated':'sample available')).join(' · '),'subtle tiny'));
  if(!['ready','partial'].includes(d.state)){body.append(make('p','No current counts; verify the Proxmox host collector and journal.'));return;}
  const c=d.counts||{},ribbon=make('div','','hub-ribbon');
  for(const [name,value,caption] of [
   ['UFW blocks',d.streams.ufw.ok?c.ufw_block:null,'Sample / '+(d.window||'24h')],
   ['SSH failures',d.streams.ssh.ok?c.ssh_failed:null,'Sample / '+(d.window||'24h')],
   ['SSH acceptances',d.streams.ssh.ok?c.ssh_accepted:null,'Sample / '+(d.window||'24h')],
   ['Port scan candidates',d.streams.ufw.ok?d.scan_candidate_count:null,'Heuristic / 15m']]){
    const card=make('div','','hub-ribbon-card');card.append(make('small',name),make('strong',value??'—'),make('span',caption));ribbon.append(card);
  }
  body.append(ribbon,make('h3','Top blocked destination ports'),table(['Protocol','Port','Logged blocks'],(d.top_ports||[]).map(r=>[r.protocol,r.port,r.count])));
  body.append(make('h3','Source correlation'),make('p',d.correlation_note||'','subtle tiny'),table(['Source IP','UFW','SSH failed','SSH accepted','Nginx top sample','CrowdSec sample'],(d.top_sources||[]).map(r=>[r.ip,r.ufw_block,r.ssh_failed,r.ssh_accepted,r.nginx_top_sample_requests,r.crowdsec_alert_sample])));
  body.append(make('h3','Recent scan-like activity · 8+ distinct ports / 15m'),table(['Source','Destination','Protocol','Distinct ports'],(d.scan_candidates||[]).map(r=>[r.ip,r.destination,r.protocol,r.distinct_ports])));
  body.append(make('h3','Repeated SSH failures · 5+ / 15m'),table(['Source','Failed','Accepted from same IP'],(d.repeated_ssh_failures||[]).map(r=>[r.ip,r.failed,r.accepted])));
  body.append(make('h3','Recent logged events'),table(['Time','Type','Source','Destination','Protocol','Port'],(d.recent_events||[]).map(r=>[fmt(r.time),r.kind,r.ip,r.destination,r.protocol,r.port])));
  last=Date.now();
 }catch(e){state.textContent='Firewall feed unavailable: '+e.message;body.replaceChildren();}
 finally{busy=false;refresh.disabled=false;}
}
refresh.addEventListener('click',()=>load(true));
ask.addEventListener('click',()=>{
 document.querySelector('.nav [data-hub-tab="jimmy"]')?.click();
 const q=document.getElementById('jimmyQuestion');
 if(q){q.value='Analyze recent UFW blocks, scan-like activity, SSH failures and acceptances. Correlate sources where available, distinguish blocked traffic and successful authentication from proven intrusion, and explain coverage gaps.';q.focus();}
});
window.addEventListener('netsec:tab',e=>{if(e.detail==='defense')load();});
document.addEventListener('netsec:period',()=>{last=0;body.replaceChildren();if(!document.getElementById('hub-tab-defense')?.hidden)load(true);});
if(!document.getElementById('hub-tab-defense')?.hidden)load(true);setInterval(()=>{if(!document.getElementById('hub-tab-defense')?.hidden)load();},60000);
})();