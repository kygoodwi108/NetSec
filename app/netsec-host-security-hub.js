/* Host Security coverage and searchable, bounded structured events. */
(()=>{
'use strict';
const anchor=document.getElementById('hub-tab-investigate');
if(!anchor)return;
const make=(tag,text='',cls='')=>{const n=document.createElement(tag);n.textContent=String(text??'');if(cls)n.className=cls;return n;};
const panel=make('section','','panel');panel.id='hostSecurityPanel';panel.style.marginBottom='15px';
const heading=make('h2','Host Security · Proxmox and NetSec LXC');
const state=make('p','Loading…','subtle tiny');state.setAttribute('role','status');
const refresh=make('button','↻ Refresh','btn');refresh.type='button';
const ask=make('button','✦ Ask Jimmy','btn');ask.type='button';
const controls=make('div','','row');controls.append(refresh,ask);
const body=make('div');panel.append(heading,state,controls,body);anchor.append(panel);
const labels={pve_management:'Proxmox management journal',pve_proxy:'Proxmox web/API access log',pve_firewall:'Native Proxmox firewall log',privilege:'Linux privilege and local auth',kernel:'Kernel and hardware journal',audit:'Linux auditd log',services:'Host service errors',netsec_lxc:'NetSec LXC service errors',packages:'dpkg package activity',logging:'Boot and logging health'};
const names={pve_auth_failed:'Proxmox auth failed',pve_auth_accepted:'Proxmox auth accepted',pve_task_started:'Proxmox task started',pve_task_failed:'Proxmox task non-OK',pve_task_finished:'Proxmox task OK',pve_http_denied:'Proxmox HTTP denial',pve_http_error:'Proxmox HTTP 5xx',pve_api_write:'Proxmox API write response 2xx',pve_ticket_issued:'Proxmox ticket response 2xx',pve_firewall_drop:'Proxmox firewall drop',pve_firewall_reject:'Proxmox firewall reject',sudo_used:'Sudo use',sudo_denied:'Sudo denial',account_change:'Account change',local_auth_failed:'Local auth failure',apparmor_denied:'AppArmor denial',oom_kill:'OOM event',storage_error:'Storage error',kernel_fault:'Kernel / hardware fault',audit_denied:'Audit denial',audit_auth_failed:'Audit auth failure',audit_config_change:'Audit config change',security_service_error:'Security service error',management_service_error:'Management service error',backup_service_error:'Backup service error',netsec_service_error:'NetSec service error',package_installed:'Package install',package_removed:'Package removal / purge',package_upgraded:'Package upgrade',log_loss_warning:'Log loss / suppression warning',host_startup:'Host startup marker',host_shutdown:'Host shutdown marker'};
const fmt=t=>Number.isFinite(t)?new Date(t*1000).toLocaleString():'—';
function table(headers,rows){
 const wrap=make('div','','table-scroll'),t=make('table','','hub-table'),head=make('thead'),h=make('tr');
 headers.forEach(x=>h.append(make('th',x)));head.append(h);t.append(head);
 const b=make('tbody');for(const row of rows){const tr=make('tr');row.forEach(v=>tr.append(make('td',v??'—')));b.append(tr);}
 t.append(b);wrap.append(t);return wrap;
}
let busy=false,last=0,data=null,chosen='all',query='';
function render(){
 const d=data;body.replaceChildren();
 state.textContent=(d.state||'unavailable').toUpperCase()+' · '+(d.generated_at?'Last export '+fmt(d.generated_at):'Host collector upgrade required');
 body.append(make('p',d.note||'Coverage unavailable.','subtle tiny'));
 if(d.streams)body.append(make('h3','Log coverage'),table(['Source','Status'],Object.entries(d.streams).map(([k,v])=>[labels[k]||k,{sampled:'Sample read',truncated:'Bounded / partial',not_present:'File not present',unavailable:'Unavailable'}[v]||v])));
 if(!['ready','partial'].includes(d.state)){body.append(make('p','No current counts. Upgrade or check the host collector; no data is not zero events.'));return;}
 const c=d.counts||{},recent=d.recent_counts||{},ribbon=make('div','','hub-ribbon');
 for(const [label,keys] of [
 ['Proxmox auth failures',['pve_auth_failed']],['Proxmox firewall blocks',['pve_firewall_drop','pve_firewall_reject']],
 ['Kernel / storage alerts',['oom_kill','storage_error','kernel_fault']],
 ['Service error events',['security_service_error','management_service_error','backup_service_error','netsec_service_error']]]){
   const values=keys.map(k=>c[k]);const present=values.filter(Number.isFinite);
   const card=make('div','','hub-ribbon-card');card.append(make('small',label),make('strong',present.length?present.reduce((a,b)=>a+b,0):'—'),make('span',present.length<keys.length?(d.window||'24h')+' · partial coverage':(d.window||'24h')+' · sample'));ribbon.append(card);
 }
 body.append(ribbon,make('h3','Event counts'),table(['Event class',(d.window||'24h')+' sample','Last 15 min'],Object.keys(names).map(k=>[names[k],c[k],recent[k]])));
 body.append(make('h3','Top logged IPs'),table(['Source IP','Event','Count'],(d.top_sources||[]).map(r=>[r.ip,names[r.kind]||r.kind,r.count])));
 const bar=make('div','','row'),select=make('select','','search'),input=make('input','','search');input.type='search';input.placeholder='Filter IP / event / service';input.setAttribute('aria-label','Search host security events');
 select.setAttribute('aria-label','Filter event class');for(const [k,v] of [['all','All event classes'],...Object.entries(names)]){const o=make('option',v);o.value=k;select.append(o);}
 select.value=chosen;input.value=query;bar.append(select,input);
 const results=make('div'),caption=make('p','','subtle tiny');
 function filter(){
   chosen=select.value;query=input.value;const q=query.trim().toLowerCase();
   const rows=(d.recent_events||[]).filter(r=>(chosen==='all'||r.kind===chosen)&&(!q||[r.ip,r.destination,r.detail,names[r.kind]].join(' ').toLowerCase().includes(q)));
   caption.textContent=rows.length+' displayed from latest '+(d.recent_events||[]).length+' events; filter applies to this bounded sample.';
   results.replaceChildren(table(['Time','Event','Source','Destination','Port','Service / task'],rows.map(r=>[fmt(r.time),names[r.kind]||r.kind,r.ip,r.destination,r.port,r.detail])));
 }
 select.addEventListener('change',filter);input.addEventListener('input',filter);
 body.append(make('h3','Recent host events'),bar,caption,results);filter();
}
async function load(force=false){
 if(busy||(!force&&Date.now()-last<55000))return;busy=true;refresh.disabled=true;
 try{const r=await fetch('/api/integrations/host-security?window='+encodeURIComponent(window.netsecPeriod?.()||'24h'),{cache:'no-store',credentials:'same-origin'});if(!r.ok)throw new Error('HTTP '+r.status);data=await r.json();render();last=Date.now();}
 catch(e){state.textContent='Host security feed unavailable: '+e.message;body.replaceChildren();}
 finally{busy=false;refresh.disabled=false;}
}
refresh.addEventListener('click',()=>load(true));
ask.addEventListener('click',()=>{document.querySelector('.nav [data-hub-tab="jimmy"]')?.click();const q=document.getElementById('jimmyQuestion');if(q){q.value='Review host security: Proxmox authentication, native firewall, tasks, privilege and audit, kernel/storage, security services and NetSec LXC. Distinguish actual observations from missing coverage and authorized activity; prioritize recent actionable findings.';q.focus();}});
window.addEventListener('netsec:tab',e=>{if(e.detail==='investigate')load();});
document.addEventListener('netsec:period',()=>{last=0;body.replaceChildren();if(!document.getElementById('hub-tab-investigate')?.hidden)load(true);});
if(!document.getElementById('hub-tab-investigate')?.hidden)load(true);setInterval(()=>{if(!document.getElementById('hub-tab-investigate')?.hidden)load();},60000);
})();