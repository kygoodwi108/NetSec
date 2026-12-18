/* Signal-first workspace and IP investigation drawer. Existing high-detail tools remain available. */
(()=>{
'use strict';
const $=id=>document.getElementById(id), make=(tag,text='',cls='')=>{const n=document.createElement(tag);n.textContent=String(text??'');if(cls)n.className=cls;return n;};
const tab=key=>$('hub-tab-'+key), allTabs=()=>[...document.querySelectorAll('.hub-tab')];
const fmt=n=>Number.isFinite(Number(n))&&n!==null?Number(n).toLocaleString():'—';
const when=t=>{if(!t)return '—';const d=new Date(typeof t==='number'?t*1000:t);return Number.isNaN(d.getTime())?'—':d.toLocaleString();};
const button=(label,fn,cls='btn')=>{const b=make('button',label,cls);b.type='button';b.addEventListener('click',fn);return b;};
const group=(parent,title,nodes)=>{nodes=nodes.filter(n=>n&&n.parentElement);if(!nodes.length)return null;const d=make('details','','ns-disclosure');d.append(make('summary',title));parent.append(d);for(const n of nodes)d.append(n);return d;};
const byTitle=(parent,title)=>[...parent.querySelectorAll('article.panel,section.panel')].find(n=>n.querySelector('h2,h3')?.textContent===title);
// Move the existing surfaces, don't duplicate or delete operational data/actions.
function layout(){
 const overview=tab('command'),defense=tab('defense'),intel=tab('intel'),investigate=tab('investigate'),services=tab('services'),jimmy=tab('jimmy');
 if(!overview||!defense||!intel||!investigate||!services||!jimmy)return;
 group(overview,'Resource, defense and analyst detail',[$('overviewDetails'),$('jimmyCommandSummary')]);
 group(overview,'Geographic traffic map',[$('geography')]);
 group(defense,'Sensor health and detailed firewall evidence',[defense.querySelector('section.grid.hero'),$('firewallHubPanel')]);
 group(defense,'Observed probe requests',[$('recentProbes')?.closest('article')]);
 group(defense,'Manual IP controls',[defense.querySelector('.v36-tools')]);
 const det=$('crowdsecRows')?.closest('article'),blocked=$('v36Blocked');
 if(det){det.classList.add('ns-key-table');defense.prepend(det);}
 if(blocked)group(defense,'Recent observed denies and active decisions',[blocked]);
 const inventory=$('v38Hub'),intelPanel=$('intelSection');
 if(inventory){
   inventory.classList.add('ns-primary-sources');intel.prepend(inventory);
   const h=inventory.querySelector('h3');if(h)h.textContent='Observed sources';
   const desc=inventory.querySelector('.v38-meta');if(desc)desc.textContent='Select an IP to inspect requests and ask Jimmy.';
 }
 group(intel,'Traffic totals and geographic distribution',[$('intelligenceGeography'),intel.querySelector('section.grid.metrics')]);
 const old=[...intel.children].filter(n=>n!==inventory&&!(n.tagName==='DETAILS')&&n.id!=='intelSection'&&!n.classList.contains('health-linked'));
 group(intel,'Detailed response and source analytics',old);
 group(intel,'Saved labels and manual overrides',[intelPanel]);
 group(investigate,'Host-security journal and coverage',[$('hostSecurityPanel')]);
 // Leave the HTTP event table readily visible; secondary evidence stays available.
 group(services,'Technical host and runtime evidence',[services.querySelector('.health-linked')]);
 group(defense,'Host firewall and defense history',[defense.querySelector('.health-linked')]);
 group(investigate,'Infrastructure event history',[investigate.querySelector('.health-linked')]);
 group(jimmy,'Infrastructure analyst evidence',[jimmy.querySelector('.health-linked')]);
 group(jimmy,'Full assessment and verification',[$('aiSection')]);
 const ws=$('jimmyWorkspace');if(ws)jimmy.prepend(ws);
 const label=$('hubOpenConnections');if(label)label.textContent='Inspect sources';
}
layout();

// Deterministic health strip is outside the tabs and independent of expensive status and AI refresh.
const main=document.querySelector('main')||tab('command')?.parentElement;
const strip=make('section','','ns-enforcement');strip.id='nsEnforcement';strip.setAttribute('role','status');strip.setAttribute('aria-live','polite');
const dot=make('span','','ns-health-dot'),title=make('strong','Checking defense…'),sub=make('span','Waiting for deterministic monitor','ns-enforcement-caption');
const left=make('div','','ns-enforcement-main');left.append(dot,title,sub);
const last=make('span','—','ns-enforcement-last');
const history=make('details','','ns-enforcement-history');history.append(make('summary','History'));
const historyBody=make('div','','ns-history-body');history.append(historyBody);
strip.append(left,last,history);
if(main){const first=tab('command');if(first?.parentElement)first.before(strip);else main.prepend(strip);}
let lastHealth=null,healthBusy=false;
function renderHealth(d){
 const c=d?.current||{},level=['green','amber','red','unknown'].includes(c.level)?c.level:'unknown';
 strip.dataset.level=level;title.textContent=({green:'Defense sync: current',amber:'Defense sync: delayed',red:'Defense sync: FAILED',unknown:'Defense sync: unknown'})[level];
 sub.textContent=c.reason||'Monitor unavailable';last.textContent='Last API pull '+when(c.last_pull);
 const nav=document.querySelector('[data-hub-tab="defense"]');if(nav){nav.dataset.enforcement=level;nav.title=title.textContent;}
 // An AI "low risk" may still be legitimate as traffic observation; never label defense healthy when red.
 historyBody.replaceChildren(make('strong','Enforcement history'),make('p','Observed red-to-red sample intervals: '+(d.confirmed_red_seconds==null?'—':Math.floor(d.confirmed_red_seconds/60)+'m '+Math.floor(d.confirmed_red_seconds%60)+'s'),'subtle tiny'));
 for(const x of [...(d.history||[])].reverse().slice(0,8)){
   const row=make('div','','ns-event-row');row.dataset.level=x.level;row.append(make('b',x.kind==='recovered'?'Recovered':String(x.level).toUpperCase()),make('span',x.reason),make('small',when(x.at)));historyBody.append(row);
 }
 if(!(d.history||[]).length)historyBody.append(make('p','No retained transitions.','subtle tiny'));
 lastHealth=d;
}
async function health(){
 if(healthBusy||document.hidden)return;healthBusy=true;
 try{const r=await fetch('/api/enforcement-health',{credentials:'same-origin',cache:'no-store'});if(!r.ok)throw Error();renderHealth(await r.json());}
 catch(e){renderHealth({current:{level:'unknown',reason:'Cannot reach the independent monitor'},history:lastHealth?.history||[]});}
 finally{healthBusy=false;}
}
window.addEventListener('netsec:status',e=>{if(e.detail.enforcement_health&&!lastHealth)renderHealth(e.detail.enforcement_health);});
health();setInterval(health,15000);document.addEventListener('visibilitychange',()=>{if(!document.hidden)health();});

// Source detail overlay: native dialog has focus trapping and Escape; page/tab stays intact.
const dialog=make('dialog','','ns-drawer');dialog.id='nsSourceDrawer';dialog.setAttribute('aria-labelledby','nsSourceTitle');
const top=make('header','','ns-drawer-top'),identity=make('div'),ipTitle=make('h2','Source','ns-source-title');ipTitle.id='nsSourceTitle';
const subtitle=make('p','Source investigation','subtle tiny'),close=button('Close ×',()=>dialog.close(),'btn ns-close');
identity.append(ipTitle,subtitle);top.append(identity,close);
const controls=make('div','','ns-drawer-controls'),period=make('select'),status=make('select'),search=make('input');period.setAttribute('aria-label','Source time window');status.setAttribute('aria-label','HTTP status filter');search.type='search';search.placeholder='Filter request paths';search.setAttribute('aria-label','Filter request paths');search.maxLength=100;
for(const v of ['1h','24h','7d','14d']){const o=make('option',v);o.value=v;period.append(o);}
for(const v of ['all','2xx','3xx','4xx','5xx']){const o=make('option',v==='all'?'All HTTP':v);o.value=v;status.append(o);}
const ai=make('section','','ns-source-ai');ai.setAttribute('aria-live','polite');
const metrics=make('section','','ns-source-metrics'),chart=make('div','','ns-source-chart');chart.setAttribute('aria-label','Request count by hour');
const http=make('section','','ns-source-requests'),httpHeader=make('div','','ns-section-header'),httpTitle=make('h3','HTTP requests'),coverage=make('span','—','subtle tiny');httpHeader.append(httpTitle,coverage);
const tableWrap=make('div','','table-scroll ns-request-scroll'),table=make('table','','ns-request-table'),thead=make('thead'),hr=make('tr');
for(const v of ['Time','Method','Path','HTTP','Bytes'])hr.append(make('th',v));thead.append(hr);const rows=make('tbody');table.append(thead,rows);tableWrap.append(table);
const nav=make('div','','ns-drawer-pagination'),count=make('span','—','subtle tiny'),prev=button('Previous',()=>{if(offset>0){offset=Math.max(0,offset-100);loadPage();}}),next=button('Next',()=>{if(nextOffset!=null){offset=nextOffset;loadPage();}});
nav.append(prev,count,next);
const other=make('details','','ns-disclosure ns-other-evidence');other.append(make('summary','Firewall, authentication & CrowdSec evidence'));const otherBody=make('div');other.append(otherBody);
const filterbar=make('div','','ns-drawer-filters');filterbar.append(status,search);
const exportBtn=button('Export page',()=>exportPage());filterbar.append(exportBtn);
http.append(httpHeader,filterbar,tableWrap,nav);
controls.append(period,button('Refresh',()=>loadSource()));
dialog.append(top,controls,ai,metrics,chart,http,other);document.body.append(dialog);
let currentIP='',offset=0,nextOffset=null,generation=0,pageSerial=0,aiSerial=0,abort=null,pageAbort=null,requestAI=null,returnFocus=null,visibleRows=[],inputTimer;
function endpoint(path,params){return path+'?'+new URLSearchParams(params).toString();}
function badge(label,value){const cell=make('div','','ns-source-kpi');cell.append(make('small',label),make('strong',value));return cell;}
const codeClass=v=>Math.floor(Number(v)/100)===2?'ok':Math.floor(Number(v)/100)===4?'warn':Math.floor(Number(v)/100)===5?'bad':'';
function showRows(t){
 visibleRows=t.records||[];rows.replaceChildren();for(const item of visibleRows){
   const row=make('tr');row.append(make('td',when(item.at)),make('td',item.method,'ns-method'),make('td',item.path,'ns-request-path'),make('td',item.status,'ns-http-code '+codeClass(item.status)),make('td',fmt(item.bytes)));rows.append(row);
 }
 if(!visibleRows.length){const tr=make('tr'),cell=make('td','No matching recorded requests.');cell.colSpan=5;tr.append(cell);rows.append(tr);}
 nextOffset=t.next_offset;prev.disabled=offset===0;next.disabled=nextOffset==null;exportBtn.disabled=!visibleRows.length;
 count.textContent=(t.matching_records?fmt(offset+1)+'–'+fmt(offset+visibleRows.length)+' / '+fmt(t.matching_records):'0 matches');
 const c=t.coverage||{};coverage.textContent=(c.complete?'Bounded log sample':'Partial / unavailable')+' · '+fmt(c.log_files_readable)+' files';coverage.title=c.note||'';
}
function showSummary(d){
 const t=d.traffic,s=t.summary||{},sc=s.status_classes||{};
 subtitle.textContent=(d.country||'Country unknown')+' · '+period.value+(d.manual?.status?' · Operator: '+d.manual.status:'');
 const val=n=>t.coverage?.log_files_readable?fmt(n):'—';
 metrics.replaceChildren(badge('Requests',val(s.requests)),badge('2xx',val(sc['2xx']||0)),badge('4xx',val(sc['4xx']||0)),badge('5xx',val(sc['5xx']||0)),badge('Probe-like',val(s.probe_like)));
 chart.replaceChildren();const hours=s.hours||[],max=Math.max(1,...hours.map(x=>x.count));const bars=make('div','','ns-chart-bars');
 for(const h of hours.slice(-336)){const b=make('span','','ns-chart-bar');b.style.height=Math.max(3,h.count/max*100)+'%';b.title=when(h.hour)+' · '+h.count+' requests';bars.append(b);}
 chart.append(make('small',hours.length?'Observed requests by hour':'No hourly data','subtle tiny'),bars);
 const fs=d.firewall||{},hs=d.host_security||{};otherBody.replaceChildren();
 for(const [label,feed,items] of [['Host firewall',fs,d.firewall_events],['Host security',hs,d.host_events]]){
   const sect=make('section');sect.append(make('h4',label+' · '+String(feed.state||'unknown')));
   for(const [k,v] of Object.entries(feed.counts||{}).filter(x=>typeof x[1]==='number'&&x[1]>0))sect.append(make('p',k.replaceAll('_',' ')+': '+fmt(v),'subtle tiny'));
   for(const e of (items||[]).slice(0,30))sect.append(make('div',when(e.time)+' · '+String(e.kind||'event').replaceAll('_',' ')+' '+(e.port?'port '+e.port:''),'ns-source-event'));
   if(!(items||[]).length)sect.append(make('p','No matching retained event sample.','subtle tiny'));
   otherBody.append(sect);
 }
 const cs=make('section');cs.append(make('h4','CrowdSec · '+d.alert_state),make('p','Decision export: '+String(d.decision_state||'unknown'),'subtle tiny'));
 for(const a of d.alerts||[])cs.append(make('div',when(a.time)+' · '+a.scenario,'ns-source-event'));
 for(const a of d.decisions||[])cs.append(make('div','Active decision: '+a.type+' · '+a.reason+' · '+a.duration,'ns-source-event'));
 if(!d.alerts?.length&&!d.decisions?.length)cs.append(make('p','No matching alerts or decisions in the available sample.','subtle tiny'));
 otherBody.append(cs);
}
function showAI(result){
 ai.replaceChildren();const head=make('div','','ns-section-header');head.append(make('h3','Jimmy · Source assessment'),make('span',String(result.confidence||result.state||'').toUpperCase(),'ns-label'));ai.append(head);
 ai.append(make('p',result.summary||'Assessment unavailable.'));
 if(result.next_check)ai.append(make('p','Next: '+result.next_check,'ns-next-check'));
 const foot=make('div','','ns-section-header');foot.append(make('small',result.assessed_at?(result.evidence_changed?'Earlier evidence · ':'')+when(result.assessed_at):'Advisory only','subtle tiny'));
 const ask=button('Ask again',()=>assess());foot.append(ask);ai.append(foot);
}
async function assess(){
 requestAI?.abort();requestAI=new AbortController();const id=++aiSerial,ip=currentIP,w=period.value;
 showAI({state:'working',summary:'Jimmy is reviewing the selected source. You can inspect the evidence while he works.'});
 const ask=ai.querySelector('button');if(ask)ask.disabled=true;
 try{const r=await fetch('/api/source-assessment',{method:'POST',credentials:'same-origin',cache:'no-store',
   headers:{'Content-Type':'application/json','X-NetSec-Action':'dashboard'},body:JSON.stringify({ip,window:w}),signal:requestAI.signal});
   const d=await r.json();if(id!==aiSerial||!dialog.open)return;if(!r.ok||!d.ok)throw Error(d.error||'Assessment unavailable');showAI(d);
 }catch(e){if(id===aiSerial&&dialog.open&&e.name!=='AbortError')showAI({state:'unavailable',summary:'Assessment unavailable. '+e.message});}
}
async function loadSource(){
 const id=++generation;abort?.abort();pageAbort?.abort();requestAI?.abort();aiSerial++;pageSerial++;abort=new AbortController();
 offset=0;visibleRows=[];rows.replaceChildren();metrics.replaceChildren();chart.replaceChildren();otherBody.replaceChildren();
 coverage.textContent='Loading evidence…';count.textContent='—';prev.disabled=next.disabled=exportBtn.disabled=true;
 showAI({state:'waiting',summary:'Loading current evidence…'});
 try{
   const res=await fetch(endpoint('/api/source-detail',{ip:currentIP,window:period.value}),{credentials:'same-origin',cache:'no-store',signal:abort.signal});
   const d=await res.json();if(id!==generation||!dialog.open)return;if(!res.ok||!d.ok)throw Error(d.error||'Evidence unavailable');
   showSummary(d);if(status.value==='all'&&!search.value){showRows(d.traffic);/* first page is 100 */}else loadPage();
   assess();
 }catch(e){if(id===generation&&dialog.open&&e.name!=='AbortError'){coverage.textContent=e.message;showAI({state:'unavailable',summary:'Source evidence unavailable.'});}}
}
async function loadPage(){
 const id=++pageSerial;pageAbort?.abort();pageAbort=new AbortController();
 coverage.textContent='Loading requests…';
 try{const r=await fetch(endpoint('/api/source-requests',{ip:currentIP,window:period.value,offset,limit:100,status:status.value,search:search.value.trim()}),{credentials:'same-origin',cache:'no-store',signal:pageAbort.signal});const d=await r.json();if(id!==pageSerial||!dialog.open)return;if(!r.ok||!d.ok)throw Error(d.error||'Request feed unavailable');showRows(d);}
 catch(e){if(id===pageSerial&&dialog.open&&e.name!=='AbortError')coverage.textContent=e.message;}
}
function exportPage(){
 const fields=['at','method','path','status','bytes','probe_like'];
 // Prefix spreadsheet formulas, including hostile log-derived values.
 const quote=v=>{let s=String(v??'');if(/^[=+\-@\t\r]/.test(s))s="'"+s;return '"'+s.replaceAll('"','""')+'"';};
 const blob=new Blob([[fields.join(','),...visibleRows.map(r=>fields.map(k=>quote(r[k])).join(','))].join('\r\n')],{type:'text/csv;charset=utf-8'});
 const url=URL.createObjectURL(blob),a=make('a');a.href=url;a.download='netsec-'+currentIP.replaceAll(':','_')+'-requests.csv';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
}
period.addEventListener('change',()=>loadSource());status.addEventListener('change',()=>{offset=0;loadPage();});search.addEventListener('input',()=>{clearTimeout(inputTimer);offset=0;inputTimer=setTimeout(loadPage,250);});
function open(ip,element){
 if(!ip)return;if(!dialog.open){returnFocus=element||document.activeElement;dialog.showModal();}
 currentIP=ip;ipTitle.textContent=ip;period.value=window.netsecPeriod?.()||'24h';status.value='all';search.value='';other.open=false;loadSource();
}
window.netsecOpenSource=open;
dialog.addEventListener('close',()=>{generation++;pageSerial++;aiSerial++;abort?.abort();pageAbort?.abort();requestAI?.abort();clearTimeout(inputTimer);returnFocus?.focus?.();});
dialog.addEventListener('click',e=>{if(e.target===dialog){const r=dialog.getBoundingClientRect();if(e.clientX<r.left||e.clientX>r.right||e.clientY<r.top||e.clientY>r.bottom)dialog.close();}});
function address(value){
 const text=String(value||'').trim();if(!text||text.length>100)return null;
 const first=text.split(/\s|·/)[0];
 if(/^(\d{1,3}\.){3}\d{1,3}$/.test(first)&&first.split('.').every(x=>Number(x)<=255))return first;
 if(first.includes(':')&&/^[0-9a-f:.]+$/i.test(first)&&first.split(':').length>=3&&(/[a-f]|::/i.test(first)||first.split(':').length===8))return first;
 return null;
}
function markSources(){
 for(const t of allTabs().filter(x=>!x.hidden)){
   for(const n of t.querySelectorAll('td,strong,.hub-ip-button,.hub-toplist span:first-child')){
     if(n.closest('button:not(.hub-ip-button),a,select,input,textarea,dialog')||n.querySelector('button:not(.hub-ip-button),a,select,input')||n.children.length&&n.tagName==='TD'&&n.querySelector('strong,.hub-ip-button'))continue;
     const ip=address(n.textContent);if(!ip){if(n.dataset.netsecIp){delete n.dataset.netsecIp;n.classList.remove('ns-ip-link');if(n.tagName!=='BUTTON'){n.removeAttribute('role');n.removeAttribute('tabindex');}n.removeAttribute('aria-label');}continue;}
     n.dataset.netsecIp=ip;n.classList.add('ns-ip-link');if(n.tagName!=='BUTTON'){n.tabIndex=0;n.setAttribute('role','button');}
     n.setAttribute('aria-label','Investigate source '+ip);
   }
 }
}
let pending=false;const schedule=()=>{if(pending)return;pending=true;setTimeout(()=>{pending=false;markSources();},70);};
const observer=new MutationObserver(schedule);for(const t of allTabs())observer.observe(t,{childList:true,subtree:true,characterData:true});
window.addEventListener('netsec:tab',schedule);schedule();
function sourceTarget(e){
 const target=e.target.closest?.('[data-netsec-ip],.hub-ip-button');if(!target||!target.closest('.hub-tab'))return null;
 return {target,ip:address(target.dataset.netsecIp||target.textContent)};
}
document.addEventListener('click',e=>{const x=sourceTarget(e);if(x?.ip){e.preventDefault();e.stopImmediatePropagation();open(x.ip,x.target);}},true);
document.addEventListener('keydown',e=>{if(e.key!=='Enter'&&e.key!==' ')return;const x=sourceTarget(e);if(x?.ip&&x.target.tagName!=='BUTTON'){e.preventDefault();e.stopImmediatePropagation();open(x.ip,x.target);}},true);

// Keep infrastructure top-level readiness/compute visible; wrap detailed dynamic sections.
// Mutation observer only transforms fresh nodes and retains disclosure states on refresh.
const healthOpen=new Map();let folding=false;
function foldHealth(){
 if(folding)return;folding=true;
 try{
   const t=tab('health');if(!t)return;
   for(const node of t.querySelectorAll('.health-section')){
     const name=node.querySelector('h3')?.textContent||'';
     if(!name||node.parentElement?.classList.contains('ns-health-fold')||/Readiness|Host \/ Compute/.test(name))continue;
     const d=make('details','','ns-disclosure ns-health-fold');d.open=healthOpen.get(name)||false;
     d.append(make('summary',name));d.addEventListener('toggle',()=>healthOpen.set(name,d.open));
     node.before(d);d.append(node);
   }
 }finally{folding=false;}
}
const healthObserver=new MutationObserver(foldHealth);if(tab('health'))healthObserver.observe(tab('health'),{childList:true,subtree:true});foldHealth();
})();
