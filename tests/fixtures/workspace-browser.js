window.netsecPeriod=()=>'24h';
const fixtureNow=Math.floor(Date.now()/1000);
let baState='ready';
const fixtureTraffic=(offset=0)=>({ok:true,ip:'192.0.2.5',matching_records:105,next_offset:offset===0?100:null,summary:{requests:105,status_classes:{'2xx':53,'4xx':52},hours:[{hour:'2026-12-18T12:00:00Z',count:105}]},coverage:{complete:true,log_files_readable:2},records:[{at:'2026-12-18T12:00:00Z',method:'GET',path:offset?'/page-two':'/first-page',status:403,bytes:10}]});
window.fetch=async (url)=>{
 const u=new URL(url,'https://netsec.example');let result;
 if(u.pathname==='/api/integrations/broken-arrow')result={state:baState,mode:'simulated',active:false,rules_loaded:false,last_decision:'simulation_unverified',time:fixtureNow,last_request_time:fixtureNow-8*86400,last_request_age_seconds:8*86400,current_request:{state:'none',time:fixtureNow-30}};
 else if(u.pathname==='/api/enforcement-health')result={current:{level:'red',reason:'Configured LAPI relay is not running'},history:[],confirmed_red_seconds:30};
 else if(u.pathname==='/api/source-detail')result={ok:true,traffic:fixtureTraffic(),country:'Example',alert_state:'available_sample',firewall:{},host_security:{}};
 else if(u.pathname==='/api/source-assessment')result={ok:true,state:'ready',summary:'Short source assessment',confidence:'medium'};
 else if(u.pathname==='/api/source-requests')result=fixtureTraffic(Number(u.searchParams.get('offset')));
 else throw Error(u.pathname);
 return {ok:true,json:async()=>result};
};
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
window.addEventListener('load',async()=>{
 try{
  await sleep(250);
  const link=document.querySelector('.hub-ip-button'),drawer=document.querySelector('#nsSourceDrawer');
  if(!drawer||!link||document.querySelector('#nsEnforcement')?.dataset.level!=='red')throw Error('monitor or link missing');
  const ba=document.querySelector('.ba-banner'),detail=document.querySelector('.ba-detail');
  if(!ba?.textContent.includes('INACTIVE')||ba.classList.contains('ba-active')||!detail?.textContent.includes('8 days ago')||!detail.textContent.includes('Last decision (historical)')||!detail.textContent.includes('Current Jimmy request'))throw Error('containment status misrepresented');
  if(ba.textContent.includes('insufficient'))throw Error('historical decision shown as current');
  link.click();await sleep(200);
  if(!drawer.open||!drawer.textContent.includes('/first-page')||!drawer.textContent.includes('Short source assessment'))throw Error('drawer assessment missing');
  if(drawer.getBoundingClientRect().width>innerWidth+1)throw Error('drawer overflows viewport');
  [...drawer.querySelectorAll('button')].find(x=>x.textContent==='Next').click();await sleep(200);
  if(!drawer.textContent.includes('/page-two'))throw Error('pagination failed');
  drawer.close();if(drawer.open)throw Error('close failed');
  baState='stale';const originalNow=Date.now;Date.now=()=>originalNow()+31000;
  window.dispatchEvent(new CustomEvent('netsec:tab',{detail:'defense'}));await sleep(200);Date.now=originalNow;
  if(!ba.textContent.includes('LAST KNOWN INACTIVE')||!detail.textContent.includes('Not currently verified'))throw Error('stale host falsely shown as current');
  parent.postMessage('PASS','*');
 }catch(e){parent.postMessage('FAIL: '+e.message,'*');}
});
