window.netsecPeriod=()=>'24h';
const fixtureTraffic=(offset=0)=>({ok:true,ip:'192.0.2.5',matching_records:105,next_offset:offset===0?100:null,summary:{requests:105,status_classes:{'2xx':53,'4xx':52},hours:[{hour:'2026-12-18T12:00:00Z',count:105}]},coverage:{complete:true,log_files_readable:2},records:[{at:'2026-12-18T12:00:00Z',method:'GET',path:offset?'/page-two':'/first-page',status:403,bytes:10}]});
window.fetch=async (url)=>{
 const u=new URL(url,'https://netsec.example');let result;
 if(u.pathname==='/api/enforcement-health')result={current:{level:'red',reason:'Configured LAPI relay is not running'},history:[],confirmed_red_seconds:30};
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
  link.click();await sleep(200);
  if(!drawer.open||!drawer.textContent.includes('/first-page')||!drawer.textContent.includes('Short source assessment'))throw Error('drawer assessment missing');
  if(drawer.getBoundingClientRect().width>innerWidth+1)throw Error('drawer overflows viewport');
  [...drawer.querySelectorAll('button')].find(x=>x.textContent==='Next').click();await sleep(200);
  if(!drawer.textContent.includes('/page-two'))throw Error('pagination failed');
  drawer.close();if(drawer.open)throw Error('close failed');
  parent.postMessage('PASS','*');
 }catch(e){parent.postMessage('FAIL: '+e.message,'*');}
});
