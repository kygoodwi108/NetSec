// Browser fixture: exercises the real UI and CSS with synthetic read-only data.
const now=Math.floor(Date.now()/1000);
const sample={state:'partial',severity:'amber',generated_at:now,coverage:{cpu_pct:'ready',disks:'partial',memory:'ready'},findings:[{level:'amber',message:'SATA command failure'}],fast:{logical_cpus:16,cpu_pct:5,memory:{MemTotal:49283072,MemAvailable:41104179,SwapTotal:8388608,SwapFree:7700000},thermals:[{sensor:'k10temp-pci-00c3',label:'Tctl',c:53.88}],gpu:[{name:'NVIDIA GeForce RTX 3060',driver:'610.43.02',temp_c:29,util_pct:0,vram_mib:9989,total_mib:12288},{name:'NVIDIA GeForce RTX 3080',driver:'610.43.02',temp_c:31,util_pct:0,vram_mib:9837,total_mib:10240}],guests:[{id:104,type:'lxc',name:'openwebui',status:'running',lock:'backup',cpu_pct:.04,mem:2254857830,maxmem:15676630630,uptime:2600,onboot:true}]},slow:{time:now,hardware:{cpu_model:'AMD Ryzen 7 5700X 8-Core Processor',kernel:'7.0.14-30-pve',bios:'A.I0',dimms:[{bank:'P0 CHANNEL A',locator:'DIMM 1',gb:16,part:'CMK32GX4M2E3200C16',rank:1,mt_s:2667,voltage:1.2}]},disks:[{device:'sda',model:'KINGSTON SA400S37480G',bytes:480000000000,smart_state:'unavailable',smart_note:'SMART sample unavailable',ata_port:'ata1'}]},history:[{time:now,mem_available_kib:41104179,cpu_pct:5,temperatures:[{name:'GPU 0 / RTX 3060',c:29}]}]};
sample.kernel_taint={state:'module_provenance',flags:[{flag:'P',meaning:'Proprietary module'},{flag:'O',meaning:'Out-of-tree module'},{flag:'E',meaning:'Unsigned module'}],meaning:'Module provenance flags only'};
sample.disk_counters=[{device:'sda',lifetime_totals:{ata_199:12},comparison_state:'unavailable'}];
let fetches=0;
window.fetch=async()=>{fetches++;return {ok:true,json:async()=>structuredClone(sample)};};
const assert=(x,message)=>{if(!x)throw Error(message)};
setTimeout(async()=>{
 try{
  const root=document.getElementById('hub-tab-health');
  assert(root.querySelectorAll('.health-resource').length===5,'resource cards');
  assert(root.textContent.includes('104 — openwebui'),'guest ID and name intact');
  assert(root.textContent.includes('SMART sample unavailable'),'SMART diagnostic visible');
  assert(root.textContent.includes('Module provenance flags only'),'decoded taint flags');
  assert(root.textContent.includes('lifetime totals only'),'counter timing qualification');
  assert(root.querySelector('.health-history-chart circle'),'single sample plotted');
  assert(root.querySelector('.health-chip.amber'),'coverage/finding status');
  assert([...root.querySelectorAll('[role=meter]')].some(x=>x.getAttribute('aria-valuenow')==='96'),'VRAM meter');
  const hardware=root.querySelector('[data-health-key=hardware]');
  hardware.open=true;
  root.querySelector('button').click();
  await new Promise(resolve=>setTimeout(resolve,100));
  assert(fetches>=2,'refresh');
  assert(root.querySelector('[data-health-key=hardware]').open,'expansion preserved');
  const grid=root.querySelector('.health-resource-grid');
  if(innerWidth<701)assert(getComputedStyle(grid).gridTemplateColumns.split(' ').length===1,'mobile single column');
  for(const c of root.querySelectorAll('.health-resource,.health-meter,.health-kv,.health-table'))if(c.getBoundingClientRect().width>0)assert(c.getBoundingClientRect().right<=document.documentElement.clientWidth+1,'horizontal overflow: '+c.className);
  parent.postMessage('PASS','*');
 }catch(e){parent.postMessage(String(e),'*');}
},200);
