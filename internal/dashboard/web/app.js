const $=id=>document.getElementById(id);let tickRunning=false,currentPage='overview',token=sessionStorage.getItem('ald-token')||'',statusData=null;
const headers=()=>token?{'Authorization':'Bearer '+token}:{};
async function api(path){const r=await fetch(path,{headers:headers(),cache:'no-store'});if(!r.ok)throw new Error(r.status===401?'Access token required':`HTTP ${r.status}`);return r.json();}
function text(v){return v===null||v===undefined||v===''?'—':String(v)}
function time(v){if(!v)return'—';const d=new Date(v);return Number.isNaN(d.getTime())?text(v):d.toLocaleString()}
function cell(v){const td=document.createElement('td');td.textContent=text(v);return td}
function row(tbody,values){const tr=document.createElement('tr');values.forEach(v=>tr.appendChild(cell(v)));tbody.appendChild(tr)}
function showPage(name){currentPage=name;document.querySelectorAll('.page').forEach(p=>p.classList.toggle('active',p.id===`page-${name}`));document.querySelectorAll('.nav-item').forEach(b=>b.classList.toggle('active',b.dataset.page===name));$('page-title').textContent=name[0].toUpperCase()+name.slice(1);loadPage(name)}
document.querySelectorAll('.nav-item').forEach(b=>b.addEventListener('click',()=>showPage(b.dataset.page)));document.querySelectorAll('[data-goto]').forEach(b=>b.addEventListener('click',()=>showPage(b.dataset.goto)));
function pill(id,label,ok){$(id).innerHTML='';const dot=document.createElement('i');dot.className='dot '+(ok?'green':'');$(id).append(dot,document.createTextNode(label));}
function renderSeverityDonut(counts){
  const keys=['critical','high','medium','low'];
  const colors={critical:'#ff4d61',high:'#ed3349',medium:'#eab45b',low:'#75829b'};
  const total=keys.reduce((sum,key)=>sum+(Number(counts[key])||0),0);
  let cursor=0;const stops=[];
  keys.forEach(key=>{const value=Number(counts[key])||0;if(value<=0)return;const next=cursor+(value/Math.max(1,total))*100;stops.push(`${colors[key]} ${cursor}% ${next}%`);cursor=next;});
  $('severity-donut').style.background=stops.length?`conic-gradient(${stops.join(',')})`:'conic-gradient(#282b34 0 100%)';
  $('donut-total').textContent=total.toLocaleString();
  $('severity-donut').setAttribute('aria-label',keys.map(k=>`${k}: ${Number(counts[k])||0}`).join(', '));
  $('severity-legend').innerHTML='';
  keys.forEach(key=>{const item=document.createElement('div');item.className='legend-item';const swatch=document.createElement('i');swatch.className='legend-swatch';swatch.style.background=colors[key];const label=document.createElement('span');label.textContent=key.toUpperCase();const value=document.createElement('b');value.textContent=Number(counts[key])||0;item.append(swatch,label,value);$('severity-legend').append(item);});
}
async function copyAIReport(){
  const button=$('copy-ai-report'),state=$('copy-report-status');button.disabled=true;state.textContent='Preparing report…';
  try{
    const s=await api('/api/status');let findings=[],findingTotal=0;
    for(let offset=0;offset<20000;offset+=250){const d=await api(`/api/findings?limit=250&offset=${offset}&severity=all`);const items=Array.isArray(d.items)?d.items:[];findingTotal=Number(d.total)||items.length;findings.push(...items);if(!items.length||findings.length>=findingTotal||items.length<250)break;}
    const [eventData,processData]=await Promise.all([api('/api/events?limit=100&offset=0'),api('/api/processes?limit=100&offset=0')]);
    const events=Array.isArray(eventData.items)?eventData.items:[],processes=Array.isArray(processData.items)?processData.items:[];
    const lines=['# AI Log Reader & Defender — Incident Report',`Generated: ${new Date().toISOString()}`,'','## Snapshot',`Host: ${text(s.host)}`,`Platform: ${text(s.platform)}`,`Input: ${text(s.input_path)}`,`Events analyzed: ${text(s.event_count)}`,`Findings: ${text(s.findings_count)}`,`Severity counts: ${JSON.stringify(s.severity_counts||{})}`,`Process records: ${text(processData.total)}`,`Network link: ${s.network_link?'up':'down'}`,'','## Findings'];
    if(!findings.length)lines.push('No findings.');
    findings.forEach((f,i)=>lines.push(`${i+1}. [${String(f.severity||'unknown').toUpperCase()}] ${text(f.title)} (${text(f.rule_id)})`, `   ${text(f.description)}`, `   Event indexes: ${(f.event_indexes||[]).join(', ')||'—'}`));
    lines.push('','## Recent events');
    if(!events.length)lines.push('No event records returned.');
    events.forEach(e=>lines.push(`- ${time(e.timestamp)} | ${text(e.host)} | ${text(e.level)} | ${text(e.event_id)} | ${text(e.user)} | ${text(e.message)}`));
    lines.push('','## Recent process records');
    if(!processes.length)lines.push('No structured process records returned.');
    processes.forEach(p=>lines.push(`- ${time(p.timestamp)} | ${text(p.host)} | PID ${text(p.pid)} / PPID ${text(p.parent_pid)} | ${text(p.image)} | ${text(p.command)}`));
    const report=lines.join('\n');
    try{if(navigator.clipboard&&window.isSecureContext){await navigator.clipboard.writeText(report);}else{throw new Error('Clipboard API unavailable');}}
    catch(_){const area=document.createElement('textarea');area.value=report;area.style.position='fixed';area.style.opacity='0';document.body.append(area);area.select();const ok=document.execCommand('copy');area.remove();if(!ok)throw new Error('Clipboard permission denied');}
    state.textContent=`Copied ${findings.length} findings and ${events.length} recent events for AI.`;
  }catch(e){state.textContent=`Could not copy report: ${e.message}`;}
  finally{button.disabled=false;}
}
async function loadStatus(){const s=await api('/api/status');statusData=s; pill('api-state','API CONNECTED',true);pill('network-state',s.network_link?'NETWORK LINK UP':'NETWORK LINK DOWN',s.network_link);$('host-line').textContent=`${s.host} · ${s.platform.toUpperCase()} · ${s.input_path}`;$('metric-events').textContent=s.event_count.toLocaleString();$('metric-findings').textContent=s.findings_count.toLocaleString();$('metric-high').textContent=((s.severity_counts?.high||0)+(s.severity_counts?.critical||0)).toLocaleString();$('version').textContent=s.version;$('updated').textContent=s.last_updated?`UPDATED ${time(s.last_updated)}`:'WAITING';$('setting-input').textContent=s.input_path;$('setting-network').textContent=s.network_link?'LINK UP':'LINK DOWN';$('dashboard-error').textContent=s.error||'';$('dashboard-error').classList.toggle('hidden',!s.error);const counts=s.severity_counts||{};renderSeverityDonut(counts);}
async function loadEvents(){const q=$('event-search').value;const d=await api('/api/events?limit=100&q='+encodeURIComponent(q));$('event-total').textContent=`${d.total} events`;$('events-body').innerHTML='';d.items.forEach(e=>{const tr=document.createElement('tr');[time(e.timestamp),e.host,e.level,e.event_id,e.user,e.message].forEach(v=>tr.appendChild(cell(v)));$('events-body').append(tr)});if(!d.items.length)$('events-body').innerHTML='<tr><td colspan="6">No matching events</td></tr>'}
async function loadFindings(){const f=$('finding-filter').value;const d=await api('/api/findings?limit=250&severity='+encodeURIComponent(f));$('finding-total').textContent=`${d.total} findings`;$('findings-list').innerHTML='';d.items.forEach(x=>{const card=document.createElement('article');card.className='finding-card';const badge=document.createElement('span');badge.className='severity '+x.severity;badge.textContent=x.severity;const h=document.createElement('h3');h.textContent=x.title;const p=document.createElement('p');p.textContent=x.description;const small=document.createElement('small');small.textContent=`${x.rule_id} · event indexes: ${(x.event_indexes||[]).join(', ')||'—'}`;card.append(badge,h,p,small);$('findings-list').append(card)});if(!d.items.length)$('findings-list').innerHTML='<div class="panel empty">No findings in this view.</div>'}
async function loadProcesses(){const d=await api('/api/processes?limit=250');$('process-total').textContent=`${d.total} process records`;$('metric-processes').textContent=d.total.toLocaleString();$('processes-body').innerHTML='';d.items.slice(0,250).forEach(x=>row($('processes-body'),[time(x.timestamp),x.host,`${text(x.pid)} / ${text(x.parent_pid)}`,x.image,x.parent,x.command]));if(!d.items.length)$('processes-body').innerHTML='<tr><td colspan="6">No structured process records</td></tr>'}
async function loadNetwork(){const d=await api('/api/network?limit=250');$('network-total').textContent=`${d.total} network records`;$('network-body').innerHTML='';d.items.slice(0,250).forEach(x=>row($('network-body'),[time(x.timestamp),x.host,`${text(x.source_ip)}:${text(x.source_port)}`,`${text(x.destination_ip)}:${text(x.destination_port)}`,x.protocol,x.action]));if(!d.items.length)$('network-body').innerHTML='<tr><td colspan="6">No structured network records</td></tr>'}
async function loadLatest(){const d=await api('/api/findings?limit=250&severity=all');d.items.sort((a,b)=>Math.max(-1,...(b.event_indexes||[]))-Math.max(-1,...(a.event_indexes||[])));d.items=d.items.slice(0,5);$('latest-findings').innerHTML='';d.items.forEach(x=>{const item=document.createElement('div');item.className='compact-item';const b=document.createElement('b');b.textContent=`${x.severity.toUpperCase()} · ${x.title}`;const sm=document.createElement('small');sm.textContent=x.rule_id;item.append(b,sm);$('latest-findings').append(item)});if(!d.items.length)$('latest-findings').innerHTML='<div class="empty">No findings in current input.</div>'}
async function loadPage(name){try{if(name==='events')await loadEvents();if(name==='findings')await loadFindings();if(name==='processes')await loadProcesses();if(name==='network')await loadNetwork();if(name==='overview')await loadLatest()}catch(e){pill('api-state','API OFFLINE',false)}}
async function tick(){if(tickRunning)return;tickRunning=true;try{await loadStatus();if(currentPage==='overview')await loadLatest();else await loadPage(currentPage)}catch(e){pill('api-state','API OFFLINE',false);$('host-line').textContent=e.message}finally{tickRunning=false}}
$('event-search').addEventListener('input',()=>{if(currentPage==='events')loadEvents().catch(()=>{})});$('finding-filter').addEventListener('change',()=>loadFindings().catch(()=>{}));$('save-token').addEventListener('click',()=>{token=$('access-token').value.trim();sessionStorage.setItem('ald-token',token);tick()});$('access-token').value=token;$('copy-ai-report').addEventListener('click',copyAIReport);
tick();setInterval(tick,1000);
