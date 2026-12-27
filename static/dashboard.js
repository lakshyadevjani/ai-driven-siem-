'use strict';
const $ = id => document.getElementById(id);
const token = document.querySelector('meta[name="csrf-token"]').content;
const node = (tag, text, cls) => { const el = document.createElement(tag); if (text !== undefined) el.textContent = text; if (cls) el.className = cls; return el; };
const hosted = document.body.dataset.publicDemo === "yes";
let alerts = [], events = [], selected = null, logPage = 1, networkPage = 1;
let polling = false, saving = false, ingesting = false, dirty = false;
async function api(path, body) {
  const options = {credentials:'same-origin', cache:'no-store'};
  if (body !== undefined) Object.assign(options, {method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':token},body:JSON.stringify(body)});
  const response = await fetch(path, options);
  if (response.status === 401) { location.assign('/login'); throw new Error('Session expired'); }
  if (!response.ok) { let message = 'Request failed (' + response.status + ')'; try { const data = await response.json(); message = data.error || message; } catch {} throw new Error(message); }
  return response.json();
}
function counts() {
  $('open-count').textContent = alerts.filter(a=>a.status==='Open').length;
  $('high-count').textContent = alerts.filter(a=>a.severity==='High' && a.status==='Open').length;
  $('investigating-count').textContent = alerts.filter(a=>a.status==='Investigating').length;
  $('resolved-count').textContent = alerts.filter(a=>a.status==='Resolved').length;
  $('false-count').textContent = alerts.filter(a=>a.status==='False positive').length;
}
function visibleAlerts() {
  const rank={High:0,Medium:1,Low:2};
  const q=$('incident-query').value.trim().toLowerCase();
  return alerts.filter(a=>($('filter').value==='All'||a.status===$('filter').value)&&($('severity-filter').value==='All'||a.severity===$('severity-filter').value)&&(!q||[a.title,a.rule,a.source,a.target,a.attack?.id,a.attack?.name].join(' ').toLowerCase().includes(q)))
    .sort((a,b)=>(rank[a.severity]??9)-(rank[b.severity]??9)||b.timestamp.localeCompare(a.timestamp));
}
function reconcileSelection() {
  const visible=visibleAlerts();
  if(!visible.some(a=>a.id===selected)) selected=visible[0]?.id||null;
}
function renderAlerts() {
  counts(); const list=$('alerts'); list.replaceChildren();
  const filtered=visibleAlerts();
  if(!filtered.length) list.append(node('p',document.body.dataset.ingestEnabled==='no'?'Normalized live ingestion is disabled.':'No incidents match this filter.','muted'));
  for (const a of filtered) {
    const button=node('button',undefined,'alert-row'); button.type='button'; button.setAttribute('aria-pressed',String(a.id===selected));
    const meta=node('span',undefined,'rowline'); meta.append(node('span',a.severity,'severity '+a.severity.toLowerCase()),node('span',a.status,'row-meta'),node('span',a.rule,'row-meta'));
    button.append(meta,node('strong',a.title),node('span',a.source+' → '+a.target,'row-meta'),node('span',a.timestamp,'row-meta'));
    button.addEventListener('click',()=>{selected=a.id;renderAlerts();renderDetail();}); list.append(button);
  }
}
function renderDetail() {
  dirty=false; const pane=$('incident-detail'), a=alerts.find(x=>x.id===selected); pane.replaceChildren();
  if (!a) {pane.append(node('p','Select an incident to inspect its evidence.','muted'));return;}
  pane.append(node('h3',a.title),node('p',a.rule+' · '+a.severity+' · '+a.status,'row-meta'),node('p',a.recommendation));
  if(a.attack){const link=node('a',a.attack.id+' — '+a.attack.name);link.href=a.attack.url;link.target='_blank';link.rel='noopener noreferrer';const mapping=node('p','ATT&CK hypothesis: ','row-meta');mapping.append(link);pane.append(mapping);}
  const report=node('a','Download incident JSON report');report.href='/api/alerts/'+encodeURIComponent(a.id)+'/report';report.className='report-link';pane.append(report);
  pane.append(node('h3','Evidence ('+a.evidence.length+' events)'));
  const ul=node('ul'); for(const id of a.evidence){const e=events.find(x=>x.id===id);ul.append(node('li',e?e.id+' · '+e.timestamp+' · '+e.src+' → '+e.target+' · '+e.message+(e.port?' · port '+e.port:''):id));}pane.append(ul);
  const related=events.filter(e=>a.evidence.includes(e.id)||(e.src===a.source&&e.target===a.target)).sort((x,y)=>x.timestamp.localeCompare(y.timestamp)||x.id.localeCompare(y.id));
  pane.append(node('h3','Related timeline ('+related.length+' events)'));
  const timeline=node('ul',undefined,'incident-timeline');
  for(const e of related)timeline.append(node('li',e.timestamp+' · '+e.src+' → '+e.target+' · '+e.message+' · '+(a.evidence.includes(e.id)?'Matched evidence':'Related context')));
  pane.append(timeline);
  pane.append(node('h3','Recent review history'));
  const reviews=node('ul',undefined,'incident-timeline');
  for(const row of a.review_history||[])reviews.append(node('li',row.reviewed_at+' · '+row.analyst+' · '+row.previous_status+' → '+row.status+' · '+row.note));
  if(!reviews.children.length)reviews.append(node('li','No recorded review changes.'));
  pane.append(reviews);
  const form=node('form',undefined,'triage'), label=node('label','Investigation status'), select=node('select');
  for(const s of ['Open','Investigating','Resolved','False positive']){const option=node('option',s);option.value=s;option.selected=s===a.status;select.append(option);}label.append(select);
  const noteLabel=node('label','Analyst note'), note=node(hosted?'select':'textarea');
  if(hosted){for(const value of JSON.parse(document.querySelector('meta[name="public-notes"]').content)){const option=node('option',value||'Select a review note');option.value=value;note.append(option);}}
  else{note.rows=3;note.maxLength=500;}
  note.value=a.note||'';noteLabel.append(note);
  const btn=node('button','Save triage');btn.type='submit'; const status=node('p','','muted');status.setAttribute('role','status');
  form.append(label,noteLabel,btn,status);form.addEventListener('input',()=>{dirty=true;});
  form.addEventListener('submit',async e=>{e.preventDefault();if(saving||ingesting)return;saving=true;btn.disabled=true;try{await api('/api/alerts/'+a.id,{status:select.value,note:note.value});alerts=await api('/api/alerts');reconcileSelection();renderAlerts();renderDetail();$('connection').textContent='Triage saved';}catch(error){status.textContent=error.message;}finally{saving=false;btn.disabled=false;}});
  pane.append(form);
}
function table(id,items,columns) {
  const target=$(id);target.replaceChildren();
  if(!items.length){const tr=node('tr');const td=node('td','No records on this page.','muted');td.colSpan=columns.length;tr.append(td);target.append(tr);return;}
  for(const row of items){const tr=node('tr');for(const col of columns)tr.append(node('td',String(row[col]??'—')));target.append(tr);}
}
async function refreshLogs(){const rows=await api('/logs?page='+logPage);table('logs',rows,['timestamp','log']);$('log-page').textContent='Page '+logPage;$('log-prev').disabled=logPage===1;$('log-next').disabled=rows.length<50||logPage>=101;}
async function refreshNetwork(){const rows=await api('/network-requests?page='+networkPage);table('network',rows,['ip','summary','blacklisted']);$('network-page').textContent='Page '+networkPage;$('net-prev').disabled=networkPage===1;$('net-next').disabled=rows.length<50||networkPage>=101;}
async function refreshMetrics(){const m=await api('/system-info');for(const name of ['cpu','memory','disk']){const value=Number(m[name+'_usage']);$(name+'-value').textContent=value.toFixed(1)+'%';$(name+'-meter').value=value;}$('system-summary').textContent=m.cpu_cores+' cores · '+(m.memory_total/1024**3).toFixed(1)+' GB RAM';}
function pageClick(id,fn){$(id).addEventListener('click',()=>{fn().catch(error=>{$('connection').textContent=error.message;});});}
pageClick('log-prev',()=>{logPage=Math.max(1,logPage-1);return refreshLogs();});pageClick('log-next',()=>{logPage=Math.min(101,logPage+1);return refreshLogs();});
pageClick('net-prev',()=>{networkPage=Math.max(1,networkPage-1);return refreshNetwork();});pageClick('net-next',()=>{networkPage=Math.min(101,networkPage+1);return refreshNetwork();});
for(const id of ['filter','severity-filter','incident-query']) $(id).addEventListener(id==='incident-query'?'input':'change',()=>{reconcileSelection();renderAlerts();renderDetail();});
$('chat-form')?.addEventListener('submit',async e=>{e.preventDefault();const button=$('chat-send');if(button.disabled)return;const input=$('chat-input');const message=input.value.trim();if(!message)return;button.disabled=true;input.value='';$('chat-box').append(node('p','You: '+message));try{const data=await api('/chat',{message});$('chat-box').append(node('p','Assistant: '+data.response));}catch(error){$('chat-box').append(node('p',error.message));}finally{button.disabled=false;while($('chat-box').children.length>20)$('chat-box').firstElementChild.remove();$('chat-box').scrollTop=$('chat-box').scrollHeight;}});
async function refreshInvestigation(){
  if(ingesting||saving||dirty)return;
  const [nextAlerts,nextEvents]=await Promise.all([api('/api/alerts'),api('/api/events')]);
  if(ingesting||saving||dirty)return;
  const changed=JSON.stringify(nextAlerts)!==JSON.stringify(alerts)||JSON.stringify(nextEvents)!==JSON.stringify(events);
  alerts=nextAlerts;events=nextEvents;
  if(changed||!$('alerts').dataset.loaded){reconcileSelection();renderAlerts();renderDetail();$('alerts').dataset.loaded='yes';}
  if($('normalized-count')){$('normalized-count').textContent=events.length+' normalized events · latest 50 shown';table('normalized-logs',[...events].reverse().slice(0,50),['timestamp','kind','src','target','port']);}
}
async function refreshCollector(){
 if(!$('collector-status'))return;
 const data=await api('/api/collector-status'),summary=$('collector-stats');summary.replaceChildren();
 $('service-activity').hidden=!data.configured||data.source!=='windows';
 if(!data.configured){$('collector-status').textContent='No native source configured. Manual normalized ingestion is available.';$('collector-checkpoint').textContent='';return;}
 $('collector-status').textContent='Source: '+(data.source==='windows'?'Windows Security':'Linux SSH journal')+' · database reserved for native collection.';
 for(const [label,key] of [['Native records examined','examined'],['Skipped / unsupported','skipped'],['IP-based events','accepted'],['Duplicate records','duplicates'],['Candidate alerts','new_alerts']]){
  const card=node('article',undefined,'stat');card.append(node('span',label),node('strong',String(data[key])));summary.append(card);
 }
 if(data.source==='windows'){
  for(const [label,key] of [['Service logon successes','service_successes'],['Service logon failures','service_failures']]){
   const card=node('article',undefined,'stat');card.append(node('span',label),node('strong',String(data[key])));summary.append(card);
  }
  const observations=await api('/api/service-activity');
  table('service-logs',observations.map(o=>({...o,kind:o.kind==='auth_success'?'Success':'Failed'})),['timestamp','kind','target','logon_type']);
 }
 $('collector-checkpoint').textContent='Next interval starts '+data.checkpoint_utc+' · last commit: '+(data.last_commit||'none')+'. A saved checkpoint is not proof the native process is running or that audit coverage is complete.';
}
async function showEvaluation(){
  const data=await api('/api/evaluation'),m=data.metrics,summary=$('evaluation-summary');
  summary.replaceChildren();
  for(const [name,key] of [['Accuracy','accuracy'],['Precision','precision'],['Recall','recall'],['F1','f1'],['False-positive rate','false_positive_rate']]){
    const card=node('article',undefined,'stat');card.append(node('span',name),node('strong',m[key]===null?'N/A':(100*m[key]).toFixed(1)+'%'));summary.append(card);
  }
  $('evaluation-counts').textContent=m.count+' scenarios · '+data.event_count+' events · TP '+m.tp+' / FP '+m.fp+' / TN '+m.tn+' / FN '+m.fn;
  table('evaluation-rules',Object.entries(data.by_focus_rule).map(([rule,metrics])=>({rule,...metrics})),['rule','tp','fp','tn','fn']);
  table('evaluation-misses',data.results.filter(r=>['FP','FN'].includes(r.outcome)||['FP','FN'].includes(r.focus_outcome)).map(r=>({...r,expected:r.expected_suspicious?'Suspicious':'Benign',focus_outcome:r.focus_rule+' · '+r.focus_outcome,rules:r.rules.join(', ')||'—'})),['description','expected','outcome','focus_outcome','rules']);
}
if($('ingest-form')){
 const status=$('ingest-status'),input=$('ingest-input');
 if($('load-example'))$('load-example').addEventListener('click',async()=>{try{input.value=JSON.stringify(await api('/api/example-batch'),null,2);status.textContent='Example loaded. Review before ingesting.';}catch(e){status.textContent=e.message;}});
 $('ingest-file')?.addEventListener('change',async e=>{const file=e.target.files?.[0];if(!file)return;try{if(file.size>16384)throw Error('File exceeds 16 KiB.');input.value=await file.text();status.textContent='File loaded locally.';}catch(err){status.textContent=err.message;}e.target.value='';});
 $('ingest-form').addEventListener('submit',async e=>{
  e.preventDefault();if(ingesting||saving)return;
  if(dirty){status.textContent='Save your triage changes before ingesting.';return;}
  ingesting=true;$('ingest-submit').disabled=true;
  try{const value=input.value.trim();if(new TextEncoder().encode(value).length>16384)throw Error('Input exceeds 16 KiB.');let events;try{events=value.startsWith('[')?JSON.parse(value):value.split(/\r?\n/).filter(x=>x.trim()).map(x=>JSON.parse(x));}catch{throw Error('Invalid JSON or JSONL.');}
   const result=await api('/api/events/ingest',{events});status.textContent=result.accepted+' accepted · '+result.duplicates+' duplicates · '+result.new_alerts+' new alerts';
  }catch(err){status.textContent=err.message+' No changes applied.';}finally{ingesting=false;$('ingest-submit').disabled=false;await refreshInvestigation().catch(err=>{$('connection').textContent=err.message;});}
 });
}
async function poll(){if(polling)return;polling=true;try{await Promise.all([refreshMetrics(),refreshLogs(),refreshNetwork(),refreshInvestigation(),refreshCollector()]);$('connection').textContent='Connected · updated '+new Date().toLocaleTimeString();}catch(error){$('connection').textContent=error.message;}finally{polling=false;}}
async function init(){try{await Promise.all([refreshInvestigation(),showEvaluation()]);}catch(error){$('connection').textContent=error.message;}await poll();setInterval(poll,5000);}
init();
