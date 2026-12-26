'use strict';
const $ = id => document.getElementById(id);
const token = document.querySelector('meta[name="csrf-token"]').content;
const node = (tag, text, cls) => { const el = document.createElement(tag); if (text !== undefined) el.textContent = text; if (cls) el.className = cls; return el; };
let alerts = [], events = [], selected = null, logPage = 1, networkPage = 1;
let polling = false, saving = false;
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
}
function visibleAlerts() {
  const rank={High:0,Medium:1,Low:2};
  return alerts.filter(a=>$('filter').value==='All'||a.status===$('filter').value)
    .sort((a,b)=>(rank[a.severity]??9)-(rank[b.severity]??9)||b.timestamp.localeCompare(a.timestamp));
}
function reconcileSelection() {
  const visible=visibleAlerts();
  if(!visible.some(a=>a.id===selected)) selected=visible[0]?.id||null;
}
function renderAlerts() {
  counts(); const list=$('alerts'); list.replaceChildren();
  const filtered=visibleAlerts();
  if(!filtered.length) list.append(node('p',document.body.dataset.mode==='live'?'Live rules are not enabled; use the synthetic lab to explore detection and triage.':'No incidents match this filter.','muted'));
  for (const a of filtered) {
    const button=node('button',undefined,'alert-row'); button.type='button'; button.setAttribute('aria-pressed',String(a.id===selected));
    const meta=node('span',undefined,'rowline'); meta.append(node('span',a.severity,'severity '+a.severity.toLowerCase()),node('span',a.status,'row-meta'),node('span',a.rule,'row-meta'));
    button.append(meta,node('strong',a.title),node('span',a.source+' → '+a.target,'row-meta'),node('span',a.timestamp,'row-meta'));
    button.addEventListener('click',()=>{selected=a.id;renderAlerts();renderDetail();}); list.append(button);
  }
}
function renderDetail() {
  const pane=$('incident-detail'), a=alerts.find(x=>x.id===selected); pane.replaceChildren();
  if (!a) {pane.append(node('p','Select an incident to inspect its evidence.','muted'));return;}
  pane.append(node('h3',a.title),node('p',a.rule+' · '+a.severity+' · '+a.status,'row-meta'),node('p',a.recommendation));
  pane.append(node('h3','Evidence ('+a.evidence.length+' events)'));
  const ul=node('ul'); for(const id of a.evidence){const e=events.find(x=>x.id===id);ul.append(node('li',e?e.id+' · '+e.timestamp+' · '+e.message+(e.port?' · port '+e.port:''):id));}pane.append(ul);
  const form=node('form',undefined,'triage'), label=node('label','Investigation status'), select=node('select');
  for(const s of ['Open','Investigating','Resolved']){const option=node('option',s);option.value=s;option.selected=s===a.status;select.append(option);}label.append(select);
  const noteLabel=node('label','Analyst note'), note=node('textarea');note.rows=3;note.maxLength=500;note.value=a.note||'';noteLabel.append(note);
  const btn=node('button','Save triage');btn.type='submit'; const status=node('p','','muted');status.setAttribute('role','status');
  form.append(label,noteLabel,btn,status);
  form.addEventListener('submit',async e=>{e.preventDefault();if(saving)return;saving=true;btn.disabled=true;try{await api('/api/alerts/'+a.id,{status:select.value,note:note.value});alerts=await api('/api/alerts');reconcileSelection();renderAlerts();renderDetail();$('connection').textContent='Triage saved';}catch(error){status.textContent=error.message;}finally{saving=false;btn.disabled=false;}});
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
$('filter').addEventListener('change',()=>{reconcileSelection();renderAlerts();renderDetail();});
$('chat-form').addEventListener('submit',async e=>{e.preventDefault();const button=$('chat-send');if(button.disabled)return;const input=$('chat-input');const message=input.value.trim();if(!message)return;button.disabled=true;input.value='';$('chat-box').append(node('p','You: '+message));try{const data=await api('/chat',{message});$('chat-box').append(node('p','Assistant: '+data.response));}catch(error){$('chat-box').append(node('p',error.message));}finally{button.disabled=false;while($('chat-box').children.length>20)$('chat-box').firstElementChild.remove();$('chat-box').scrollTop=$('chat-box').scrollHeight;}});
async function poll(){if(polling)return;polling=true;try{await Promise.all([refreshMetrics(),refreshLogs(),refreshNetwork()]);$('connection').textContent='Connected · updated '+new Date().toLocaleTimeString();}catch(error){$('connection').textContent=error.message;}finally{polling=false;}}
async function init(){try{[alerts,events]=await Promise.all([api('/api/alerts'),api('/api/events')]);reconcileSelection();renderAlerts();renderDetail();}catch(error){$('connection').textContent=error.message;}await poll();setInterval(poll,5000);}
init();
