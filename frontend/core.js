// Pure contracts and lifecycle helpers. No tokens or persistent browser storage.
export const labels = Object.freeze({completed:'Concluída',partial:'Parcial',not_analyzable:'Não analisável',failed:'Falha',fresh:'Recente',stale:'Antigo',future:'Data futura',current:'Atual',superseded:'Substituído',historical_version:'Versão histórica',ok:'Coletado',error:'Erro',missing:'Ausente',unknown:'Não verificado',on_schedule:'Em dia',overdue:'Atrasado',silent:'Sem contato',never_received:'Nunca enviou',not_available:'Não disponível',collection_failed:'Falha na coleta',complete:'Completa',not_applicable:'Não se aplica',responding:'Respondeu',cache_only:'Só no cache ARP',online:'Online',no_response:'Sem resposta',offline:'Offline'});
export const label = value => labels[value] ?? String(value ?? 'Não disponível');
export const date = value => value ? new Date(value).toLocaleString('pt-BR') : 'Não disponível';
export function currentAnalysis(items) {
  // API order is identifier order, never chronological. No historical result becomes current.
  return items.filter(a => a.is_latest_processed_snapshot && a.is_latest_received_snapshot && a.is_current_rule_version)
    .sort((a,b) => String(b.analyzed_at).localeCompare(String(a.analyzed_at)))[0] ?? null;
}
export function distribution(records) {
  const counts = {completed:0,partial:0,not_analyzable:0,failed:0,unknown:0};
  for (const row of records) counts[row.analysis?.effective_state ?? 'unknown']++;
  return counts;
}
export function filterRecords(records, query, status) {
  const term = query.trim().toLowerCase();
  return records.filter(r => (!term || [r.endpoint_id,r.agent_id,r.name].some(v => String(v ?? '').toLowerCase().includes(term)))
    && (!status || (r.analysis?.effective_state ?? 'unknown') === status));
}
// Contact = last authenticated snapshot the backend accepted. It is not a ping or proof the machine is on.
export function contactLine(row) {
  if (!row.enabled) return 'Registro desativado';
  const state = label(row.contact_state ?? 'unknown');
  return row.last_contact_at ? `${state} · último contato ${date(row.last_contact_at)}` : `${state} · nenhum snapshot recebido`;
}
export function contactSummary(metadata) {
  const c = metadata?.contact_summary;
  if (!c) return null;
  return {enabled:c.enabled_endpoints,onSchedule:c.on_schedule,late:c.overdue+c.silent,never:c.never_received,future:c.future};
}
export const severityOrder = Object.freeze(['Crítica','Alta','Média','Baixa','Informativa']);
export function overviewMetrics(records) {
  const states=distribution(records);
  const severities=Object.fromEntries(severityOrder.map(name=>[name,0]));
  let complete=0,findings=0;
  const attention=[];
  for(const row of records) {
    const analysis=row.analysis;
    const current=analysis?.currentness==='current' && analysis?.freshness==='fresh';
    const evaluated=current ? analysis.findings ?? [] : [];
    const reasons=[];
    for(const finding of evaluated) {
      severities[finding.severity]=(severities[finding.severity]??0)+1;findings++;
    }
    if(current && analysis.effective_state==='completed') complete++;
    if(evaluated.length) reasons.push(`${evaluated.length} ${evaluated.length===1?'achado':'achados'} de segurança`);
    if(analysis?.effective_state==='failed') reasons.push('Falha na análise');
    else if(analysis?.effective_state==='partial') reasons.push('Análise parcial');
    else if(analysis?.effective_state==='not_analyzable') reasons.push('Sem conclusão aplicável');
    if(!analysis) reasons.push(row.analysisHasMore?'Resultado atual fora desta página de histórico':'Análise não verificada');
    else if(!current) reasons.push(analysis.freshness==='stale'?'Análise antiga':'Análise sem evidência atual');
    const inventory=row.inventory?.metadata;
    if(!inventory) reasons.push('Inventário não disponível');
    else {
      if(inventory.freshness==='stale') reasons.push('Coleta antiga');
      else if(inventory.freshness!=='fresh') reasons.push('Frescor da coleta não confirmado');
      if(inventory.collection_state==='partial') reasons.push('Coleta parcial');
      if(!inventory.is_latest_received_snapshot) reasons.push('Há recebimento posterior à projeção');
    }
    if(reasons.length) {
      const highest=severityOrder.find(severity=>evaluated.some(f=>f.severity===severity)) ?? null;
      // Display ordering, never a new risk score or classification.
      const priority=highest ? severityOrder.indexOf(highest) : analysis?.effective_state==='failed'?5:6;
      attention.push({record:row,reasons,highest,priority,hasFindings:evaluated.length>0,hasGaps:reasons.length>Number(evaluated.length>0)});
    }
  }
  attention.sort((a,b)=>a.priority-b.priority || a.record.endpoint_id.localeCompare(b.record.endpoint_id));
  return {states,severities,findings,complete,unverified:records.length-complete,total:records.length,attention,
    coverage:records.length?100*complete/records.length:null};
}
export function priorityEntries(records, metrics=overviewMetrics(records), filter='all') {
  const reviewed=new Set(metrics.attention.map(entry=>entry.record.endpoint_id));
  const all=[...metrics.attention,...records.filter(row=>!reviewed.has(row.endpoint_id)).map(record=>({
    record,reasons:['Sem pendência identificada nos controles suportados'],highest:null,hasFindings:false,hasGaps:false
  }))];
  return all.filter(entry=>filter==='all'||filter==='findings'&&entry.hasFindings||filter==='gaps'&&entry.hasGaps);
}
export class APIError extends Error {
  constructor(status,code=null) { super('Consulta indisponível'); this.status = status; this.code=code; }
}
export async function readJSON(path, signal, fetcher=fetch) {
  const timeout=AbortSignal.timeout(15000);
  let response;
  try { response = await fetcher(path, {signal:AbortSignal.any([signal,timeout]),credentials:'same-origin',cache:'no-store',redirect:'error',headers:{Accept:'application/json'}}); }
  catch(error) { if(timeout.aborted && !signal.aborted) throw new APIError(503); throw error; }
  if (!response.ok) {
    let code=null;
    if(response.status===400 && (response.headers.get('content-type')??'').startsWith('application/json')) {
      const text=await response.text();
      if(text.length<=4096) { try { const body=JSON.parse(text);if(body.schema_version==='dashboard.v1'&&body.error?.code==='pagination_expired')code='pagination_expired'; } catch {} }
    }
    throw new APIError(response.status,code);
  }
  if (!(response.headers.get('content-type') ?? '').startsWith('application/json')) throw new APIError(503);
  const text = await response.text();
  if (new TextEncoder().encode(text).length > 262144) throw new APIError(503);
  const result = JSON.parse(text);
  if (!['dashboard.v1','gateway-ui.v1'].includes(result.schema_version)) throw new APIError(503);
  return result;
}
export function pagePath(path, cursor, limit=8) {
  const query = new URLSearchParams({limit:String(limit)});
  if (cursor) query.set('cursor', cursor);
  return `${path}?${query}`;
}
export class Poller {
  constructor(task, onError, {interval=10000,setTimer=(callback,ms)=>setTimeout(callback,ms),clearTimer=id=>clearTimeout(id)}={}) {
    this.task=task; this.onError=onError; this.interval=interval; this.setTimer=setTimer; this.clearTimer=clearTimer;
    this.generation=0; this.running=false;
  }
  start() { this.stop(); this.running=true; this.cycle(this.generation); }
  stop() { this.running=false; this.generation++; this.clearTimer(this.timer); this.controller?.abort(); }
  async cycle(generation) {
    this.controller=new AbortController();
    try { await this.task(this.controller.signal); }
    catch (error) { if (this.running && generation===this.generation && error.name!=='AbortError') this.onError(error); }
    finally { if (this.running && generation===this.generation) this.timer=this.setTimer(()=>this.cycle(generation),this.interval); }
  }
}

// A signed expired cursor gets one recovery per poll cycle. Invalid signatures,
// unrelated 400s and a failed recovery never loop or hide the original error.
export async function recoverPagination(task, reset, signal) {
  try { return await task(signal); }
  catch(error) {
    if(signal.aborted || !(error instanceof APIError) || error.code!=='pagination_expired' || !reset()) throw error;
    return await task(signal);
  }
}
// Nodes whose focus, open state or scroll survive a re-render. data-keep-scroll marks a
// scroll container (the inventory drawer) that the 10 s refresh rebuilds; data-network-node
// is a focusable device on the network map (SVG, so not matched by the tag names).
export const INTERACTION_SELECTOR='button,input,select,textarea,a,summary,details,pre,.table-scroll,[data-keep-scroll],[data-network-node]';
export function markInteractions(root) {
  const counts=new Map();
  for(const node of root.querySelectorAll(INTERACTION_SELECTOR)) {
    const base=node.id?'id:'+node.id:[node.tagName,node.getAttribute('aria-label')??node.getAttribute('name')??node.getAttribute('href')??(node.tagName==='DETAILS'?node.querySelector('summary')?.textContent:node.textContent)??'',node.className].join('|');
    const count=counts.get(base)??0;counts.set(base,count+1);node.dataset.interactionKey=base+'|'+count;
  }
}
export function captureInteraction(root, active=root.ownerDocument.activeElement) {
  const state={focus:root.contains(active)?active.dataset.interactionKey:null,open:[],scroll:[]};
  if(state.focus && typeof active.selectionStart==='number')state.selection=[active.selectionStart,active.selectionEnd,active.selectionDirection];
  for(const node of root.querySelectorAll('[data-interaction-key]')) {
    if(node.tagName==='DETAILS'&&node.open)state.open.push(node.dataset.interactionKey);
    if(node.scrollTop||node.scrollLeft)state.scroll.push([node.dataset.interactionKey,node.scrollLeft,node.scrollTop]);
  }
  return state;
}
export function restoreInteraction(root, state) {
  markInteractions(root);
  const nodes=new Map([...root.querySelectorAll('[data-interaction-key]')].map(n=>[n.dataset.interactionKey,n]));
  for(const key of state.open){const node=nodes.get(key);if(node?.tagName==='DETAILS')node.open=true;}
  const focused=nodes.get(state.focus);
  // An action that disappeared or became disabled must not focus another action.
  if(focused&&!focused.disabled){focused.focus({preventScroll:true});if(state.selection&&typeof focused.setSelectionRange==='function'){try{focused.setSelectionRange(...state.selection);}catch{}}}
  for(const [key,x,y] of state.scroll){const node=nodes.get(key);if(node){node.scrollLeft=x;node.scrollTop=y;}}
}

export function historyPage(items,state='',after='') {
  const from=after?Date.parse(after+'T00:00:00Z'):null;
  return items.filter(row=>(!state||row.state===state)&&(!after||Number.isFinite(from)&&Date.parse(row.analyzed_at)>=from))
    .slice().sort((a,b)=>Date.parse(b.analyzed_at)-Date.parse(a.analyzed_at)||a.snapshot_id.localeCompare(b.snapshot_id)||a.analysis_id.localeCompare(b.analysis_id));
}

// Per-client PDF report (server-generated). The viewer's UTC offset makes the PDF
// show the same local dates as the dashboard; the company name only labels the cover.
export const REPORT_PERMISSIONS=Object.freeze(['endpoints:read','inventory:read','analyses:read']);
export const REPORT_MAX_BYTES=16*1024*1024;
export function reportPath(client,company='',offsetMinutes=-new Date().getTimezoneOffset()) {
  const query=new URLSearchParams();
  const name=String(company??'').trim().slice(0,80);
  if(name)query.set('company',name);
  if(Number.isInteger(offsetMinutes)&&Math.abs(offsetMinutes)<=840)query.set('utc_offset',String(offsetMinutes));
  const text=query.toString();
  return `/dashboard/v1/clients/${encodeURIComponent(client)}/report${text?'?'+text:''}`;
}
export async function fetchReport(path, signal, fetcher=fetch) {
  const timeout=AbortSignal.timeout(60000);
  let response;
  try { response=await fetcher(path,{signal:AbortSignal.any([signal,timeout]),credentials:'same-origin',cache:'no-store',redirect:'error',headers:{Accept:'application/pdf, application/json'}}); }
  catch(error) { if(timeout.aborted&&!signal.aborted)throw new APIError(503); throw error; }
  if(!response.ok)throw new APIError(response.status);
  if((response.headers.get('content-type')??'').split(';')[0]!=='application/pdf')throw new APIError(503);
  const blob=await response.blob();
  if(blob.size>REPORT_MAX_BYTES||blob.size<5)throw new APIError(503);
  const head=new TextDecoder().decode(await blob.slice(0,5).arrayBuffer());
  if(head!=='%PDF-')throw new APIError(503);
  const named=/^attachment; filename="(relatorio-seguranca-[a-z0-9-]{1,48}-\d{8}\.pdf)"$/.exec(response.headers.get('content-disposition')??'');
  return {blob,filename:named?named[1]:'relatorio-seguranca.pdf'};
}

// Inventory observations: readable names and values instead of raw JSON/null.
const fieldNames=Object.freeze({'identity.hostname':'Nome do computador','identity.windows_edition':'Edição do Windows','identity.windows_version':'Versão do Windows','identity.windows_build':'Build do Windows','identity.architecture':'Arquitetura','identity.uptime_seconds':'Tempo ligado','inventory.cpu':'Processador','inventory.ram_total_bytes':'Memória RAM','inventory.disks_status':'Discos locais','inventory.interfaces_status':'Adaptadores de rede físicos'});
const itemNames=Object.freeze({disks:'Disco',interfaces:'Adaptador'});
const propertyNames=Object.freeze({name:'nome',total_bytes:'capacidade',free_bytes:'espaço livre',used_bytes:'espaço usado',description:'descrição',enabled:'ativo'});
const errorNames=Object.freeze({timeout:'tempo esgotado',source_unavailable:'fonte indisponível',permission_denied:'permissão negada',output_limit:'saída acima do limite',windows_api_failed:'falha da API do Windows',output_read_failed:'falha ao ler a saída',unexpected_output:'resposta inesperada',collector_failed:'falha do coletor',snapshot_limit:'snapshot acima do limite'});
export const POLICY_SOURCE='Local/collection-policy';
export function fieldLabel(path) {
  if (fieldNames[path]) return fieldNames[path];
  const item=/^inventory\.(disks|interfaces)\[(\d+)\]\.(\w+)$/.exec(String(path??''));
  return item?`${itemNames[item[1]]} ${Number(item[2])+1} · ${propertyNames[item[3]]??item[3]}`:String(path??'');
}
export function bytes(value) {
  if (typeof value!=='number' || !Number.isFinite(value) || value<0) return String(value);
  const units=['B','KB','MB','GB','TB','PB'];let index=0,amount=value;
  while (amount>=1024 && index<units.length-1) {amount/=1024;index++;}
  return `${amount.toLocaleString('pt-BR',{maximumFractionDigits:index?1:0})} ${units[index]}`;
}
export function duration(seconds) {
  if (!Number.isInteger(seconds) || seconds<0) return String(seconds);
  const days=Math.floor(seconds/86400),hours=Math.floor(seconds%86400/3600),minutes=Math.floor(seconds%3600/60);
  return days?`${days} d ${hours} h`:hours?`${hours} h ${minutes} min`:`${minutes} min`;
}
export function observationValue(o) {
  if (o?.status!=='ok') {
    if (o?.source===POLICY_SOURCE) return 'Não coletado · grupo desativado na configuração do agente';
    if (o?.status==='not_available') return 'Não informado pelo Windows';
    if (o?.status==='not_applicable') return 'Não se aplica a este sistema';
    if (o?.status==='collection_failed') return `Falha na coleta · ${errorNames[o.collection_error]??label(o.collection_error)}`;
    return 'Não verificado';
  }
  const path=String(o.field),value=o.value;
  if (typeof value==='boolean') return value?'Sim':'Não';
  if (path.endsWith('_bytes')) return bytes(value);
  if (path==='identity.uptime_seconds') return duration(value);
  if (path==='inventory.disks_status') return `${value} ${value===1?'disco':'discos'}`;
  if (path==='inventory.interfaces_status') return `${value} ${value===1?'adaptador':'adaptadores'}`;
  return String(value);
}
// The login lasts while at least one dashboard tab stays open. A tab keeps a
// marker in sessionStorage (gone when the tab closes); a new tab is accepted
// only if it is the page of a fresh login or another open tab vouches for it.
export const TAB_MARKER='berga-sentinel-tab';
export async function claimTab(storage, session, askPeer) {
  try { if(storage.getItem(TAB_MARKER)) return true; } catch { return false; }
  if(session?.new_login===true || await askPeer()) { storage.setItem(TAB_MARKER,'1'); return true; }
  return false;
}
export function tabPeer(channel, storage, wait=500, setTimer=setTimeout, clearTimer=clearTimeout) {
  if(!channel) return {ask:()=>Promise.resolve(false)};
  channel.addEventListener('message',event=>{ try { if(event.data==='ping'&&storage.getItem(TAB_MARKER)) channel.postMessage('pong'); } catch {} });
  return {ask:()=>new Promise(resolve=>{
    const done=value=>{clearTimer(timer);channel.removeEventListener('message',listen);resolve(value);};
    const listen=event=>{if(event.data==='pong')done(true);};
    const timer=setTimer(()=>done(false),wait);
    channel.addEventListener('message',listen);channel.postMessage('ping');
  })};
}

// Grouped endpoint profile: one entry per disk/adapter instead of one row per property.
// Only "ok" values are shown as facts; every other status stays visible as a gap.
export function adapterType(name,description) {
  const text=`${name??''} ${description??''}`.toLowerCase();
  // Host-only/VPN/hypervisor adapters often say "Ethernet" in their name: check them first.
  if (/virtualbox|vmware|hyper-v|virtual|tap-windows|wireguard|wintun|vpn|loopback|tunnel/.test(text)) return 'Virtual';
  if (/bluetooth/.test(text)) return 'Bluetooth';
  if (/wi-?fi|wireless|wlan|802\.11|sem fio/.test(text)) return 'Wi-Fi';
  if (/ethernet|gbe|gigabit|\blan\b|i2\d\d|realtek pcie|killer e/.test(text)) return 'Ethernet';
  if (/wwan|mobile broadband|lte|5g/.test(text)) return 'Celular';
  return 'Outro';
}
export function inventoryProfile(items) {
  const byField=new Map((items??[]).map(o=>[String(o.field),o]));
  const okValue=path=>{const o=byField.get(path);return o?.status==='ok'?o.value:null;};
  const gaps=[];
  for (const o of byField.values()) if (o.status!=='ok') gaps.push({field:o.field,label:fieldLabel(o.field),value:observationValue(o)});
  const lists={disks:new Map(),interfaces:new Map()};
  for (const [path,o] of byField) {
    const m=/^inventory\.(disks|interfaces)\[(\d+)\]\.(\w+)$/.exec(path);
    if (!m) continue;
    const index=Number(m[2]),entry=lists[m[1]].get(index)??{index};
    if (o.status==='ok') entry[m[3]]=o.value;
    lists[m[1]].set(index,entry);
  }
  const ordered=map=>[...map.values()].sort((a,b)=>a.index-b.index);
  const disks=ordered(lists.disks).map(d=>{
    const total=Number.isFinite(d.total_bytes)?d.total_bytes:null;
    const free=Number.isFinite(d.free_bytes)?d.free_bytes:null;
    const used=Number.isFinite(d.used_bytes)?d.used_bytes:(total!=null&&free!=null?total-free:null);
    const percent=total>0&&used!=null?Math.min(100,Math.max(0,Math.round(used/total*100))):null;
    return {name:d.name??`Disco ${d.index+1}`,total,free,used,percent,low:percent!=null&&percent>=90};
  });
  const adapters=ordered(lists.interfaces).map(a=>({name:a.name??`Adaptador ${a.index+1}`,description:a.description??null,
    type:adapterType(a.name,a.description),enabled:typeof a.enabled==='boolean'?a.enabled:null}));
  const count=(path,list)=>{const value=okValue(path);return Number.isInteger(value)?value:list.length;};
  const disksTotal=disks.reduce((sum,d)=>sum+(d.total??0),0),disksFree=disks.reduce((sum,d)=>sum+(d.free??0),0);
  return {
    hostname:okValue('identity.hostname'),
    windows:{edition:okValue('identity.windows_edition'),version:okValue('identity.windows_version'),build:okValue('identity.windows_build'),
      architecture:okValue('identity.architecture'),uptime:okValue('identity.uptime_seconds')},
    hardware:{cpu:okValue('inventory.cpu'),ram:okValue('inventory.ram_total_bytes')},
    disks,diskCount:count('inventory.disks_status',disks),
    storage:disks.some(d=>d.total!=null)?{total:disksTotal,free:disksFree,percent:disksTotal?Math.round((disksTotal-disksFree)/disksTotal*100):null}:null,
    adapters,adapterCount:count('inventory.interfaces_status',adapters),
    activeAdapters:adapters.filter(a=>a.enabled===true).length,
    gaps,observations:byField.size};
}
export function windowsSummary(windows) {
  const parts=[windows?.edition,windows?.build?`build ${windows.build}`:null].filter(Boolean);
  return parts.length?parts.join(' · '):null;
}
// "há 12 min": how old the newest collection is. Polling every few seconds does
// not make data fresher; the agent's own schedule does, so the page says so.
export function ago(value, now=Date.now()) {
  const at=Date.parse(value);
  if(!Number.isFinite(at)) return null;
  const minutes=Math.floor((now-at)/60000);
  if(minutes<1) return 'agora há pouco';
  if(minutes<60) return `há ${minutes} min`;
  const hours=Math.floor(minutes/60);
  return hours<48?`há ${hours} h`:`há ${Math.floor(hours/24)} dias`;
}
export function newestCollection(records) {
  return records.map(r=>r.inventory?.metadata?.completed_at).filter(v=>Number.isFinite(Date.parse(v))).sort().at(-1)??null;
}
// Windows security controls of one analysed snapshot, each with its own state, so
// the security view shows Firewall/Defender/UAC/Windows Update instead of only
// findings. Each card also carries the outcome of the Core rules behind it (and the
// worst severity when a rule produced a finding).
const firewallProfileNames=Object.freeze({Domain:'Domínio',Private:'Privado',Public:'Público'});
const networkCategoryNames=Object.freeze({Public:'Pública',Private:'Privada',DomainAuthenticated:'Domínio'});
const updateServiceNames=Object.freeze({Running:'em execução',Stopped:'parado no momento (o Windows o inicia quando precisa)',Paused:'pausado',StartPending:'iniciando',StopPending:'parando',ContinuePending:'retomando',PausePending:'pausando'});
const ruleOutcome=Object.freeze({finding:'Regra avaliada · gerou achado',no_finding:'Regra avaliada · sem achado'});
export const UPDATE_ATTENTION_DAYS=35;
export const SIGNATURE_ATTENTION_DAYS=7;
// Calendar days in the viewer's time zone: yesterday 22:00 -> today 07:00 is 1 day, not 0.
export function calendarDays(at,seen) {
  const day=ms=>{const d=new Date(ms);return Date.UTC(d.getFullYear(),d.getMonth(),d.getDate());};
  return Math.max(0,Math.round((day(seen)-day(at))/86400000));
}
const localDateTime=ms=>new Date(ms).toLocaleString('pt-BR',{day:'2-digit',month:'2-digit',year:'numeric',hour:'2-digit',minute:'2-digit'});
const defenderModes=Object.freeze({'Normal':'normal (protegendo)','Passive Mode':'passivo','SxS Passive Mode':'passivo (lado a lado)','EDR Block Mode':'bloqueio EDR','Not running':'parado'});
const uacLevels=Object.freeze({0:'eleva sem perguntar',1:'pede senha na tela protegida',2:'pede confirmação na tela protegida',3:'pede senha',4:'pede confirmação',5:'padrão do Windows (confirma programas de terceiros)'});
const startTypes=Object.freeze({Automatic:'automático',AutomaticDelayedStart:'automático (atrasado)',Manual:'manual (o Windows inicia quando precisa)',Disabled:'desativado',Boot:'na inicialização',System:'pelo sistema'});
const bitlockerStates=Object.freeze({0:{tone:'unknown',status:'Disco não suporta criptografia'},1:{tone:'ok',status:'Ativada'},2:{tone:'alert',status:'Desativada',detail:'Sem criptografia, os dados podem ser lidos se o computador for perdido ou roubado'},
  3:{tone:'unknown',status:'Criptografando agora'},4:{tone:'alert',status:'Sendo removida (descriptografando)'},5:{tone:'alert',status:'Suspensa',detail:'A proteção está pausada; retome-a no Windows'},6:{tone:'ok',status:'Ativada (disco bloqueado)'}});
export function securityControls(analysis) {
  const byField=new Map((analysis?.security_observations??[]).map(o=>[String(o.field),o]));
  for (const e of analysis?.evaluations??[]) for (const o of e.observations??[]) if(!byField.has(String(o.field))) byField.set(String(o.field),o);
  const ok=path=>{const o=byField.get(path);return o?.status==='ok'?o.value:null;};
  // A field absent from the snapshot means the agent predates it (schema 1.0).
  const gap=path=>{const o=byField.get(path);return o?observationValue(o):'Não verificado · requer o agente atualizado';};
  const daysBefore=path=>{const o=byField.get(path),at=Date.parse(o?.status==='ok'?o.value:null),seen=Date.parse(o?.observed_at);
    return Number.isFinite(at)&&Number.isFinite(seen)?calendarDays(at,seen):null;};
  const evaluation=kind=>(analysis?.evaluations??[]).find(e=>e.evidence_kind===kind);
  // A card can rest on several rules (Defender: antivirus + protection health). An
  // analysis made before a rule existed has no evaluation for it: fallback text.
  const rule=(kinds,fallback=null)=>{const list=[].concat(kinds).map(evaluation).filter(Boolean);if(!list.length)return fallback;
    if(list.some(e=>e.state==='finding')){const ids=new Set(list.map(e=>e.rule_id).filter(Boolean));
      const worst=severityOrder.find(s=>(analysis?.findings??[]).some(f=>ids.has(f.rule_id)&&f.severity===s));
      return ruleOutcome.finding+(worst?` (gravidade ${worst})`:'');}
    const pending=list.find(e=>e.state!=='no_finding');
    return !pending?ruleOutcome.no_finding:`Regra não avaliada${list.length>1&&list.some(e=>e.state==='no_finding')?' por completo':''} · ${label(pending.state)}`;};
  const items=(prefix)=>{const list=new Map();for(const [path,o] of byField){const m=new RegExp('^'+prefix.replace(/[.[\]]/g,'\\$&')+'\\[(\\d+)\\](?:\\.(\\w+))?$').exec(path);if(!m)continue;const entry=list.get(Number(m[1]))??{index:Number(m[1])};if(o.status==='ok')entry[m[2]??'value']=o.value;list.set(entry.index,entry);}return [...list.values()].sort((a,b)=>a.index-b.index);};
  const yes=(value,on,off)=>value===true?on:value===false?off:'não informado';
  // Firewall: every profile must be enabled.
  const profiles=items('security.firewall_profiles');
  const known=profiles.filter(p=>typeof p.enabled==='boolean');
  const disabled=known.filter(p=>p.enabled===false);
  const networks=items('security.active_profiles').map(p=>networkCategoryNames[p.value]??p.value).filter(Boolean);
  // Schema 1.2: what the profile does with inbound connections no rule allows (NotConfigured = Windows default, block).
  const inbound=name=>ok(`security.firewall_${String(name).toLowerCase()}_inbound`);
  const inboundText=name=>({Allow:' · entrada liberada',Block:' · entrada bloqueada',NotConfigured:' · entrada bloqueada'})[inbound(name)]??'';
  const allowIn=['Domain','Private','Public'].filter(n=>inbound(n)==='Allow');
  const firewall={id:'firewall',title:'Firewall do Windows',
    tone:byField.get('security.firewall_status')?.status!=='ok'||!known.length?'unknown':disabled.length||allowIn.length?'alert':known.length===profiles.length?'ok':'unknown',
    details:[...profiles.map(p=>`${firewallProfileNames[p.name]??p.name??'Perfil '+(p.index+1)}: ${yes(p.enabled,'ativado','desativado')}${p.enabled===true?inboundText(p.name):''}`),
      networks.length?`Rede em uso: ${networks.join(', ')}`:null,
      allowIn.length?'Conexões de entrada sem regra são aceitas; o padrão do Windows é bloquear':null],rule:rule(['windows.firewall.disabled_profiles','windows.firewall.inbound_default'])};
  firewall.status=disabled.length?`Desativado em ${disabled.length} ${disabled.length===1?'perfil':'perfis'}`:
    firewall.tone==='alert'?`Entrada liberada por padrão: ${allowIn.map(n=>firewallProfileNames[n]).join(', ')}`:
    firewall.tone==='ok'?'Ativado em todos os perfis':
    byField.get('security.firewall_status')?.status!=='ok'?gap('security.firewall_status'):'Estado dos perfis não informado';
  // Schema 1.2: antivirus products registered in Windows Security Center (Defender included).
  const avCount=byField.get('security.antivirus_status');
  const products=items('security.antivirus_products');
  const activeAv=products.filter(p=>p.enabled===true),outdatedAv=activeAv.filter(p=>p.up_to_date===false);
  const thirdParty=activeAv.filter(p=>typeof p.name==='string'&&!/defender/i.test(p.name));
  const covered=thirdParty.length>0&&thirdParty.every(p=>p.up_to_date===true);
  // Microsoft Defender: antivirus, realtime protection, signature age and tamper protection.
  const av=ok('security.defender_enabled'),realtime=ok('security.defender_realtime_enabled'),signatures=ok('security.defender_signature_version');
  const sigDays=daysBefore('security.defender_signature_updated'),tamper=ok('security.defender_tamper_protected');
  const mode=ok('security.defender_running_mode'),passive=mode!=null&&mode!=='Normal';
  // Another up-to-date antivirus in control makes a passive or disabled Defender expected, not a gap.
  const replaced=covered&&(av===false||passive);
  const defenderAlert=!replaced&&(av===false||realtime===false||passive||(sigDays!=null&&sigDays>SIGNATURE_ATTENTION_DAYS)||tamper===false);
  const defender={id:'defender',title:'Microsoft Defender',
    tone:replaced?'ok':defenderAlert?'alert':av===true&&realtime===true?'ok':'unknown',
    status:replaced?`${passive&&av===true?'Em modo passivo':'Desativado'}: ${thirdParty.map(p=>p.name).join(', ')} protege o computador`:av===true?(passive?(/passive/i.test(mode)?'Em modo passivo: outro antivírus está no controle':`Antivírus em modo ${mode}`):realtime===false?'Antivírus ativo, proteção em tempo real desligada':sigDays!=null&&sigDays>SIGNATURE_ATTENTION_DAYS?`Antivírus ativo, assinaturas de ${sigDays} dias atrás`:'Antivírus ativo'):av===false?'Antivírus desativado':gap('security.defender_enabled'),
    details:[`Proteção em tempo real: ${realtime!=null?yes(realtime,'ativada','desativada'):gap('security.defender_realtime_enabled').toLowerCase()}`,
      sigDays!=null?`Assinaturas de vírus atualizadas ${sigDays===0?'no dia da coleta':`há ${sigDays} ${sigDays===1?'dia':'dias'}`}`:null,
      signatures?`Versão das assinaturas: ${signatures}`:null,
      tamper!=null?`Proteção contra adulteração: ${yes(tamper,'ativada','desativada')}`:null,
      mode!=null?`Modo do Defender: ${defenderModes[mode]??mode}`:null],rule:rule(['windows.defender.antivirus_enabled','windows.defender.protection'])};
  // UAC.
  const lua=ok('security.uac_enabled'),prompt=ok('security.uac_admin_prompt'),secureDesktop=ok('security.uac_secure_desktop');
  const silent=lua===true&&prompt===0;
  const uac={id:'uac',title:'Controle de Conta de Usuário (UAC)',tone:lua===false||silent?'alert':lua===true?'ok':'unknown',
    status:silent?'Ativado, mas administradores não recebem confirmação':lua===true?'Ativado':lua===false?'Desativado':gap('security.uac_enabled'),
    details:['Pede confirmação antes de mudanças com permissão de administrador',
      prompt!=null?`Nível para administradores: ${uacLevels[prompt]??prompt}`:null,
      secureDesktop!=null?`Tela protegida na confirmação: ${yes(secureDesktop,'sim','não')}`:null],rule:rule(['windows.uac.enable_lua','windows.uac.admin_prompt'])};
  // Windows Update: last installation, measured against the collection time, and pending restart.
  const lastObs=byField.get('security.updates_last_install'),last=ok('security.updates_last_install'),service=ok('security.updates_service_state');
  const lastAt=Date.parse(last),days=daysBefore('security.updates_last_install'),reboot=ok('security.reboot_pending');
  const pending=ok('security.updates_pending_count'),searchAt=Date.parse(ok('security.updates_last_search'));
  const startType=ok('security.updates_service_start'),serviceOff=startType==='Disabled';
  const pausedAt=Date.parse(ok('security.updates_paused_until')),pausedSeen=Date.parse(byField.get('security.updates_paused_until')?.observed_at);
  const paused=Number.isFinite(pausedAt)&&Number.isFinite(pausedSeen)&&pausedAt>pausedSeen;
  const pausedText=paused?new Date(pausedAt).toLocaleDateString('pt-BR'):null;
  const update={id:'updates',title:'Windows Update',tone:serviceOff||paused||reboot===true||pending>0||(days!=null&&days>UPDATE_ATTENTION_DAYS)?'alert':days==null?'unknown':'ok',
    status:serviceOff?'Serviço Windows Update desativado':paused?`Atualizações pausadas até ${pausedText}`:reboot===true?(pending>0?`Reinício pendente e ${pending} ${pending===1?'atualização':'atualizações'} sem instalar`:'Reinício pendente para concluir atualizações'):pending>0?`${pending} ${pending===1?'atualização disponível':'atualizações disponíveis'} sem instalar`:
      days==null?(lastObs?.status==='ok'?'Nenhuma instalação registrada pelo Windows':gap('security.updates_last_install')):
      days>UPDATE_ATTENTION_DAYS?`Sem instalar atualizações há ${days} dias`:
      days===0?'Atualização instalada no dia da coleta':`Atualização instalada há ${days} ${days===1?'dia':'dias'}`,
    details:[Number.isFinite(lastAt)?'Última instalação: '+localDateTime(lastAt):null,
      pending!=null?`Disponíveis sem instalar: ${pending}`:null,
      reboot!=null?`Reinício pendente: ${reboot?'sim':'não'}`:null,
      Number.isFinite(searchAt)?'Última busca do Windows: '+localDateTime(searchAt):null,
      `Serviço Windows Update: ${service?updateServiceNames[service]??service:gap('security.updates_service_state').toLowerCase()}`,
      startType?`Início do serviço: ${startTypes[startType]??startType}`:null,
      paused?`Pausadas até: ${pausedText}`:null],
    rule:rule('windows.updates.status',`Indicativo · sem regra de achado (atenção: pendências ou mais de ${UPDATE_ATTENTION_DAYS} dias sem instalar)`)};
  // Schema 1.1 hardening controls; an older agent does not collect them.
  const indicative='Indicativo · análise anterior sem regra de achado';
  const drive=ok('security.bitlocker_system_drive'),driveState=bitlockerStates[drive];
  const bitlocker={id:'bitlocker',title:'Criptografia do disco (BitLocker)',tone:driveState?.tone??'unknown',
    status:driveState?.status??gap('security.bitlocker_system_drive'),
    details:['Disco do sistema (onde o Windows está instalado)',driveState?.detail],rule:rule('windows.bitlocker.system_drive',indicative)};
  const boot=ok('security.secure_boot_enabled'),bootObs=byField.get('security.secure_boot_enabled');
  const secureBoot={id:'secure_boot',title:'Inicialização segura (Secure Boot)',tone:boot===true?'ok':boot===false?'alert':'unknown',
    status:boot===true?'Ativada':boot===false?'Desativada':bootObs?.status==='not_available'?'Não disponível neste computador (BIOS legado)':gap('security.secure_boot_enabled'),
    details:['Impede que programas maliciosos carreguem antes do Windows'],rule:rule('windows.secure_boot.enabled',indicative)};
  const rdp=ok('security.remote_desktop_enabled'),nla=ok('security.remote_desktop_nla');
  const remote={id:'remote_desktop',title:'Área de Trabalho Remota',tone:rdp===false?'ok':rdp===true?'alert':'unknown',
    status:rdp===false?'Desativada':rdp===true?(nla===false?'Ativada sem autenticação prévia':'Ativada'):gap('security.remote_desktop_enabled'),
    details:[rdp===true?'Deixe ativada só se alguém precisa acessar este computador remotamente':'Acesso remoto ao computador pela rede',
      rdp===true&&nla!=null?`Autenticação no nível da rede (NLA): ${yes(nla,'exigida','não exigida')}`:null],rule:rule('windows.remote_desktop.exposure',indicative)};
  const smb=ok('security.smb1_enabled');
  const smb1={id:'smb1',title:'Compartilhamento antigo (SMBv1)',tone:smb===false?'ok':smb===true?'alert':'unknown',
    status:smb===false?'Desativado':smb===true?'Ativado':gap('security.smb1_enabled'),
    details:['Protocolo antigo de compartilhamento de arquivos, explorado por ransomware'],rule:rule('windows.smb1.enabled',indicative)};
  const guestOn=ok('security.guest_account_enabled'),adminOn=ok('security.admin_account_enabled');
  const guest={id:'guest',title:'Contas internas (Convidado e Administrador)',tone:guestOn===true||adminOn===true?'alert':guestOn===false&&adminOn===false?'ok':'unknown',
    status:guestOn===true&&adminOn===true?'Convidado e Administrador ativados':guestOn===true?'Conta Convidado ativada':adminOn===true?'Administrador interno ativado':
      guestOn===false&&adminOn===false?'Desativadas':gap(guestOn==null?'security.guest_account_enabled':'security.admin_account_enabled'),
    details:[`Convidado (sem senha): ${guestOn!=null?yes(guestOn,'ativada','desativada'):gap('security.guest_account_enabled').toLowerCase()}`,
      `Administrador interno (alvo comum de ataques): ${adminOn!=null?yes(adminOn,'ativado','desativado'):gap('security.admin_account_enabled').toLowerCase()}`],rule:rule('windows.accounts.builtin',indicative)};
  // Schema 1.2 coverage controls.
  const antivirus={id:'antivirus',title:'Antivírus',
    tone:avCount?.status!=='ok'?'unknown':!activeAv.length||outdatedAv.length?'alert':'ok',
    status:avCount?.status==='not_available'?'Não disponível neste Windows (sem Central de Segurança)':avCount?.status!=='ok'?gap('security.antivirus_status'):
      !activeAv.length?(products.length?'Nenhum antivírus ativo':'Nenhum antivírus registrado'):
      outdatedAv.length?`Assinaturas desatualizadas: ${outdatedAv.map(p=>p.name??'antivírus sem nome').join(', ')}`:
      activeAv.length===1?`${activeAv[0].name??'Antivírus'} ativo e atualizado`:`${activeAv.length} antivírus ativos e atualizados`,
    details:[...products.map(p=>`${p.name??'Antivírus sem nome'}: ${p.enabled===true?'ativo':p.enabled===false?'desligado':'estado não informado'}${p.up_to_date===true?' · atualizado':p.up_to_date===false?' · desatualizado':''}`),
      'Antivírus registrados na Central de Segurança do Windows'],rule:rule('windows.antivirus.status',indicative)};
  const users=ok('security.local_users_enabled'),admins=ok('security.local_admins_enabled');
  const accounts={id:'local_accounts',title:'Contas locais e administradores',tone:admins==null?'unknown':admins>1?'alert':'ok',
    status:admins==null?gap('security.local_admins_enabled'):admins>1?`${admins} contas administradoras ativas`:
      `${users??'?'} ${users===1?'conta ativa':'contas ativas'}, ${admins===0?'nenhuma administradora':'1 administradora'}`,
    details:[users!=null?`Contas locais ativas: ${users}`:null,admins!=null?`Administradoras ativas: ${admins}`:null,
      admins>1?'Deixe uma só conta administradora e use contas comuns no dia a dia':'Desative contas que ninguém usa mais',
      'Contas de domínio ou do Microsoft Entra ID não entram na contagem'],rule:rule('windows.accounts.local_admins',indicative)};
  const controls=[firewall,defender,update,bitlocker,uac,secureBoot,remote,smb1,guest,antivirus,accounts].map(c=>({...c,details:c.details.filter(Boolean)}));
  return {controls,ok:controls.filter(c=>c.tone==='ok').length,alert:controls.filter(c=>c.tone==='alert').length,unknown:controls.filter(c=>c.tone==='unknown').length};
}
// Network change events (network schema 2): one short sentence each, newest first.
// Marcadores observados de cada serviço (network_scan.v2). Só o que o serviço
// mostrou; o painel não deduz vulnerabilidade de uma porta aberta.
export const SERVICE_FLAG_TEXT={tls:'TLS',tls_legacy:'aceita TLS antigo (1.0/1.1)',cert_self_signed:'certificado autoassinado',
  cert_expired:'certificado vencido',smb1:'aceita SMBv1',rdp_nla_required:'exige NLA',rdp_nla_not_required:'não exige NLA',
  telnet:'Telnet sem criptografia',ftp_no_tls:'FTP sem TLS'};
export function serviceLines(d) {
  const byPort=new Map((d?.services??[]).map(s=>[s.port,s]));
  return (d?.open_ports??[]).map(port=>{
    const s=byPort.get(port),notes=(s?.flags??[]).filter(f=>f!=='tls').map(f=>SERVICE_FLAG_TEXT[f]??f);
    return [String(port),s?.product||s?.name,notes.join(', ')].filter(Boolean).join(' · ');
  });
}
export function identificationLines(d) {
  const lines=[];
  if(d?.device_type)lines.push(d.type_confidence!=null?`${d.device_type} (${d.type_confidence}%)`:d.device_type);
  if(d?.os_hint&&d.os_hint!==d.device_type)lines.push(`Sistema: ${d.os_hint}${d.os_confidence!=null?` (${d.os_confidence}%)`:''}`);
  return lines.length?lines:['—'];
}
// Categorias da aba Rede a partir do tipo provável (texto do auditor).
export const NETWORK_CATEGORIES=['Computador','Celular ou tablet','Impressora','Roteador ou Wi-Fi','TV ou mídia','Outro'];
export function networkCategory(d) {
  const t=(d?.device_type??'').toLowerCase();
  if(/roteador|gateway|ponto de acesso|equipamento de rede/.test(t))return 'Roteador ou Wi-Fi';
  if(t.includes('impressora'))return 'Impressora';
  if(/android|iphone|ipad|celular|tablet|apple/.test(t))return 'Celular ou tablet';
  if(/tv |tv$|mídia/.test(t))return 'TV ou mídia';
  if(/windows|computador|linux|unix/.test(t))return 'Computador';
  return 'Outro';
}
export const networkKey=d=>d?.mac??`ip:${d?.ip}`;
export function networkSystem(d) { return d?.os_hint??'Não identificado'; }
export function networkFilterValues(items) {
  const uniq=values=>[...new Set(values.filter(Boolean))].sort((a,b)=>a.localeCompare(b,'pt-BR'));
  return {categories:NETWORK_CATEGORIES.filter(c=>items.some(d=>networkCategory(d)===c)),
    vendors:uniq(items.map(d=>d.vendor)),systems:uniq(items.map(networkSystem))};
}
export function filterNetworkDevices(items,f={}) {
  const query=(f.query??'').trim().toLowerCase(),order=['Crítica','Alta','Média','Baixa','Informativa'];
  return items.filter(d=>(!f.category||networkCategory(d)===f.category)&&(!f.vendor||d.vendor===f.vendor)
    &&(!f.os||networkSystem(d)===f.os)&&(!f.presence||(d.presence??(d.active?'online':'no_response'))===f.presence)
    &&(!f.severity||(f.severity==='none'?!(d.findings??[]).length
      :(d.findings??[]).some(x=>order.indexOf(x.severity)<=order.indexOf(f.severity))))
    &&(!f.recent||isRecentDevice(d,f.reference,f.baseline))
    &&(!query||[d.ip,d.hostname,d.mac,d.vendor,d.device_type].some(v=>(v??'').toLowerCase().includes(query))));
}
export const FINDING_BASIS_TEXT={'observado':'Observado','a investigar':'A investigar','mudança':'Mudança recente'};
// Achados de rede de um aparelho resumidos para a tabela: quantidade e o pior.
export function deviceFindingSummary(d) {
  const list=d?.findings??[];
  if(!list.length)return null;
  const order=['Crítica','Alta','Média','Baixa','Informativa'];
  const worst=list.map(f=>f.severity).sort((a,b)=>order.indexOf(a)-order.indexOf(b))[0];
  return {count:list.length,worst,text:`${list.length} ${list.length===1?'achado':'achados'}`};
}
export function networkFindingWhere(f) {
  return [f.hostname,f.ip,f.port?`porta ${f.port}`:null].filter(Boolean).join(' · ');
}
export function networkEventText(e) {
  const d=e?.detail??{},who=d.hostname??e?.ip??'Dispositivo';
  switch(e?.kind) {
    case 'new_device': return `Dispositivo novo na rede: ${[d.hostname,e.ip,d.vendor].filter(Boolean).join(' · ')}`;
    case 'back_online': return `${e.ip} voltou a responder`;
    case 'went_offline': return `${e.ip} parou de responder (visto por último ${date(d.last_seen_at)})`;
    case 'ip_changed': return `Mudou de IP: ${d.before} para ${d.after}`;
    case 'hostname_changed': return `${e.ip} mudou de nome: ${d.before} para ${d.after}`;
    case 'port_opened': return `${e.ip}: porta ${d.port} abriu`;
    case 'port_closed': return `${e.ip}: porta ${d.port} fechou`;
    default: return `${who}: mudança registrada`;
  }
}
// Overview: compliance score, exposure, recommendations and changes (Defender/Tenable pattern).
// The score is approved checks over evaluated checks; checks that could not be verified are
// counted apart and never turn into failures.
export const CONTROL_NAMES=Object.freeze({firewall:'Firewall do Windows',defender:'Microsoft Defender',updates:'Windows Update',bitlocker:'BitLocker',uac:'UAC',secure_boot:'Secure Boot',remote_desktop:'Área de Trabalho Remota',smb1:'SMBv1',guest:'Contas internas',antivirus:'Antivírus',local_accounts:'Contas administradoras'});
const CONTROL_ACTIONS=Object.freeze({firewall:'Ativar o Firewall do Windows em todos os perfis',defender:'Reativar a proteção do Microsoft Defender',updates:'Instalar as atualizações do Windows',bitlocker:'Ligar o BitLocker no disco do sistema',uac:'Reativar o Controle de Conta de Usuário',secure_boot:'Ativar o Secure Boot',remote_desktop:'Restringir a Área de Trabalho Remota',smb1:'Desativar o compartilhamento antigo SMBv1',guest:'Desativar as contas internas Convidado e Administrador',antivirus:'Manter um antivírus ativo e atualizado',local_accounts:'Reduzir as contas administradoras'});
export function postureCounts(records) {
  let ok=0,alert=0,unknown=0,computers=0;
  for(const r of records??[]) { if(!r.analysis)continue; const c=securityControls(r.analysis);ok+=c.ok;alert+=c.alert;unknown+=c.unknown;computers++; }
  return {ok,alert,unknown,computers,score:ok+alert?Math.round(ok*100/(ok+alert)):null};
}
// One step per point of the series: the change from the previous day with a score.
export function scoreDelta(series) {
  const scored=(series??[]).filter(d=>d.score!=null);
  return scored.length>1&&scored.at(-1).date===series.at(-1).date?scored.at(-1).score-scored.at(-2).score:null;
}
const exposureRank={'Crítica':'high','Alta':'high','Média':'medium','Baixa':'low','Informativa':'low'};
export const EXPOSURE_LEVELS=Object.freeze([['high','Alta'],['medium','Média'],['low','Baixa'],['none','Sem achados'],['unanalysed','Sem análise']]);
export function exposureLevel(record) {
  if(!record?.analysis)return 'unanalysed';
  const levels=(record.analysis.findings??[]).map(f=>exposureRank[f.severity]??'low');
  return ['high','medium','low'].find(l=>levels.includes(l))??'none';
}
export function exposureCounts(records) {
  const counts=Object.fromEntries(EXPOSURE_LEVELS.map(([k])=>[k,0]));
  for(const r of records??[])counts[exposureLevel(r)]++;
  return counts;
}
export function findingCounts(records) {
  const counts=Object.fromEntries(severityOrder.map(s=>[s,0]));
  for(const r of records??[])for(const f of r.analysis?.findings??[])if(f.severity in counts)counts[f.severity]++;
  return counts;
}
const isoDay=value=>typeof value==='string'&&/^\d{4}-\d\d-\d\d$/.test(value)?value:null;
export function daysSince(day,today) {
  const a=Date.parse(isoDay(day)+'T00:00:00Z'),b=Date.parse(isoDay(today)+'T00:00:00Z');
  return Number.isFinite(a)&&Number.isFinite(b)?Math.round((b-a)/86400000):null;
}
export function openSinceText(entry,today,windowDays) {
  if(!entry)return 'Sem histórico';
  const days=daysSince(entry.since,today);
  if(days==null)return 'Sem histórico';
  if(entry.before_window)return `Há ${windowDays} dias ou mais`;
  return days===0?'Nova hoje':days===1?'Aberta desde ontem':`Aberta há ${days} dias`;
}
// "Top recommendations": one row per control in attention, the computers it affects, the most
// severe finding behind it and how many points of the score fixing it would add.
export function topRecommendations(records,{evaluated=0,openSince=[],today=null,windowDays=7}={}) {
  const byControl=new Map();
  for(const r of records??[]) {
    if(!r.analysis)continue;
    for(const c of securityControls(r.analysis).controls) if(c.tone==='alert') {
      const entry=byControl.get(c.id)??{id:c.id,title:CONTROL_ACTIONS[c.id]??c.title,control:c.title,statuses:[],devices:[],severity:null};
      entry.devices.push(r);entry.statuses.push(c.status);
      const worst=/gravidade (\S+?)\)/.exec(c.rule??'')?.[1]??null;
      if(worst&&(entry.severity==null||severityOrder.indexOf(worst)<severityOrder.indexOf(entry.severity)))entry.severity=worst;
      byControl.set(c.id,entry);
    }
  }
  const rank=s=>s==null?severityOrder.length:severityOrder.indexOf(s);
  return [...byControl.values()].map(e=>{
    const ids=new Set(e.devices.map(r=>r.endpoint_id));
    const since=(openSince??[]).filter(o=>o.control_id===e.id&&ids.has(o.endpoint_id)).sort((a,b)=>a.since<b.since?-1:a.since>b.since?1:0)[0]??null;
    return {...e,gain:evaluated?Math.round(e.devices.length*1000/evaluated)/10:null,since,sinceText:today?openSinceText(since,today,windowDays):null};
  }).sort((a,b)=>rank(a.severity)-rank(b.severity)||b.devices.length-a.devices.length||a.title.localeCompare(b.title));
}
// Per-computer change of one control between two days, in one sentence.
export function postureEventText(e,name) {
  const control=CONTROL_NAMES[e?.control_id]??'Controle';
  return e?.change==='ok'?`${control} voltou ao normal em ${name}`:`${control} em atenção em ${name}`;
}
// The day the score fell the most, with the change that explains it, to annotate the chart.
export function biggestDrop(series,events) {
  let found=null;
  for(let i=1;i<(series??[]).length;i++) {
    const before=series[i-1].score,after=series[i].score;
    if(before==null||after==null||after>=before)continue;
    if(!found||before-after>found.drop)found={index:i,drop:before-after,date:series[i].date};
  }
  if(!found)return null;
  const event=(events??[]).find(e=>e.date===found.date&&e.change==='alert');
  return {...found,event:event??null};
}
// Network map (Lansweeper / CrowdStrike asset graph pattern): the gateway in the middle and
// the other devices grouped by probable type around it. Lines say "seen on this network",
// not cabling: the scan does not observe the physical topology.
export const NETWORK_MAP_GROUPS=Object.freeze(['Computador','Roteador ou Wi-Fi','Impressora','Celular ou tablet','TV ou mídia','Outro']);
const RECENT_DAYS=7;
export function networkNodeStatus(d) {
  const order=['Crítica','Alta','Média','Baixa','Informativa'];
  const worst=(d?.findings??[]).map(f=>f.severity).sort((a,b)=>order.indexOf(a)-order.indexOf(b))[0];
  if(worst==='Crítica'||worst==='Alta')return 'high';
  if(worst)return 'medium';
  const presence=d?.presence??(d?.active?'online':'no_response');
  return presence==='online'?'ok':'offline';
}
// First seen in the last 7 days of the scan (not of the viewer's clock). Devices found by the
// first scan of this network are the baseline, not "new": pass that time as baseline.
export function isRecentDevice(d,reference,baseline) {
  const first=Date.parse(d?.first_seen_at),at=Date.parse(reference),base=Date.parse(baseline);
  if(Number.isFinite(base)&&first-base<3600000)return false;
  return Number.isFinite(first)&&Number.isFinite(at)&&at-first<=RECENT_DAYS*86400000&&at>=first;
}
export function networkBaseline(items) {
  const times=(items??[]).map(d=>Date.parse(d.first_seen_at)).filter(Number.isFinite);
  return times.length?new Date(Math.min(...times)).toISOString():null;
}
export function networkCategoryCounts(items) {
  const counts=Object.fromEntries(NETWORK_MAP_GROUPS.map(c=>[c,0]));
  for(const d of items??[])counts[networkCategory(d)]++;
  return counts;
}
const SERVICE_GROUPS=Object.freeze([['Compartilhamento de arquivos (SMB)',[445,139]],['Páginas web (HTTP/HTTPS)',[80,443,8080,8443]],['Windows RPC',[135]],
  ['Impressão',[631,9100,515]],['Acesso remoto',[3389,22,23,5900]],['Bancos de dados',[3306,5432,1433,1521,27017,6379]]]);
export function exposedServices(items) {
  const rows=SERVICE_GROUPS.map(([name,ports])=>({name,ports,devices:(items??[]).filter(d=>(d.open_ports??[]).some(p=>ports.includes(p))).length}));
  const known=new Set(SERVICE_GROUPS.flatMap(([,p])=>p));
  rows.push({name:'Outras portas',ports:[],devices:(items??[]).filter(d=>(d.open_ports??[]).some(p=>!known.has(p))).length});
  return rows.filter(r=>r.devices);
}
export function networkMapLayout(items) {
  const gateway=(items??[]).find(d=>d.role==='gateway')??null;
  const groups=NETWORK_MAP_GROUPS.map(category=>({category,items:(items??[]).filter(d=>d!==gateway&&networkCategory(d)===category)
    .sort((a,b)=>String(a.ip).localeCompare(String(b.ip),undefined,{numeric:true}))})).filter(g=>g.items.length);
  const CELL_X=118,CELL_Y=96;
  const sized=groups.map(g=>{const cols=Math.ceil(Math.sqrt(g.items.length)),rows=Math.ceil(g.items.length/cols);return {...g,cols,rows,halfW:(cols-1)*CELL_X/2,halfH:(rows-1)*CELL_Y/2};});
  const nodes=[],hubs=[];
  sized.forEach((g,i)=>{
    const angle=Math.PI+i*2*Math.PI/Math.max(1,sized.length);
    // Each group sits just far enough out for its own grid; the map is wider than tall.
    const R=Math.max(150,Math.hypot(g.halfW,g.halfH)+130);
    const hx=Math.round(Math.cos(angle)*R*1.35),hy=Math.round(Math.sin(angle)*R);
    // A group of several devices gets a frame; one line runs from the gateway to the frame's edge,
    // so lines never cross the device labels inside it.
    const many=g.items.length>1,fw=2*g.halfW+120,fh=2*g.halfH+104,fx=hx-fw/2,fy=hy-g.halfH-40;
    let jx=hx,jy=hy;
    if(many){const dx=-hx,dy=-(hy+12),k=Math.min(Math.abs(dx)?(fw/2)/Math.abs(dx):Infinity,Math.abs(dy)?(fh/2)/Math.abs(dy):Infinity);jx=Math.round(hx+dx*k);jy=Math.round(hy+12+dy*k);}
    hubs.push({category:g.category,x:jx,y:jy,count:g.items.length,labelX:hx,labelY:many?fy-12:hy-g.halfH-48,frame:many?{x:fx,y:fy,w:fw,h:fh}:null});
    g.items.forEach((d,k)=>{const col=k%g.cols,row=Math.floor(k/g.cols);
      nodes.push({d,category:g.category,x:hx-g.halfW+col*CELL_X,y:hy-g.halfH+row*CELL_Y,grouped:many});});
  });
  const xs=[0,...nodes.map(n=>n.x)],ys=[0,...nodes.map(n=>n.y),...hubs.map(h=>h.labelY)];
  const minX=Math.min(...xs)-80,maxX=Math.max(...xs)+80,minY=Math.min(...ys)-30,maxY=Math.max(...ys)+70;
  return {gateway,nodes,hubs,viewBox:[minX,minY,maxX-minX,maxY-minY]};
}
