// Pure contracts and lifecycle helpers. No tokens or persistent browser storage.
export const labels = Object.freeze({completed:'Concluída',partial:'Parcial',not_analyzable:'Não analisável',failed:'Falha',fresh:'Recente',stale:'Antigo',future:'Data futura',current:'Atual',superseded:'Substituído',historical_version:'Versão histórica',ok:'Coletado',error:'Erro',missing:'Ausente',unknown:'Não verificado'});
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
  constructor(status) { super('Consulta indisponível'); this.status = status; }
}
export async function readJSON(path, signal, fetcher=fetch) {
  const timeout=AbortSignal.timeout(15000);
  let response;
  try { response = await fetcher(path, {signal:AbortSignal.any([signal,timeout]),credentials:'same-origin',cache:'no-store',redirect:'error',headers:{Accept:'application/json'}}); }
  catch(error) { if(timeout.aborted && !signal.aborted) throw new APIError(503); throw error; }
  if (!response.ok) throw new APIError(response.status);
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
