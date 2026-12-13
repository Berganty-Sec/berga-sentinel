import {networkNodeStatus,isRecentDevice,networkCategoryCounts,exposedServices,networkMapLayout,NETWORK_MAP_GROUPS,networkBaseline,networkEventText,networkCategory,networkKey,networkSystem,networkFilterValues,filterNetworkDevices,NETWORK_CATEGORIES,deviceFindingSummary,networkFindingWhere,FINDING_BASIS_TEXT,serviceLines,identificationLines,label,date,fieldLabel,observationValue,inventoryProfile,windowsSummary,bytes,duration,contactLine,contactSummary,currentAnalysis,overviewMetrics,filterRecords,severityOrder,historyPage,APIError,readJSON,pagePath,Poller,recoverPagination,captureInteraction,restoreInteraction,ago,newestCollection,claimTab,tabPeer,securityControls,reportPath,fetchReport,REPORT_PERMISSIONS,postureCounts,scoreDelta,exposureCounts,findingCounts,topRecommendations,postureEventText,biggestDrop,EXPOSURE_LEVELS,distribution} from './core.js';

const root=document.getElementById('app');
const s={trendDays:7,posture:null,postureKey:null,postureAt:0,netFilter:{},netDevice:null,netSelected:null,netDrawerShown:false,session:null,clients:[],total:null,client:null,view:'overview',cursor:null,back:[],records:[],page:null,worker:null,detail:null,currentDetail:null,inventory:null,analyses:null,analysisCursor:null,network:null,networkCursor:null,query:'',filter:'',priorityFilter:'all',historyState:'',historyAfter:'',expanded:false,scopeOpen:false,reportOpen:false,reportBusy:false,reportMessage:null,reportCompany:'',last:null,error:null,busy:true};
const views={overview:'Visão geral',devices:'Dispositivos',network:'Rede',security:'Segurança',history:'Histórico',session:'Clientes e sessão'};
function el(tag,attrs={},...children) {
  const node=document.createElement(tag);
  for (const [key,value] of Object.entries(attrs)) {
    if (key.startsWith('on')) node.addEventListener(key.slice(2).toLowerCase(),value);
    else if (key==='class') node.className=value;
    else if (key==='value') node.value=value;
    else if (value!==false && value!=null) node.setAttribute(key,value===true?'':String(value));
  }
  for (const child of children.flat(Infinity)) if (child!=null) node.append(child instanceof Node?child:document.createTextNode(String(child)));
  return node;
}
const badge=(value)=>el('span',{class:`badge ${value==='Crítica'?'critical':['Alta','Média','offline','no_response','partial','failed','stale','future','superseded','historical_version','not_analyzable','unknown','overdue','silent','never_received','collection_failed','not_available'].includes(value)?'warning':''}`},label(value));
const button=(text,action,disabled=false)=>el('button',{type:'button',onclick:action,disabled},text);
const perms=()=>s.clients.find(c=>c.client_id===s.client)?.permissions ?? [];
const base=()=>`/dashboard/v1/clients/${s.client}`;
const detailsBase=()=>`${base()}/endpoints/${s.detail}`;
function expired() { poller.stop(); root.replaceChildren(el('p',{class:'loading'},'Sessão expirada. Autenticando…')); location.assign('/auth/login'); }
function handle(error) {
  if (error instanceof APIError && error.status===401) return expired();
  if (error instanceof APIError && [403,404].includes(error.status)) { s.records=[];s.page=null;s.worker=null;s.inventory=null;s.analyses=null;s.currentDetail=null; }
  s.busy=false;
  s.error=error.status===400?'Cursor inválido ou expirado. Volte à primeira página.':'Consulta indisponível. Os dados mantidos podem estar desatualizados; acesso ou permissões podem ter mudado.';
  render();
}
async function clients(signal) {
  const rows=[]; const seen=new Set(); let cursor=null,total=null;
  do {
    const page=await readJSON(pagePath('/dashboard/v1/clients',cursor,50),signal);
    if(total===null)total=page.metadata.total_authorized_endpoints;
    rows.push(...page.items); cursor=page.page.next_cursor;
    if (cursor && (seen.has(cursor)||rows.length>=5000)) throw new APIError(503);
    seen.add(cursor);
  } while(cursor);
  return {items:rows,total};
}
async function optional(path,permission,signal) {
  if (!perms().includes(permission)) return null;
  try { return await readJSON(path,signal); }
  catch(error) { if (error instanceof APIError && error.status===404) return null; throw error; }
}
// The detail profile needs every observation of one snapshot. Cursors are bound to the
// snapshot, so pages cannot mix collections; the loop is bounded like the client list.
async function fullInventory(path,signal) {
  const first=await optional(pagePath(path,null,50),'inventory:read',signal);
  if(!first)return null;
  const items=[...first.items];let cursor=first.page.next_cursor;const seen=new Set();
  while(cursor) {
    if(seen.has(cursor)||items.length>=1000)throw new APIError(503);
    seen.add(cursor);
    const next=await optional(pagePath(path,cursor,50),'inventory:read',signal);
    if(!next||next.metadata.snapshot_id!==first.metadata.snapshot_id)throw new APIError(503);
    items.push(...next.items);cursor=next.page.next_cursor;
  }
  return {...first,items,page:{...first.page,returned:items.length,next_cursor:null}};
}
async function refresh(signal) {
  return recoverPagination(refreshOnce,()=>{
    if(!s.cursor&&!s.analysisCursor&&!s.networkCursor)return false;
    s.cursor=null;s.back=[];s.analysisCursor=null;s.networkCursor=null;
    return true;
  },signal);
}
async function refreshOnce(signal) {
  const session=await readJSON('/ui/session',signal);
  const allowedPage=await clients(signal);
  const allowed=allowedPage.items;
  if (signal.aborted) return;
  s.session=session;s.clients=allowed;s.total=allowedPage.total;
  if (!allowed.some(c=>c.client_id===s.client)) {
    s.client=allowed[0]?.client_id ?? null;s.cursor=null;s.back=[];s.detail=null;
    s.records=[];s.page=null;s.worker=null;s.network=null;s.networkCursor=null;s.inventory=null;s.analyses=null;s.currentDetail=null;s.last=null;
  }
  if (!s.client) { s.busy=false;s.error=null;s.last=new Date();render();return; }
  const page=await optional(pagePath(`${base()}/endpoints`,s.cursor), 'endpoints:read',signal);
  const records=[];
  for (const endpoint of page?.items ?? []) {
    const path=`${base()}/endpoints/${endpoint.endpoint_id}`;
    const inventory=await optional(pagePath(`${path}/inventory`,null,50),'inventory:read',signal);
    const analysis=await optional(`${path}/analyses/current`,'analyses:read',signal);
    const name=inventory?.items.find(o=>o.field==='identity.hostname' && o.status==='ok')?.value;
    records.push({...endpoint,name:typeof name==='string'?name:null,inventory,analysis:currentAnalysis(analysis?.items ?? []),analysisHasMore:!!analysis?.page.next_cursor});
  }
  // The trend decodes one analysis per computer and day: read it for the overview only,
  // and again only after a few minutes or when the period or client changes.
  const postureKey=`${s.client}|${s.trendDays}`;
  let posture=s.postureKey===postureKey?s.posture:null,postureAt=s.postureKey===postureKey?s.postureAt:0;
  if(s.view==='overview'&&perms().includes('endpoints:read')&&(!posture||Date.now()-postureAt>POSTURE_REFRESH_MS)) {
    posture=await optional(`${base()}/posture?days=${s.trendDays}&utc_offset=${-new Date().getTimezoneOffset()}`,'analyses:read',signal);postureAt=Date.now();
  }
  const worker=await optional(`${base()}/worker`,'worker:read',signal);
  const network=await optional(pagePath(`${base()}/network`,s.networkCursor,50),'inventory:read',signal);
  let inventory=null,analyses=null,currentDetail=null;
  if(s.detail) {
    currentDetail=records.find(row=>row.endpoint_id===s.detail)?.analysis??null;
    inventory=await fullInventory(`${detailsBase()}/inventory`,signal);
    analyses=await optional(pagePath(`${detailsBase()}/analyses`,s.analysisCursor,5),'analyses:read',signal);
  }
  if (signal.aborted) return;
  Object.assign(s,{page,records,worker,network,inventory,analyses,currentDetail,posture,postureKey,postureAt,last:new Date(),error:null,busy:false});render();
}
const POSTURE_REFRESH_MS=5*60*1000;
const poller=new Poller(refresh,handle);
function restart({clear=false}={}) {
  poller.stop();s.busy=true;s.error=null;
  if(clear) Object.assign(s,{records:[],page:null,worker:null,network:null,inventory:null,analyses:null,currentDetail:null,posture:null,postureKey:null,postureAt:0,last:null});
  render();poller.start();
}
function selectClient(value) {
  if(value===s.client){s.scopeOpen=false;render();}
  else {s.client=value;s.reportOpen=false;s.reportMessage=null;s.reportCompany='';s.cursor=null;s.back=[];s.detail=null;s.analysisCursor=null;s.networkCursor=null;s.netFilter={};s.netDevice=null;s.netSelected=null;s.priorityFilter='all';s.expanded=false;s.scopeOpen=false;restart({clear:true});}
  document.getElementById('scope-toggle')?.focus();
}
function selectDetail(value,view=s.view) {
  s.detail=value;s.view=view;s.drawerOpen=!!value&&view==='devices';s.drawerShown=false;s.analysisCursor=null;s.inventory=null;s.analyses=null;s.currentDetail=null;restart();
  // The profile opens above the list: bring it into view instead of leaving it off-screen.
  if(value&&view==='devices')document.getElementById('device-profile')?.scrollIntoView({block:'start',behavior:matchMedia('(prefers-reduced-motion:reduce)').matches?'auto':'smooth'});
  else window.scrollTo(0,0);
}
function nav(view) { s.view=view;s.drawerOpen=false;s.drawerShown=false;s.netDevice=null;s.netDrawerShown=false; if(view==='overview'&&s.client&&s.postureKey!==`${s.client}|${s.trendDays}`)restart(); else render(); }
const card=(title,body)=>el('section',{class:'card'},el('h2',{},title),body);
function table(headers,rows) { for(const row of rows)for(const [index,cell] of [...row.children].entries())cell.dataset.label=headers[index]??''; return el('div',{class:'table-scroll'},el('table',{},el('thead',{},el('tr',{},headers.map(h=>el('th',{scope:'col'},h)))),el('tbody',{},rows))); }
function timestamps(meta,analysis) {
  return el('dl',{class:'facts'},...[
    ['Última coleta',meta?.completed_at],['Último recebimento',meta?.received_at],['Última projeção',meta?.projected_at],['Última análise',analysis?.analyzed_at]
  ].map(([title,value])=>el('div',{},el('dt',{},title),el('dd',{},date(value)))));
}
// Single-hue ordinal ramp for severity; checked with the dataviz palette validator.
const severityColors=['#ffb889','#f09257','#d66f36','#b4572d','#8f4626'];
const clientName=()=>s.client?'Cliente '+shortId(s.client):'Nenhum cliente autorizado';
// Visão geral (Microsoft Defender / Tenable pattern): compliance score and its evolution,
// exposure by computer, findings, data coverage, top recommendations and recent changes.
const exposureColors={high:'#e07a43',medium:'#d9a23a',low:'#7d8b99',none:'#4caf7d',unanalysed:'#3a4857'};
const scoreTone=score=>score==null?'unknown':score>=90?'ok':score>=70?'warn':'alert';
const scoreWord={ok:'Meta atingida (90 ou mais)',warn:'Abaixo da meta de 90',alert:'Muito abaixo da meta de 90',unknown:'Sem verificações avaliadas'};
const shortDateTime=value=>{const at=new Date(value);return Number.isFinite(at.getTime())?at.toLocaleString('pt-BR',{day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit'}):'—';};
const dayText=iso=>{const [y,m,d]=String(iso).split('-');return d&&m?`${d}/${m}`:String(iso);};
function overview() {
  const available=!!s.page,posture=s.posture,series=posture?.items??[],meta=posture?.metadata;
  const page=postureCounts(s.records),last=series.at(-1);
  const useTrend=!!(last&&last.computers);
  const score=useTrend?last.score:page.score,counts=useTrend?last:page;
  const evaluated=counts.ok+counts.alert,delta=useTrend?scoreDelta(series):null;
  const panel=(cls,title,extra,...body)=>el('article',{class:'surface ov-card '+cls},el('div',{class:'ov-card-head'},el('h2',{},title),extra),...body);
  const scope=text=>el('span',{class:'scope-label'},text);
  const networkMeta=s.network?.metadata,networkFindings=networkMeta?.findings??[];

  // Score ring and the facts behind it.
  const tone=scoreTone(score),ring=svg('svg',{viewBox:'0 0 132 132',class:'ov-ring',role:'img','aria-label':score==null?'Sem pontuação':`Pontuação ${score} de 100`});
  const r=56,c=2*Math.PI*r;
  ring.append(svg('circle',{cx:66,cy:66,r,class:'ov-ring-track'}));
  if(score!=null)ring.append(svg('circle',{cx:66,cy:66,r,class:'ov-ring-value tone-'+tone,'stroke-dasharray':`${c*score/100} ${c}`,transform:'rotate(-90 66 66)'}));
  const deltaText=delta==null?null:delta===0?'Igual a ontem':`${delta>0?'+':''}${delta} desde ontem`;
  const scoreCard=panel('ov-score','Pontuação de conformidade',scope(useTrend?'no cliente':'nesta página'),
    el('div',{class:'ov-score-body'},ring,el('div',{class:'ov-score-text'},
      el('p',{class:'ov-score-number'},el('strong',{id:'score-value'},score??'—'),el('span',{},' / 100')),
      deltaText?el('p',{class:'ov-delta '+(delta>0?'up':delta<0?'down':'')},deltaText):null,
      el('p',{class:'ov-score-caption'},evaluated?`${counts.ok} de ${evaluated} verificações aprovadas em ${counts.computers} ${counts.computers===1?'computador':'computadores'}.`:'Nenhuma verificação avaliada ainda.'),
      el('p',{class:'ov-score-tone tone-'+tone},scoreWord[tone]))),
    el('dl',{class:'ov-facts'},
      el('div',{},el('dt',{},'Reprovadas'),el('dd',{id:'score-failed'},available||useTrend?counts.alert:'—')),
      el('div',{},el('dt',{},'Não verificadas'),el('dd',{id:'score-unknown'},available||useTrend?counts.unknown:'—')),
      el('div',{},el('dt',{},'Achados na rede'),el('dd',{id:'score-network'},networkMeta?networkFindings.length:'—'))));

  // Daily evolution, with the steepest fall annotated by the change that explains it.
  const names=new Map(s.records.map(r=>[r.endpoint_id,r.name??'Endpoint '+shortId(r.endpoint_id)]));
  const nameOf=id=>names.get(id)??'Endpoint '+shortId(id);
  const tabs=el('div',{class:'ov-tabs',role:'group','aria-label':'Período da evolução'},[7,30].map(days=>el('button',{type:'button',id:'trend-'+days,class:s.trendDays===days?'active':'','aria-pressed':String(s.trendDays===days),onclick:()=>{if(s.trendDays!==days){s.trendDays=days;restart();}}},`${days} dias`)));
  const scored=series.filter(d=>d.score!=null);
  let chart;
  if(!posture)chart=el('p',{class:'empty'},perms().includes('analyses:read')?'Carregando a evolução…':'Sem permissão para ler as análises deste cliente.');
  else if(!scored.length)chart=el('p',{class:'empty'},`Ainda não há análises nos últimos ${meta.days} dias.`);
  else {
    const narrow=matchMedia('(max-width:700px)').matches,W=narrow?400:720,H=230,L=36,R=20,T=16,B=30,low=Math.max(0,Math.min(60,Math.floor((Math.min(...scored.map(d=>d.score))-5)/10)*10));
    const x=i=>L+i*(W-L-R)/Math.max(1,series.length-1),y=v=>T+(100-v)/(100-low)*(H-T-B);
    const g=svg('svg',{viewBox:`0 0 ${W} ${H}`,class:'ov-trend-chart',id:'trend-chart',role:'img','aria-label':'Pontuação por dia: '+scored.map(d=>`${dayText(d.date)} ${d.score}`).join(', ')});
    const defs=svg('defs'),grad=svg('linearGradient',{id:'trend-fill',x1:0,y1:0,x2:0,y2:1});
    grad.append(svg('stop',{offset:0,'stop-color':'#5b8fd6','stop-opacity':.28}),svg('stop',{offset:1,'stop-color':'#5b8fd6','stop-opacity':0}));defs.append(grad);g.append(defs);
    for(let t=low;t<=100;t+=10){g.append(svg('line',{x1:L,x2:W-R,y1:y(t),y2:y(t),class:'ov-grid-line'}));const label=svg('text',{x:L-8,y:y(t)+4,class:'ov-axis','text-anchor':'end'});label.textContent=t;g.append(label);}
    const every=series.length>10?(narrow?10:5):narrow?2:1;
    series.forEach((d,i)=>{if((series.length-1-i)%every)return;const label=svg('text',{x:x(i),y:H-8,class:'ov-axis','text-anchor':'middle'});label.textContent=dayText(d.date);g.append(label);});
    // Days without any evaluated computer break the line instead of inventing a value.
    let run=[];const runs=[];series.forEach((d,i)=>{if(d.score==null){if(run.length)runs.push(run);run=[];}else run.push(i);});if(run.length)runs.push(run);
    for(const part of runs){const pts=part.map(i=>`${x(i)},${y(series[i].score)}`).join(' ');
      if(part.length>1)g.append(svg('polygon',{points:`${x(part[0])},${y(low)} ${pts} ${x(part.at(-1))},${y(low)}`,class:'ov-trend-area',fill:'url(#trend-fill)'}));
      g.append(svg('polyline',{points:pts,class:'ov-trend-line'}));}
    const drop=biggestDrop(series,meta.events);
    if(drop?.event){const dx=x(drop.index),text=postureEventText(drop.event,nameOf(drop.event.endpoint_id));
      g.append(svg('line',{x1:dx,x2:dx,y1:T,y2:H-B,class:'ov-drop-line'}));
      const width=text.length*6.6+18,left=Math.max(L,dx-width-6>L?dx-width-6:Math.min(dx+6,W-R-width));
      if(width<=W-L-R){g.append(svg('rect',{x:left,y:T,width,height:22,rx:4,class:'ov-drop-box'}));
        const label=svg('text',{x:left+9,y:T+15,class:'ov-drop-text'});label.textContent=text;g.append(label);}}
    series.forEach((d,i)=>{if(d.score==null)return;const point=svg('circle',{cx:x(i),cy:y(d.score),r:i===series.length-1?5:3.5,class:'ov-trend-point'});
      const tip=svg('title');tip.textContent=`${dayText(d.date)}: ${d.score} (${d.ok} de ${d.ok+d.alert} verificações aprovadas, ${d.computers} ${d.computers===1?'computador':'computadores'})`;point.append(tip);g.append(point);});
    const lastPoint=series.length-1;if(series[lastPoint].score!=null){const v=svg('text',{x:x(lastPoint),y:y(series[lastPoint].score)-11,class:'ov-last-value','text-anchor':'end'});v.textContent=series[lastPoint].score;g.append(v);}
    chart=g;
  }
  const trendCard=panel('ov-trend','Evolução da pontuação',tabs,chart,
    meta?el('p',{class:'ov-note'},meta.truncated?`Mostrando os primeiros ${meta.max_computers} computadores do cliente. `:'','Cada dia usa a última coleta analisada de cada computador até aquele dia.'):null);

  // Computers by exposure (most severe current finding), as in Defender's device exposure distribution.
  const exposure=exposureCounts(s.records),analysed=s.records.length;
  const donut=svg('svg',{viewBox:'0 0 140 140',class:'ov-donut',id:'exposure-donut',role:'img','aria-label':EXPOSURE_LEVELS.map(([k,n])=>`${n}: ${exposure[k]}`).join('; ')});
  const dr=54,dc=2*Math.PI*dr;let off=0;
  donut.append(svg('circle',{cx:70,cy:70,r:dr,class:'ov-donut-track'}));
  for(const [k] of EXPOSURE_LEVELS){const n=exposure[k];if(!n||!analysed)continue;const len=dc*n/analysed,gap=analysed>n?3:0;
    donut.append(svg('circle',{cx:70,cy:70,r:dr,class:'ov-donut-part',stroke:exposureColors[k],'stroke-dasharray':`${Math.max(0,len-gap)} ${dc}`,'stroke-dashoffset':-off,transform:'rotate(-90 70 70)'}));off+=len;}
  const center=svg('text',{x:70,y:70,class:'ov-donut-number','text-anchor':'middle'});center.textContent=available?analysed:'—';
  const under=svg('text',{x:70,y:90,class:'ov-donut-caption','text-anchor':'middle'});under.textContent=analysed===1?'computador':'computadores';donut.append(center,under);
  const legend=rows=>el('ul',{class:'ov-legend'},rows.map(([key,name,n,color])=>el('li',{'data-key':key},el('span',{class:'ov-dot'},svgDot(color)),el('span',{},name),el('strong',{},available?n:'—'))));
  const exposureCard=panel('ov-exposure','Computadores por exposição',el('button',{type:'button',class:'text-button',onclick:()=>nav('devices')},'Ver todos'),
    el('div',{class:'ov-split'},donut,legend(EXPOSURE_LEVELS.map(([k,n])=>[k,n,exposure[k],exposureColors[k]]))));

  // Current findings by severity, one segmented bar plus the legend with counts.
  const findings=findingCounts(s.records),total=Object.values(findings).reduce((a,b)=>a+b,0);
  const bar=svg('svg',{viewBox:'0 0 100 10',preserveAspectRatio:'none',class:'ov-segments','aria-hidden':true});
  if(total){let at=0;severityOrder.forEach((name,i)=>{const n=findings[name];if(!n)return;const w=n/total*100;bar.append(svg('rect',{x:at,y:0,width:Math.max(0,w-(at+w<100?.6:0)),height:10,rx:1.5,fill:severityColors[i]}));at+=w;});}
  else bar.append(svg('rect',{x:0,y:0,width:100,height:10,rx:1.5,class:'ov-segments-empty'}));
  const findingsCard=panel('ov-findings','Achados atuais',el('strong',{class:'ov-total',id:'findings-total'},available?total:'—'),bar,
    legend(severityOrder.map((name,i)=>[name,name,findings[name],severityColors[i]])),
    el('p',{class:'ov-note'},total?'Somente análises atuais desta página.':'Nenhum achado atual. Zero achados não comprova segurança.'));

  // Data coverage: is the picture complete enough to trust it?
  const contact=contactSummary(s.page?.metadata),states=distribution(s.records),netItems=s.network?.items??[];
  const identified=netItems.filter(d=>d.device_type).length;
  const coverageRow=(title,n,of,id)=>el('div',{class:'ov-meter-row'},el('div',{class:'ov-meter-label'},el('span',{},title),el('strong',{id},of?`${n} / ${of}`:'—')),meter(of?Math.round(n*100/of):0,title));
  const coverageOk=contact&&contact.enabled&&contact.onSchedule===contact.enabled&&states.completed===analysed;
  const coverageCard=panel('ov-coverage','Cobertura da coleta',available?el('span',{class:coverageOk?'ok-tag':'evidence-tag'},coverageOk?'Em dia':'Incompleta'):null,
    coverageRow('Computadores enviando no horário',contact?.onSchedule??0,contact?.enabled??0,'coverage-contact'),
    coverageRow('Análises completas e atuais',states.completed,analysed,'coverage-analyses'),
    coverageRow('Aparelhos de rede identificados',identified,netItems.length,'coverage-network'));

  // Top recommendations: Windows controls in attention plus the network findings.
  const today=last?.date??null;
  const recs=topRecommendations(s.records,{evaluated,openSince:meta?.open_since,today,windowDays:meta?.days??7});
  const recRows=[...recs.map(rec=>{const who=rec.devices.map(r=>r.name??'Endpoint '+shortId(r.endpoint_id));
    return el('tr',{},el('td',{},el('strong',{class:'ov-rec-title'},rec.title),el('small',{},rec.statuses[0]+(rec.devices.length>1?` e mais ${rec.devices.length-1}`:''))),
      el('td',{title:who.join(', ')},who.length>2?`${who[0]} e mais ${who.length-1}`:who.join(', ')),
      el('td',{},rec.severity?el('span',{class:'severity-tag'+(rec.severity==='Crítica'?' critical-tag':'')},rec.severity):el('span',{class:'evidence-tag'},'Indicativo')),
      el('td',{class:'ov-gain'},rec.gain!=null?`+${String(rec.gain).replace('.',',')}`:'—'),
      el('td',{class:'ov-age'},rec.sinceText??'—'),
      el('td',{},el('button',{type:'button',class:'review-button','aria-label':`Ver ${rec.control} em ${who[0]}`,onclick:()=>selectDetail(rec.devices[0].endpoint_id,'security')},'Ver')));}),
    ...networkFindings.slice(0,4).map(f=>el('tr',{},el('td',{},el('strong',{class:'ov-rec-title'},f.title),el('small',{},'Rede')),
      el('td',{},f.hostname??f.ip),el('td',{},badge(f.severity)),el('td',{class:'ov-gain'},'—'),el('td',{class:'ov-age'},FINDING_BASIS_TEXT[f.basis]??f.basis),
      el('td',{},el('button',{type:'button',class:'review-button','aria-label':`Ver ${f.title}`,onclick:()=>{s.view='network';openNetworkDevice(f.asset??f.ip);}},'Ver'))))];
  const recCard=el('section',{class:'surface ov-card ov-recs',id:'recommendations','aria-label':'Principais recomendações'},
    el('div',{class:'ov-card-head'},el('h2',{},'Principais recomendações'),scope(`${recRows.length} ${recRows.length===1?'item':'itens'}`)),
    recRows.length?table(['Recomendação','Afetados','Gravidade','Ganho','Situação',''],recRows)
      :el('p',{class:'empty'},available?'Nenhum controle em atenção nos computadores consultados.':'Ainda não há análises para recomendar ajustes.'));

  // Most exposed computers: approved controls and current findings.
  const ranked=s.records.filter(r=>r.analysis).map(r=>({r,c:securityControls(r.analysis),f:r.analysis.findings??[]}))
    .sort((a,b)=>b.c.alert-a.c.alert||b.f.length-a.f.length||(a.r.name??'').localeCompare(b.r.name??'')).slice(0,6);
  const exposedRows=ranked.map(({r,c,f})=>{const evaluatedHere=c.ok+c.alert,worst=f.map(x=>x.severity).sort((a,b)=>severityOrder.indexOf(a)-severityOrder.indexOf(b))[0];
    const share=svg('svg',{class:'ov-mini-bar',viewBox:'0 0 100 6',preserveAspectRatio:'none','aria-hidden':true});
    share.append(svg('rect',{x:0,y:0,width:100,height:6,rx:3,class:'ov-mini-track'}),svg('rect',{x:0,y:0,width:evaluatedHere?Math.max(3,c.ok*100/evaluatedHere):0,height:6,rx:3,class:c.alert?'ov-mini-alert':'ov-mini-ok'}));
    return el('tr',{},el('td',{},el('button',{type:'button',class:'ov-link','aria-label':'Abrir '+(r.name??r.endpoint_id),onclick:()=>selectDetail(r.endpoint_id,'devices')},r.name??'Endpoint '+shortId(r.endpoint_id))),
      el('td',{},el('div',{class:'ov-approved'},share,el('span',{},`${c.ok}/${evaluatedHere}`))),
      el('td',{},f.length?el('span',{class:'severity-tag'+(worst==='Crítica'?' critical-tag':'')},`${f.length} ${f.length===1?'achado':'achados'}`):c.unknown?el('span',{class:'evidence-tag'},`${c.unknown} não verificados`):el('span',{class:'ok-tag'},'Nenhum')));});
  const exposedCard=el('section',{class:'surface ov-card ov-exposed',id:'exposed','aria-label':'Computadores mais expostos'},
    el('div',{class:'ov-card-head'},el('h2',{},'Computadores mais expostos'),el('button',{type:'button',class:'text-button',onclick:()=>nav('devices')},'Ver todos')),
    exposedRows.length?table(['Computador','Aprovados','Achados'],exposedRows):el('p',{class:'empty'},'Nenhum computador analisado nesta página.'));

  // Recent changes: Windows controls day by day and the network history.
  const changes=[...(meta?.events??[]).map(e=>({when:e.date,label:dayText(e.date),text:postureEventText(e,nameOf(e.endpoint_id)),tone:e.change==='ok'?'ok':'alert',tag:e.change==='ok'?'Corrigido':'Novo achado'})),
    ...(networkMeta?.events??[]).map(e=>({when:String(e.occurred_at??''),label:shortDateTime(e.occurred_at),text:networkEventText(e),tone:'unknown',tag:'Rede'}))]
    .sort((a,b)=>a.when<b.when?1:a.when>b.when?-1:0).slice(0,6);
  const eventsCard=el('section',{class:'surface ov-card ov-events',id:'events','aria-label':'Mudanças recentes'},
    el('div',{class:'ov-card-head'},el('h2',{},'Mudanças recentes'),el('button',{type:'button',class:'text-button',onclick:()=>nav('history')},'Abrir histórico')),
    changes.length?el('ol',{class:'ov-event-list'},changes.map(e=>el('li',{class:'tone-'+e.tone},el('time',{},e.label),el('span',{class:'ov-event-mark','aria-hidden':true}),el('span',{class:'ov-event-text'},e.text),el('span',{class:e.tone==='ok'?'ok-tag':e.tone==='alert'?'severity-tag':'evidence-tag'},e.tag))))
      :el('p',{class:'empty'},'Nenhuma mudança nos controles ou na rede no período.'));

  const workerNames={pending:'Pendentes',unregistered:'Agentes não registrados',delayed:'Aguardando nova tentativa',active_leases:'Reservas ativas',completed_total:'Processamentos concluídos',partial_total:'Resultados parciais',not_analyzable_total:'Resultados não analisáveis',blocked_total:'Tarefas bloqueadas',exhausted_total:'Limite de tentativas atingido',total_attempts:'Tentativas realizadas',next_delay_seconds:'Próxima tentativa em segundos'};
  const worker=s.worker?el('details',{class:'worker-disclosure','data-disclosure':'worker'},el('summary',{id:'worker-details'},'Fluxo de processamento',el('span',{class:'neutral-count'},s.worker.metrics.pending,' pendentes, ',s.worker.metrics.delayed,' aguardando nova tentativa')),
    el('dl',{class:'facts'},Object.entries(workerNames).map(([key,title])=>el('div',{},el('dt',{},title),el('dd',{},s.worker.metrics[key]??'Não disponível'))))):null;
  return [el('section',{class:'ov-row ov-row-top'},scoreCard,trendCard),
    el('section',{class:'ov-row ov-row-three','aria-label':'Distribuições'},exposureCard,findingsCard,coverageCard),
    recCard,el('section',{class:'ov-row ov-row-lists'},exposedCard,eventsCard),
    el('footer',{class:'page-footer'},worker??el('span',{},'Métricas do processamento ausentes ou não autorizadas'),el('span',{},'A hora da consulta não é a hora da coleta. CPU e RAM são só descritivos.')),
    el('div',{class:'overview-pager'},pager())];
}
// Legend dot as SVG: CSP blocks inline style attributes.
function svgDot(color) {const dot=svg('svg',{viewBox:'0 0 10 10',width:10,height:10,'aria-hidden':true});dot.append(svg('circle',{cx:5,cy:5,r:4.5,fill:color}));return dot;}
function shortId(value) { return value?value.slice(0,8)+'…'+value.slice(-4):'não selecionado'; }
function svg(tag,attrs={}) {const node=document.createElementNS('http://www.w3.org/2000/svg',tag);for(const [key,value] of Object.entries(attrs))node.setAttribute(key,String(value));return node;}
const iconPaths={router:'M3 13h18v6H3z M7 16h.5 M10.5 16h.5 M17 13V6 M14 8.5a4 4 0 0 1 6 0',printer:'M7 9V3h10v6 M7 17H4v-6a2 2 0 0 1 2-2h12a2 2 0 0 1 2 2v6h-3 M7 14h10v7H7z',phone:'M8 2h8a1 1 0 0 1 1 1v18a1 1 0 0 1-1 1H8a1 1 0 0 1-1-1V3a1 1 0 0 1 1-1z M11 18h2',tv:'M3 5h18v11H3z M8 21l4-5 4 5',other:'M12 3l8 4.5v9L12 21l-8-4.5v-9z M12 12l8-4.5 M12 12v9 M12 12L4 7.5',overview:'M4 4h7v7H4z M13 4h7v7h-7z M4 13h7v7H4z M13 13h7v7h-7z',devices:'M3 4h18v12H3z M8 20h8 M12 16v4',shield:'M12 3l8 3v6c0 5-8 9-8 9S4 17 4 12V6z M9 12l2 2 4-4',attention:'M12 3L2 21h20z M12 9v5 M12 17v1',coverage:'M4 5h16v14H4z M8 9h8 M8 13h5',arrow:'M5 12h14 M14 7l5 5-5 5',scope:'M8 3H3v5 M16 3h5v5 M3 16v5h5 M21 16v5h-5 M8 12h8',history:'M4 8a9 9 0 1 1-1 7 M4 3v5h5 M12 7v6l4 2',processing:'M4 7h16 M4 12h16 M4 17h16 M8 5v4 M16 10v4 M10 15v4',info:'M12 8v1 M12 12v5 M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0',refresh:'M20 7a9 9 0 0 0-15-1L3 8 M3 3v5h5 M4 17a9 9 0 0 0 15 1l2-2 M16 16h5v5',windows:'M3 5l8-1v7H3z M13 4l8-1v8h-8z M3 13h8v7l-8-1z M13 13h8v8l-8-1z',cpu:'M7 7h10v10H7z M10 10h4v4h-4z M9 3v4 M15 3v4 M9 17v4 M15 17v4 M3 9h4 M3 15h4 M17 9h4 M17 15h4',disk:'M4 6c0-2 16-2 16 0v12c0 2-16 2-16 0z M4 6c0 2 16 2 16 0 M4 12c0 2 16 2 16 0',network:'M12 3v6 M5 15v-3h14v3 M3 15h4v5H3z M10 9h4v4h-4z M17 15h4v5h-4z',ethernet:'M4 6h16v12H4z M8 18v-4 M11 18v-4 M13 18v-4 M16 18v-4 M9 6v3h6V6',wifi:'M2 9a15 15 0 0 1 20 0 M5 12.5a10 10 0 0 1 14 0 M8.5 16a5 5 0 0 1 7 0 M12 19.5v.5',bluetooth:'M7 7l10 10-5 4V3l5 4L7 17',firewall:'M3 5h18v14H3z M3 10h18 M3 14h18 M9 5v5 M15 10v4 M9 14v5',uac:'M12 3l8 3v6c0 5-8 9-8 9S4 17 4 12V6z M12 8v5 M12 16v.5',lock:'M6 11h12v10H6z M8 11V7a4 4 0 0 1 8 0v4 M12 15v2',user:'M16 7a4 4 0 1 1-8 0 4 4 0 0 1 8 0 M4 21v-2a8 8 0 0 1 16 0v2',share:'M3 6h7l2 2h9v11H3z M12 12v4 M10 14h4',virus:'M12 7a5 5 0 1 1 0 10 5 5 0 0 1 0-10 M12 2v5 M12 17v5 M2 12h5 M17 12h5 M5 5l3.5 3.5 M15.5 15.5L19 19 M19 5l-3.5 3.5 M8.5 15.5L5 19',users:'M13 7a3.5 3.5 0 1 1-7 0 3.5 3.5 0 0 1 7 0 M2 20v-1a7 7 0 0 1 14 0v1 M16 4a3.5 3.5 0 0 1 0 7 M18 13a7 7 0 0 1 4 6v1'};
function icon(name) {
  const paths=iconPaths;
  const node=svg('svg',{viewBox:'0 0 24 24',width:20,height:20,'aria-hidden':'true',focusable:'false',class:'ov-icon'});
  node.append(svg('path',{d:paths[name]??paths.scope}));return node;
}
// Per-client PDF report: generated by the server from the same authorized reads.
// The company name stays in this tab's memory only (no browser storage).
async function downloadReport() {
  if(s.reportBusy||!s.client)return;
  s.reportBusy=true;s.reportMessage='Gerando o relatório… pode levar alguns segundos.';render();
  try {
    const {blob,filename}=await fetchReport(reportPath(s.client,s.reportCompany),new AbortController().signal);
    const url=URL.createObjectURL(blob),link=el('a',{href:url,download:filename,hidden:true});
    document.body.append(link);link.click();link.remove();setTimeout(()=>URL.revokeObjectURL(url),60000);
    s.reportMessage='Relatório baixado: '+filename;
  } catch(error) {
    if(error instanceof APIError&&error.status===401){s.reportBusy=false;return expired();}
    s.reportMessage=error instanceof APIError&&error.status===404?'Sem permissão para gerar o relatório deste cliente.':'Não foi possível gerar o relatório agora. Tente de novo em instantes.';
  } finally { s.reportBusy=false;render(); }
}
function reportControl() {
  if(!s.client||!REPORT_PERMISSIONS.every(p=>perms().includes(p)))return null;
  const toggle=el('button',{type:'button',id:'report-toggle',class:'refresh-button report-button','aria-expanded':String(s.reportOpen),'aria-controls':'report-menu',
    onclick:()=>{s.reportOpen=!s.reportOpen;render();if(s.reportOpen)document.getElementById('report-company')?.focus();}},icon('coverage'),el('span',{},'Relatório PDF'));
  const menu=el('div',{class:'report-menu',id:'report-menu',hidden:!s.reportOpen},
    el('p',{class:'report-title'},'Relatório de segurança do cliente'),
    el('p',{},'Todos os computadores com os controles do Windows, achados, inventário e a última varredura da rede, para entregar à diretoria ou a um auditor.'),
    el('label',{for:'report-company'},'Nome da empresa na capa (opcional)'),
    el('input',{id:'report-company',type:'text',maxlength:80,autocomplete:'organization',value:s.reportCompany,placeholder:'Ex.: Padaria São João Ltda.',
      oninput:e=>{s.reportCompany=e.target.value;},onkeydown:e=>{if(e.key==='Enter'){e.preventDefault();downloadReport();}}}),
    el('button',{type:'button',id:'report-download',class:'report-download',onclick:downloadReport,disabled:s.reportBusy},s.reportBusy?'Gerando…':'Baixar PDF'),
    s.reportMessage?el('p',{class:'report-status',role:'status'},s.reportMessage):null);
  return el('div',{class:'report-control'},toggle,menu);
}
function overviewRefresh() {return el('button',{type:'button',id:'refresh',class:'refresh-button',onclick:()=>restart(),disabled:s.busy,'aria-label':'Atualizar'},icon('refresh'),el('span',{},'Atualizar'));}
function overviewTopbar() {
  const shield=svg('svg',{class:'brand-symbol',viewBox:'0 0 40 44','aria-hidden':true});
  shield.append(svg('path',{d:'M20 2 37 9v14c0 10-17 19-17 19S3 33 3 23V9Z'}),svg('path',{d:'M12 12h11c7 0 8 8 2 10 8 2 5 11-2 11H12Zm5 5v4h6c3 0 3-4 0-4Zm0 9v3h6c3 0 3-3 0-3Z'}));
  const account=svg('svg',{viewBox:'0 0 24 24','aria-hidden':true});account.append(svg('path',{d:'M16 7a4 4 0 1 1-8 0 4 4 0 0 1 8 0ZM4 21v-2a8 8 0 0 1 16 0v2'}));
  return el('header',{class:'topbar'},el('div',{class:'topbar-inner'},
    el('a',{class:'brand',href:'/',onclick:e=>{e.preventDefault();nav('overview');},'aria-label':'Berga Sentinel, visão geral'},shield,el('strong',{},'Berga ',el('span',{},'Sentinel'))),
    el('nav',{'aria-label':'Navegação principal'},Object.entries(views).filter(([id])=>id!=='session').map(([id,name])=>el('button',{type:'button',id:'nav-'+id,class:'nav-item '+(s.view===id?'active':''),'aria-current':s.view===id?'page':null,onclick:()=>nav(id)},icon(navIcons[id]),el('span',{},name)))),
    el('div',{class:'account-controls'},matchMedia('(max-width:600px)').matches?overviewRefresh():null,
      el('button',{type:'button',class:'scope-button',id:'scope-toggle','aria-label':'Selecionar cliente autorizado','aria-expanded':String(s.scopeOpen),'aria-controls':'scope-menu',title:clientName(),onclick:()=>{s.scopeOpen=!s.scopeOpen;render();if(s.scopeOpen)document.getElementById('client')?.focus();}},icon('scope'),el('span',{},clientName()),el('span',{class:'chevron','aria-hidden':true},'⌄')),
      el('div',{class:'scope-menu',id:'scope-menu',hidden:!s.scopeOpen},el('label',{for:'client'},'Cliente autorizado'),el('select',{id:'client',onchange:e=>selectClient(e.target.value),'aria-label':'Cliente autorizado'},s.clients.map(c=>el('option',{value:c.client_id,selected:c.client_id===s.client},c.client_id))),el('p',{},'Somente clientes com permissões concedidas ao operador.')),
      el('button',{type:'button',class:'account-button',id:'nav-session','aria-label':'Clientes e sessão',title:'Clientes e sessão',onclick:()=>nav('session')},account))));
}
const navIcons={overview:'overview',devices:'devices',network:'network',security:'shield',history:'history'};
const viewDescriptions={overview:'Postura de segurança e qualidade dos dados do cliente selecionado.',devices:'Computadores monitorados: Windows, hardware, discos e adaptadores de rede.',network:'Dispositivos encontrados pelo auditor de rede na última varredura enviada.',security:'Achados de configuração do Windows, fundamentados nas evidências coletadas.',history:'Linha do tempo das análises registradas de cada dispositivo.',session:'Sessão do operador, clientes autorizados e atualização automática.'};
function overviewHeader(view='overview') {
  return [el('section',{class:'page-heading'},el('div',{},el('h1',{},views[view]),el('p',{class:'page-description'},viewDescriptions[view])),
      el('div',{class:'heading-actions'},reportControl(),matchMedia('(max-width:600px)').matches?null:overviewRefresh())),
    el('div',{class:'context-line'},el('div',{},el('span',{class:'context-name',title:s.client??''},clientName()),el('span',{class:'context-divider'}),el('span',{},s.page?`Página ${s.back.length+1}: ${s.records.length} de ${s.page.metadata.total} ${s.page.metadata.total===1?'computador':'computadores'}`:'Aguardando a primeira consulta')),
      el('div',{class:'reference'},el('time',{datetime:s.last?.toISOString(),title:'Última consulta bem-sucedida; não é a data de coleta','aria-live':'polite'},s.busy?'Consultando…':s.last?'Consultado às '+s.last.toLocaleTimeString('pt-BR',{hour:'2-digit',minute:'2-digit'}):'Nenhuma consulta'),
        newestCollection(s.records)?el('span',{class:'collection-age',title:'Coleta mais recente dos agentes desta página. O painel consulta o servidor sozinho; dados novos chegam quando o agente coleta.'},'Coleta mais recente '+ago(newestCollection(s.records))):null,
        el('button',{type:'button',class:'auto-toggle','aria-label':'Configurar atualização automática',onclick:()=>nav('session')},`Atualiza a cada ${poller.interval/1000} s`)))];
}
function pager() {
  return el('div',{class:'pager'},button('Anterior',()=>{s.cursor=s.back.pop()??null;s.detail=null;restart({clear:true});},!s.back.length||s.busy),
    el('span',{class:'muted'},`${s.page?.page.returned??0} registros nesta página`),button('Próxima página',()=>{s.back.push(s.cursor);s.cursor=s.page.page.next_cursor;s.detail=null;restart({clear:true});},!s.page?.page.next_cursor||s.busy),
    button('Primeira página',()=>{s.cursor=null;s.back=[];s.detail=null;restart({clear:true});},s.busy));
}
function devices() {
  const contact=contactSummary(s.page?.metadata);
  const rows=filterRecords(s.records,s.query,s.filter).map(r=>{
    const profile=inventoryProfile(r.inventory?.items),meta=r.inventory?.metadata,selected=r.endpoint_id===s.detail;
    const hardware=[profile.hardware.ram!=null?bytes(profile.hardware.ram)+' RAM':null,profile.storage?bytes(profile.storage.total)+' em disco':null].filter(Boolean).join(' · ');
    const alerts=r.analysis?securityControls(r.analysis).alert:null;
    const worst=(r.analysis?.findings??[]).map(f=>f.severity).sort((a,b)=>severityOrder.indexOf(a)-severityOrder.indexOf(b))[0]??null;
    return el('tr',{class:selected?'selected':null,'aria-selected':selected?'true':null},
      el('td',{},el('div',{class:'device-cell'},el('span',{class:'device-symbol','aria-hidden':true},icon('devices')),el('div',{},button(r.name??'Endpoint '+shortId(r.endpoint_id),()=>selectDetail(r.endpoint_id)),el('small',{class:'mono'},r.endpoint_id)))),
      el('td',{},alerts==null?el('span',{class:'evidence-tag'},'Sem análise'):alerts?el('span',{class:'severity-tag'+(worst==='Crítica'?' critical-tag':'')},`${alerts} em atenção`):el('span',{class:'ok-tag'},'Sem alertas'),
        el('small',{},worst?`Achado mais grave: ${worst}`:r.analysis?'Nenhum achado atual':'Aguardando análise')),
      el('td',{},el('span',{class:'cell-main'},windowsSummary(profile.windows)??'Não disponível'),el('small',{},hardware||'Hardware não disponível')),
      el('td',{},el('span',{class:'contact-state '+(r.contact_state??'unknown')},label(r.enabled?r.contact_state??'unknown':'not_available')),el('small',{class:'contact-line'},r.last_contact_at?'Último contato '+date(r.last_contact_at):r.enabled?'Nenhum snapshot recebido':'Registro desativado')),
      el('td',{},badge(r.analysis?.effective_state??'unknown'),el('small',{},`Inventário: ${label(meta?.collection_state)}`)),
      el('td',{},badge(meta?.freshness??'unknown'),el('small',{},date(meta?.completed_at))));
  });
  return [el('section',{class:'scope-strip','aria-label':'Escopo de dispositivos'},
    el('div',{},el('strong',{},s.page?.metadata.total??'—'),el('span',{},'Registrados no cliente')),
    el('div',{},el('strong',{},s.records.length),el('span',{},'Nesta página')),
    el('div',{},el('strong',{id:'contact-on-schedule'},contact?`${contact.onSchedule} / ${contact.enabled}`:'—'),el('span',{},'Enviando no horário')),
    el('div',{},el('strong',{id:'contact-late'},contact?.late??'—'),el('span',{},'Atrasados ou sem contato')),
    el('div',{},el('strong',{},overviewMetrics(s.records).attention.length),el('span',{},'Precisam de revisão'))),
    s.detail&&s.drawerOpen?[el('div',{class:'drawer-backdrop','aria-hidden':true,onclick:closeDetail}),inventoryDetail()]:null,
    el('section',{class:'surface list-panel'},
      el('div',{class:'list-heading'},el('h2',{},'Computadores do cliente'),
        el('div',{class:'toolbar'},el('label',{},'Busca na página',el('input',{id:'search',type:'search',value:s.query,placeholder:'Nome ou identificador',oninput:e=>{s.query=e.target.value;render();}})),
          el('label',{},'Estado na página',el('select',{id:'status',onchange:e=>{s.filter=e.target.value;render();}},...['','completed','partial','not_analyzable','failed','unknown'].map(value=>el('option',{value,selected:s.filter===value},value?label(value):'Todos')))))),
      rows.length?table(['Dispositivo','Problemas','Sistema e hardware','Contato','Análise','Coleta'],rows):el('p',{class:'empty'},'Nenhum endpoint disponível nesta página ou filtro.')),
    pager()];
}
function networkFindingsCard(meta) {
  if(!meta.findings)return null;
  const counts=meta.finding_counts??{},total=Object.values(counts).reduce((a,b)=>a+b,0);
  const summary=['Crítica','Alta','Média','Baixa','Informativa'].filter(k=>counts[k]).map(k=>`${counts[k]} ${k}`).join(' · ');
  return card('Achados da rede',total?[
    el('p',{class:'muted'},`${summary}. "Observado" é o que o próprio serviço mostrou; "A investigar" é só uma porta aberta, que sozinha não confirma problema.`),
    el('ol',{class:'finding-list',id:'network-findings'},meta.findings.map(f=>el('li',{},
      el('div',{class:'finding-head'},badge(f.severity),el('strong',{},f.title),el('small',{},FINDING_BASIS_TEXT[f.basis]??f.basis)),
      el('small',{class:'mono'},networkFindingWhere(f)),el('p',{},f.evidence),el('p',{class:'muted'},`O que fazer: ${f.recommendation}`))))]
    :el('p',{class:'muted'},'Nenhum achado nos aparelhos que responderam à última varredura.'));
}
// Rede: map of the network (Lansweeper / CrowdStrike asset-graph pattern). Type tiles filter,
// the map shows every device of this page with its status, the side panel the selected one.
const categoryIcons={'Computador':'devices','Roteador ou Wi-Fi':'router','Impressora':'printer','Celular ou tablet':'phone','TV ou mídia':'tv','Outro':'other'};
const categoryPlural={'Computador':'Computadores','Roteador ou Wi-Fi':'Roteadores e Wi-Fi','Impressora':'Impressoras','Celular ou tablet':'Celulares e tablets','TV ou mídia':'TVs e mídia','Outro':'Outros'};
const nodeStatusText={high:'Achado alto ou crítico',medium:'Achado médio ou baixo',ok:'Online, sem achados',offline:'Offline ou sem resposta'};
const presenceOf=d=>d.presence??(d.active?'online':'no_response');
function worstSeverity(d) { return deviceFindingSummary(d)?.worst??null; }
function defaultNetworkSelection(items) {
  const order=['Crítica','Alta','Média','Baixa','Informativa'],rank=d=>{const w=worstSeverity(d);return w?order.indexOf(w):order.length;};
  const worst=[...items].sort((a,b)=>rank(a)-rank(b)||(b.findings?.length??0)-(a.findings?.length??0))[0];
  return worst&&rank(worst)<order.length?worst:items.find(d=>d.role==='gateway')??items[0]??null;
}
function selectNetworkNode(key) { s.netSelected=key;render(); }
function networkMap(items,meta,matches) {
  const map=networkMapLayout(items),selected=s.netSelected;
  const [vx,vy,vw,vh]=map.viewBox;
  const chart=svg('svg',{class:'net-map',viewBox:`${vx} ${vy} ${vw} ${vh}`,role:'group','aria-label':'Mapa da rede: o gateway no centro e os aparelhos agrupados pelo tipo provável'});
  const edges=svg('g',{class:'net-edges','aria-hidden':true});
  for(const h of map.hubs)if(h.frame)edges.append(svg('rect',{x:h.frame.x,y:h.frame.y,width:h.frame.w,height:h.frame.h,rx:14,class:'net-group-frame'}),svg('line',{x1:0,y1:0,x2:h.x,y2:h.y,class:'net-edge'}));
  for(const n of map.nodes)if(!n.grouped)edges.append(svg('line',{x1:0,y1:0,x2:n.x,y2:n.y,class:'net-edge'}));
  chart.append(edges);
  for(const h of map.hubs){
    const g=svg('g',{class:'net-hub','aria-hidden':true});
    if(h.frame)g.append(svg('circle',{cx:h.x,cy:h.y,r:3.5}));
    const t=svg('text',{x:h.labelX,y:h.labelY,'text-anchor':'middle',class:'net-hub-label'});t.textContent=`${categoryPlural[h.category]} · ${h.count}`;
    g.append(t);chart.append(g);
  }
  const node=(d,x,y,r,cls)=>{
    const key=networkKey(d),status=networkNodeStatus(d),name=d.hostname??d.ip,recent=isRecentDevice(d,meta.completed_at,networkBaseline(items));
    const g=svg('g',{class:`net-node status-${status}${cls}${selected===key?' is-selected':''}${matches.has(d)?'':' is-dim'}`,tabindex:0,role:'button',
      'data-network-node':key,'aria-pressed':String(selected===key),
      'aria-label':`${name}, ${networkCategory(d)}, ${nodeStatusText[status]}${recent?', novo nesta semana':''}`});
    g.addEventListener('click',()=>selectNetworkNode(key));
    g.addEventListener('keydown',e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();selectNetworkNode(key);}});
    if(recent)g.append(svg('circle',{cx:x,cy:y,r:r+7,class:'net-new-ring'}));
    g.append(svg('circle',{cx:x,cy:y,r:r+12,class:'net-hit'}),svg('circle',{cx:x,cy:y,r,class:'net-disc'}));
    const glyph=svg('g',{transform:`translate(${x-12} ${y-12})`,class:'net-glyph'});
    glyph.append(svg('path',{d:iconPaths[d.role==='gateway'?'router':categoryIcons[networkCategory(d)]]}));g.append(glyph);
    const label=svg('text',{x,y:y+r+19,'text-anchor':'middle',class:'net-label'});label.textContent=name.length>16?name.slice(0,15)+'…':name;g.append(label);
    if(d.hostname){const sub=svg('text',{x,y:y+r+35,'text-anchor':'middle',class:'net-sublabel'});sub.textContent=d.ip;g.append(sub);}
    return g;
  };
  for(const n of map.nodes)chart.append(node(n.d,n.x,n.y,20,''));
  if(map.gateway)chart.append(node(map.gateway,0,0,28,' net-gateway'));
  return chart;
}
function networkSidePanel(d,meta) {
  if(!d)return el('aside',{class:'surface ov-card net-side',id:'network-side'},el('p',{class:'empty'},'Selecione um aparelho no mapa.'));
  const key=networkKey(d),findings=(meta.findings??[]).filter(f=>f.ip===d.ip&&f.asset===key),status=networkNodeStatus(d);
  const byPort=new Map((d.services??[]).map(x=>[x.port,x]));
  const fact=(name,value)=>value==null||value===''?null:el('div',{},el('dt',{},name),el('dd',{},value));
  return el('aside',{class:'surface ov-card net-side',id:'network-side','aria-label':'Aparelho selecionado'},
    el('div',{class:'net-side-head'},el('span',{class:`net-side-icon status-${status}`,'aria-hidden':true},icon(d.role==='gateway'?'router':categoryIcons[networkCategory(d)])),
      el('div',{class:'net-side-title'},el('h2',{id:'network-side-name'},d.hostname??d.ip),el('p',{},d.role==='host'?networkCategory(d):`${networkCategory(d)} · ${roleNames[d.role]??d.role}`)),
      badge(presenceOf(d))),
    el('dl',{class:'net-facts'},fact('IP',el('span',{class:'mono'},d.ip)),fact('MAC',d.mac?el('span',{class:'mono'},d.mac):'Não observado'),fact('Fabricante',d.vendor),
      fact('Tipo provável',d.device_type?`${d.device_type}${d.type_confidence!=null?` (${d.type_confidence}%)`:''}`:'Não identificado'),
      fact('Sistema',`${networkSystem(d)}${d.os_confidence!=null?` (${d.os_confidence}%)`:''}`),
      fact('Primeira vez',d.first_seen_at?shortDateTime(d.first_seen_at):null),fact('Visto por último',d.last_seen_at?shortDateTime(d.last_seen_at):'Nunca respondeu')),
    el('h3',{class:'net-side-sub'},'Achados',el('span',{class:'neutral-count'},findings.length)),
    findings.length?el('ul',{class:'net-side-findings'},findings.slice(0,3).map(f=>el('li',{},badge(f.severity),el('span',{},f.title))))
      :el('p',{class:'muted'},presenceOf(d)==='online'?'Nenhum achado para este aparelho.':'Achados só são avaliados para aparelhos que responderam.'),
    findings.length>3?el('p',{class:'muted'},`e mais ${findings.length-3} na ficha completa.`):null,
    el('h3',{class:'net-side-sub'},'Portas abertas',el('span',{class:'neutral-count'},d.open_ports.length)),
    d.open_ports.length?el('ul',{class:'net-ports'},d.open_ports.map(p=>el('li',{title:byPort.get(p)?.product??null},el('span',{class:'mono'},p),byPort.get(p)?.name?el('small',{},byPort.get(p).name):null)))
      :el('p',{class:'muted'},'Nenhuma porta da lista respondeu.'),
    el('button',{type:'button',class:'refresh-button net-open','data-network-device':key,onclick:()=>openNetworkDevice(key)},'Abrir ficha completa'));
}
function networkView() {
  const meta=s.network?.metadata,items=s.network?.items??[];
  if(!meta)return [card('Rede do cliente',el('p',{class:'notice'},'Nenhuma varredura de rede recebida, ou sem permissão de inventário. Rode o auditor de rede com o envio ao servidor ligado.'))];
  const filter={...s.netFilter,reference:meta.completed_at,baseline:networkBaseline(items)};
  const shown=filterNetworkDevices(items,filter),matches=new Set(shown),open=s.netDevice?items.find(d=>networkKey(d)===s.netDevice):null;
  const setFilter=patch=>{s.netFilter={...s.netFilter,...patch};render();};
  // Type tiles: count per probable type; a tile toggles the category filter for the map and the table.
  const counts=networkCategoryCounts(items);
  const tile=(category,count,iconName,text)=>{const on=(s.netFilter.category??'')===category;
    return el('button',{type:'button',class:'net-tile'+(on?' active':''),'aria-pressed':String(on),'data-network-tile':category||'all',onclick:()=>setFilter({category:on&&category?'':category})},
      el('span',{class:'net-tile-icon','aria-hidden':true},icon(iconName)),el('span',{class:'net-tile-text'},el('strong',{},count),el('span',{},text)));};
  const tiles=el('section',{class:'net-tiles','aria-label':'Aparelhos por tipo'},tile('',meta.device_count,'network','Todos os aparelhos'),
    ...NETWORK_MAP_GROUPS.filter(c=>counts[c]).map(c=>tile(c,counts[c],categoryIcons[c],categoryPlural[c])));
  const online=meta.presence_counts?.online??meta.active_count,offline=(meta.presence_counts?.offline??0)+(meta.presence_counts?.no_response??0);
  const chip=(id,text,on,patch)=>el('button',{type:'button',id,class:'net-chip'+(on?' active':''),'aria-pressed':String(on),onclick:()=>setFilter(on?Object.fromEntries(Object.keys(patch).map(k=>[k,''])):patch)},text);
  const f=s.netFilter;
  const mapCard=el('article',{class:'surface ov-card net-map-card',id:'network-map'},
    el('div',{class:'ov-card-head'},el('h2',{},'Mapa da rede'),
      el('span',{class:'scope-label'},el('span',{class:'mono'},meta.scope),` · ${online} online · ${offline} offline · varredura de ${shortDateTime(meta.completed_at)} `,badge(meta.freshness))),
    el('div',{class:'net-map-tools'},
      el('label',{class:'net-search'},el('input',{id:'network-map-search','aria-label':'Buscar no mapa',type:'search',value:f.query??'',placeholder:'Buscar IP, nome, MAC ou fabricante',oninput:e=>{s.netFilter={...s.netFilter,query:e.target.value};render();}})),
      el('div',{class:'net-chips',role:'group','aria-label':'Filtros rápidos'},
        chip('net-chip-findings','Com achados',f.severity==='Informativa',{severity:'Informativa'}),
        chip('net-chip-recent','Novos em 7 dias',!!f.recent,{recent:true}),
        chip('net-chip-offline','Offline',f.presence==='offline',{presence:'offline'}))),
    items.length?el('p',{class:'net-map-hint'},'Arraste o mapa para o lado para ver todos os aparelhos.'):null,
    items.length?el('div',{class:'net-map-scroll','data-keep-scroll':true,id:'network-map-scroll'},networkMap(items,meta,matches)):el('p',{class:'empty'},'A varredura não encontrou dispositivos.'),
    el('ul',{class:'net-legend'},...Object.entries(nodeStatusText).map(([k,v])=>el('li',{},el('span',{class:'net-legend-mark status-'+k,'aria-hidden':true}),v)),
      el('li',{},el('span',{class:'net-legend-mark is-new','aria-hidden':true}),'Novo nos últimos 7 dias'),
      el('li',{class:'muted'},'As linhas agrupam por tipo; não representam cabos.')));
  const picked=items.find(d=>networkKey(d)===s.netSelected)??defaultNetworkSelection(items);
  if(picked&&s.netSelected!==networkKey(picked))s.netSelected=networkKey(picked);
  // Recent changes and exposed services, side by side (Lansweeper "changes" / Tenable services summary).
  const events=(meta.events??[]).slice(0,6),eventTone={new_device:'new',back_online:'ok',went_offline:'off',port_opened:'alert',port_closed:'ok'};
  const changesCard=meta.history?.source==='assets'?el('section',{class:'surface ov-card',id:'network-changes','aria-label':'Mudanças na rede'},
    el('div',{class:'ov-card-head'},el('h2',{},'Mudanças na rede'),el('span',{class:'scope-label'},`${(meta.events??[]).length} mais recentes`)),
    events.length?el('ol',{class:'ov-event-list net-events',id:'network-events'},events.map(e=>el('li',{class:'tone-'+(eventTone[e.kind]??'unknown')},el('time',{datetime:e.occurred_at},shortDateTime(e.occurred_at)),el('span',{class:'ov-event-mark','aria-hidden':true}),el('span',{class:'ov-event-text'},networkEventText(e)),el('span',{}))))
      :el('p',{class:'empty'},'Nenhuma mudança registrada desde a primeira varredura desta rede.')):null;
  const services=exposedServices(items),most=Math.max(1,...services.map(x=>x.devices));
  const servicesCard=el('section',{class:'surface ov-card',id:'network-services','aria-label':'Serviços expostos'},
    el('div',{class:'ov-card-head'},el('h2',{},'Serviços expostos'),el('span',{class:'scope-label'},'aparelhos com a porta aberta')),
    services.length?el('ul',{class:'net-bars'},services.map(x=>{const bar=svg('svg',{class:'net-bar',viewBox:'0 0 100 8',preserveAspectRatio:'none','aria-hidden':true});
      bar.append(svg('rect',{class:'ov-mini-track',x:0,y:0,width:100,height:8,rx:4}),svg('rect',{class:'net-bar-fill',x:0,y:0,width:Math.max(3,x.devices*100/most),height:8,rx:4}));
      return el('li',{title:x.ports.length?'Portas '+x.ports.join(', '):null},el('span',{class:'net-bar-name'},x.name),bar,el('strong',{},x.devices));}))
      :el('p',{class:'empty'},'Nenhuma porta da lista respondeu na última varredura.'));
  const rows=shown.map(d=>el('tr',{class:s.netDevice===networkKey(d)?'selected':''},el('td',{},el('strong',{class:'mono'},d.ip),el('small',{},roleNames[d.role]??d.role),deviceFindingSummary(d)?el('small',{},badge(deviceFindingSummary(d).worst),' ',deviceFindingSummary(d).text):null,el('button',{type:'button',class:'ghost-button small-button','data-network-device':networkKey(d),onclick:()=>openNetworkDevice(networkKey(d))},'Detalhes')),el('td',{},d.hostname??'Sem nome'),el('td',{class:'mono'},d.mac??'—'),el('td',{},d.vendor??'—'),
    el('td',{title:d.basis?.length?`Por quê: ${d.basis.join('; ')}`:null},...identificationLines(d).map((line,i)=>i?el('small',{},line):line)),el('td',{},...(d.open_ports.length?serviceLines(d).map(line=>el('small',{class:'service-line'},line)):['Nenhuma da lista'])),el('td',{},d.discovered_by.join(', ')||'—'),el('td',{},badge(presenceOf(d)),el('small',{},d.last_seen_at?`Visto por último: ${date(d.last_seen_at)}`:'Nunca respondeu'),d.first_seen_at?el('small',{},`Primeira vez: ${date(d.first_seen_at)}`):null)));
  return [tiles,
    el('section',{class:'net-main'},mapCard,networkSidePanel(picked,meta)),
    el('section',{class:'ov-row ov-row-lists net-row'},changesCard,servicesCard),
    open?[el('div',{class:'drawer-backdrop','aria-hidden':true,onclick:closeNetworkDevice}),networkDetail(open,meta)]:null,
    networkFindingsCard(meta),
    card('Dispositivos na rede',[networkFilters(items),shown.length<items.length?el('p',{class:'muted',id:'network-filtered'},`Mostrando ${shown.length} de ${items.length} aparelhos desta página.`):null,shown.length?table(['Endereço','Nome','MAC','Fabricante','Tipo provável','Portas abertas','Descoberto por','Situação'],rows):el('p',{class:'muted'},items.length?'Nenhum aparelho com estes filtros.':'A varredura não encontrou dispositivos.')]),
    el('p',{class:'muted view-note'},`Observações do auditor de rede (IP, MAC, fabricante, nome e portas abertas). Gateway: ${meta.gateway??'não identificado'} · computador do auditor: ${meta.local_ipv4??'não identificado'} · recebida em ${date(meta.received_at)}. Tipo e sistema são palpites; um aparelho só no cache ARP pode estar desligado. Offline: respondeu nos últimos ${meta.history?.days??30} dias e não agora.${meta.history?.source==='assets'?` Histórico de ${meta.history.assets_known} ${meta.history.assets_known===1?'aparelho':'aparelhos'} desde a primeira varredura.`:''}`),
    el('div',{class:'pager'},button('Início da lista',()=>{s.networkCursor=null;restart();},s.busy||!s.networkCursor),button('Mais dispositivos',()=>{s.networkCursor=s.network.page.next_cursor;restart();},!s.network?.page.next_cursor||s.busy))];
}
const roleNames={gateway:'Gateway',auditor:'Computador do auditor',host:'Dispositivo'};
function openNetworkDevice(key) { s.netDevice=key;s.netDrawerShown=false;render(); }
function closeNetworkDevice() { s.netDevice=null;s.netDrawerShown=false;render(); }
function networkFilters(items) {
  const v=networkFilterValues(items),f=s.netFilter;
  const pick=(id,text,key,options)=>el('label',{},text,el('select',{id,onchange:e=>{s.netFilter={...s.netFilter,[key]:e.target.value};render();}},
    el('option',{value:''},'Todos'),options.map(([value,name])=>el('option',{value,selected:f[key]===value},name))));
  return el('div',{class:'toolbar network-filters'},
    el('label',{},'Busca',el('input',{id:'network-search',type:'search',value:f.query??'',placeholder:'IP, nome, MAC ou fabricante',oninput:e=>{s.netFilter={...s.netFilter,query:e.target.value};render();}})),
    pick('network-category','Categoria','category',v.categories.map(c=>[c,c])),
    pick('network-vendor','Fabricante','vendor',v.vendors.map(c=>[c,c])),
    pick('network-os','Sistema','os',v.systems.map(c=>[c,c])),
    pick('network-presence','Situação','presence',[['online','Online'],['no_response','Sem resposta'],['offline','Offline']]),
    pick('network-severity','Achados','severity',[['Alta','Alta ou mais grave'],['Média','Média ou mais grave'],['Informativa','Qualquer achado'],['none','Sem achados']]));
}
function networkDetail(d,meta) {
  const attrs={class:'surface device-profile network-profile'+(s.netDrawerShown?'':' drawer-enter'),id:'network-profile','data-keep-scroll':true};
  s.netDrawerShown=true;
  const key=networkKey(d),findings=(meta.findings??[]).filter(f=>f.ip===d.ip&&f.asset===key);
  const events=(meta.events??[]).filter(e=>e.asset===key);
  const close=el('button',{type:'button',class:'ghost-button',id:'close-network-device',onclick:closeNetworkDevice},'Fechar');
  const head=el('div',{class:'profile-head'},el('span',{class:'device-symbol large','aria-hidden':true},icon('network')),
    el('div',{class:'profile-title'},el('p',{class:'section-overline'},`${networkCategory(d)} · ${roleNames[d.role]??d.role}`),el('h2',{},d.hostname??d.ip),
      el('p',{},[d.ip,d.vendor].filter(Boolean).join(' · ')),el('small',{class:'mono'},d.mac??'MAC não observado')),
    el('div',{class:'profile-actions'},el('div',{class:'badges'},badge(d.presence??(d.active?'online':'no_response'))),el('div',{class:'buttons'},close)));
  const item=(label,value)=>value==null||value===''?null:el('li',{},el('span',{class:'muted'},label),' ',el('strong',{},value));
  const ident=el('article',{class:'profile-card'},el('div',{class:'card-heading'},el('h3',{},'Identificação')),
    el('ul',{class:'fact-list'},item('Tipo provável',d.device_type?`${d.device_type}${d.type_confidence!=null?` (${d.type_confidence}%)`:''}`:'Não identificado'),
      item('Sistema',`${networkSystem(d)}${d.os_confidence!=null?` (${d.os_confidence}%)`:''}`),item('Fabricante da placa',d.vendor),
      item('Descoberto por',d.discovered_by.join(', ')||null)),
    d.basis?.length?[el('p',{class:'tile-title'},'Por quê (fatos observados)'),el('ul',{class:'basis-list',id:'network-basis'},d.basis.map(b=>el('li',{},b)))]
      :el('p',{class:'muted'},'Sem fatos detalhados: varredura antiga (v1) ou nada além das portas.'));
  const byPort=new Map((d.services??[]).map(x=>[x.port,x]));
  const services=el('article',{class:'profile-card'},el('div',{class:'card-heading'},el('h3',{},'Serviços'),el('span',{class:'neutral-count'},d.open_ports.length)),
    d.open_ports.length?table(['Porta','Serviço','Programa','Detalhe'],d.open_ports.map(p=>{const x=byPort.get(p);
      return el('tr',{},el('td',{class:'mono'},p),el('td',{},x?.name??'—'),el('td',{},x?.product??'—'),el('td',{},x?.detail??'—'));}))
      :el('p',{class:'empty'},'Nenhuma porta da lista respondeu.'));
  const found=el('article',{class:'profile-card'},el('div',{class:'card-heading'},el('h3',{},'Achados'),el('span',{class:'neutral-count'},findings.length)),
    findings.length?el('ol',{class:'finding-list'},findings.map(f=>el('li',{},el('div',{class:'finding-head'},badge(f.severity),el('strong',{},f.title),el('small',{},FINDING_BASIS_TEXT[f.basis]??f.basis)),
      el('p',{},f.evidence),el('p',{class:'muted'},`O que fazer: ${f.recommendation}`))))
      :el('p',{class:'empty'},d.active?'Nenhum achado para este aparelho.':'Achados só são avaliados para aparelhos que responderam à última varredura.'));
  const history=el('article',{class:'profile-card'},el('div',{class:'card-heading'},el('h3',{},'Histórico')),
    el('ul',{class:'fact-list'},item('Primeira vez',d.first_seen_at?date(d.first_seen_at):null),item('Visto por último',d.last_seen_at?date(d.last_seen_at):'Nunca respondeu'),
      item('IPs anteriores',(d.known_ips??[]).filter(ip=>ip!==d.ip).join(', ')||null),item('Nomes anteriores',(d.known_hostnames??[]).filter(n=>n!==d.hostname).join(', ')||null)),
    events.length?el('ol',{class:'event-list'},events.map(e=>el('li',{},el('span',{},networkEventText(e)),el('small',{},date(e.occurred_at))))):el('p',{class:'muted'},'Nenhuma mudança deste aparelho entre as mais recentes da rede.'));
  return el('section',attrs,head,el('div',{class:'profile-grid'},ident,services),el('div',{class:'profile-grid'},found,history));
}
// CSP forbids inline style attributes: the usage bar is drawn with SVG geometry.
function meter(percent,name) {
  const bar=svg('svg',{class:'meter',viewBox:'0 0 100 6',preserveAspectRatio:'none',role:'meter','aria-valuemin':0,'aria-valuemax':100,'aria-valuenow':percent,'aria-label':name});
  bar.append(svg('rect',{class:'meter-track',x:0,y:0,width:100,height:6,rx:3}),svg('rect',{class:'meter-fill',x:0,y:0,width:Math.max(percent,1.5),height:6,rx:3}));
  return bar;
}
const adapterIcons={'Ethernet':'ethernet','Wi-Fi':'wifi','Bluetooth':'bluetooth'};
function drawerAttrs() {
  const attrs={class:'surface device-profile'+(s.drawerShown?'':' drawer-enter'),id:'device-profile','data-keep-scroll':true};
  s.drawerShown=true;return attrs;
}
function closeDetail() { s.drawerOpen=false;s.drawerShown=false;s.detail=null;s.inventory=null;s.analyses=null;s.currentDetail=null;render(); }
function inventoryDetail() {
  const meta=s.inventory?.metadata,record=s.records.find(r=>r.endpoint_id===s.detail);
  const profile=inventoryProfile(s.inventory?.items),w=profile.windows,hw=profile.hardware;
  const name=profile.hostname??record?.name??'Endpoint '+shortId(s.detail);
  const close=el('button',{type:'button',class:'ghost-button',id:'close-detail',onclick:closeDetail},'Fechar');
  const head=el('div',{class:'profile-head'},el('span',{class:'device-symbol large','aria-hidden':true},icon('devices')),
    el('div',{class:'profile-title'},el('p',{class:'section-overline'},'Inventário do endpoint'),el('h2',{},name),
      el('p',{},[windowsSummary(w),w.architecture].filter(Boolean).join(' · ')||'Sistema não informado'),el('small',{class:'mono'},s.detail)),
    el('div',{class:'profile-actions'},meta?el('div',{class:'badges'},badge(meta.collection_state),badge(meta.freshness)):null,
      el('div',{class:'buttons'},button('Ver segurança',()=>selectDetail(s.detail,'security')),close)));
  if(!meta)return el('section',drawerAttrs(),head,el('p',{class:'notice'},s.busy?'Consultando inventário…':'Inventário ausente ou não autorizado. Não representa configuração segura.'));
  const missing='Não informado';
  const tile=(title,iconName,main,lines)=>el('article',{class:'profile-tile'},el('p',{class:'tile-title'},icon(iconName),title),el('strong',{},main),...lines.filter(Boolean).map(text=>el('span',{},text)));
  const tiles=el('div',{class:'profile-tiles'},
    tile('Windows','windows',w.edition??missing,[w.version||w.build?`Versão ${w.version??missing} · build ${w.build??missing}`:null,w.architecture?'Arquitetura '+w.architecture:null,w.uptime!=null?'Ligado há '+duration(w.uptime):null]),
    tile('Hardware','cpu',hw.cpu??missing,[hw.ram!=null?bytes(hw.ram)+' de memória RAM':'Memória RAM não informada']),
    tile('Armazenamento','disk',`${profile.diskCount} ${profile.diskCount===1?'disco':'discos'}`,[profile.storage?`${bytes(profile.storage.free)} livres de ${bytes(profile.storage.total)}`:null,profile.storage?.percent!=null?`${profile.storage.percent}% usado no total`:null]),
    tile('Rede','network',`${profile.adapterCount} ${profile.adapterCount===1?'adaptador':'adaptadores'}`,[profile.adapters.length?`${profile.activeAdapters} ${profile.activeAdapters===1?'ativo':'ativos'} · ${[...new Set(profile.adapters.map(a=>a.type))].join(', ')}`:null]));
  const diskRow=d=>el('li',{class:'disk-row'+(d.low?' low':'')},
    el('div',{class:'row-line'},el('strong',{},d.name),d.low?el('span',{class:'severity-tag'},'Pouco espaço'):null,el('span',{class:'row-value'},d.percent!=null?d.percent+'% usado':'Uso não informado')),
    d.percent!=null?meter(d.percent,`Uso do disco ${d.name}`):null,
    el('p',{class:'row-detail'},[d.free!=null?bytes(d.free)+' livres':null,d.used!=null?bytes(d.used)+' usados':null,d.total!=null?bytes(d.total)+' no total':null].filter(Boolean).join(' · ')||'Tamanhos não informados'));
  const adapterRow=a=>el('li',{class:'adapter-row'},el('span',{class:'adapter-icon','aria-hidden':true},icon(adapterIcons[a.type]??'network')),
    el('div',{},el('div',{class:'row-line'},el('strong',{},a.name),el('span',{class:'type-tag'},a.type)),el('p',{class:'row-detail'},a.description??'Descrição não informada')),
    el('span',{class:'link-state '+(a.enabled===true?'on':a.enabled===false?'off':'unknown')},a.enabled===true?'Ativo':a.enabled===false?'Desativado':missing));
  const listCard=(title,count,list,render,empty)=>el('article',{class:'profile-card'},el('div',{class:'card-heading'},el('h3',{},title),el('span',{class:'neutral-count'},count)),list.length?el('ul',{class:'profile-list'},list.map(render)):el('p',{class:'empty'},empty));
  const gaps=profile.gaps.length?el('div',{class:'gap-list',role:'note'},el('strong',{},`Lacunas de coleta (${profile.gaps.length})`),el('ul',{},profile.gaps.map(g=>el('li',{},el('span',{},g.label),' — ',g.value)))):null;
  const evidence=el('details',{class:'evidence-disclosure'},el('summary',{},`Evidência técnica (${s.inventory.items.length} observações)`),
    el('p',{class:'muted'},`Snapshot ${meta.snapshot_id} · ${meta.is_latest_received_snapshot?'último snapshot recebido':'há um recebimento posterior'}`),
    table(['Observação','Valor','Coleta','Procedência','Observado em','Frescor'],s.inventory.items.map(o=>el('tr',{},el('td',{},fieldLabel(o.field),el('small',{class:'mono field-path'},o.field)),el('td',{},observationValue(o)),el('td',{},badge(o.status)),el('td',{},o.source),el('td',{},date(o.observed_at)),el('td',{},badge(o.freshness))))));
  return el('section',drawerAttrs(),head,tiles,
    el('div',{class:'profile-grid'},listCard('Discos',profile.disks.length,profile.disks,diskRow,'Nenhum disco local informado.'),listCard('Adaptadores de rede',profile.adapters.length,profile.adapters,adapterRow,'Nenhum adaptador físico informado.')),
    gaps,timestamps(meta,s.currentDetail),evidence);
}
function security(history=false) {
  const chooser=el('label',{},'Computador',el('select',{id:'endpoint',onchange:e=>selectDetail(e.target.value||null,s.view)},el('option',{value:''},'Selecione um computador'),s.records.map(r=>el('option',{value:r.endpoint_id,selected:s.detail===r.endpoint_id},r.name??r.endpoint_id))));
  const analyses=history?historyPage(s.analyses?.items??[],s.historyState,s.historyAfter):s.currentDetail?[s.currentDetail]:[];
  const filters=history?el('div',{class:'toolbar'},el('label',{},'Estado persistido nesta página',el('select',{id:'history-state',onchange:e=>{s.historyState=e.target.value;render();}},['','completed','partial','failed','not_analyzable'].map(value=>el('option',{value,selected:s.historyState===value},value?label(value):'Todos')))),el('label',{},'Analisado desde · UTC',el('input',{id:'history-after',type:'date',value:s.historyAfter,onchange:e=>{s.historyAfter=e.target.value;render();}}))):null;
  return [el('div',{class:'toolbar view-toolbar'},chooser,filters),el('p',{class:'muted view-note'},history?'Linha do tempo desta página, por data registrada da análise. Paginação por identificadores; filtros locais não cobrem todo o histórico. Não é uma tendência estimada.':'Achados e avaliações do Core. Resultados parciais, antigos ou não analisáveis não comprovam segurança.'),
    !s.detail?(history?card('Selecione um dispositivo',el('p',{class:'muted'},'Abra um endpoint para consultar análises autorizadas.')):securityPriorities()):!analyses.length?card('Sem análise disponível',el('p',{class:'notice'},'Não há resultado nesta página, ou a consulta não é autorizada. Ausência de evidência não é ausência de risco.')):analyses.map(a=>{const section=card(history?'Análise persistida':'Postura Windows',el('div',{},
      el('div',{class:'toolbar'},badge(a.effective_state),badge(a.freshness),badge(a.currentness)),history?null:controlsPanel(a),el('p',{class:'analysis-meta'},`Estado persistido: ${label(a.state)} · regras: ${a.rules_version} · mecanismo: ${a.engine_version}`),
      el('small',{class:'mono analysis-ids'},`Análise ${a.analysis_id} · snapshot ${a.snapshot_id}`),timestamps(a,a),
      a.error_code?el('p',{class:'notice'},`Erro: ${a.error_code}`):null,
      ...a.findings.map(f=>findingCard(f)),
      !a.findings.length?el('p',{class:'notice'},a.effective_state==='completed'?'Nenhum achado nas regras avaliadas deste snapshot. A conclusão se limita aos controles suportados.':'Sem achados publicáveis; a análise não permite uma conclusão segura.'):null,
      el('details',{},el('summary',{},'Avaliações, status de coleta e procedência'),el('pre',{},JSON.stringify(a.evaluations,null,2)))));
      if(history){section.classList.add('timeline-entry');section.querySelector('h2').append(el('time',{class:'timeline-date',datetime:a.analyzed_at},date(a.analyzed_at)));}return section;}),
    s.detail&&history?el('div',{class:'pager'},button('Início do histórico',()=>{s.analysisCursor=null;restart();},s.busy),button('Mais análises',()=>{s.analysisCursor=s.analyses.page.next_cursor;restart();},!s.analyses?.page.next_cursor||s.busy)):null];
}
const controlIcons={firewall:'firewall',defender:'shield',uac:'uac',updates:'refresh',bitlocker:'lock',secure_boot:'cpu',remote_desktop:'devices',smb1:'share',guest:'user',antivirus:'virus',local_accounts:'users'};
const toneText={ok:'OK',alert:'Atenção',unknown:'Não verificado'};
function controlsPanel(a) {
  const {controls,ok,alert,unknown}=securityControls(a);
  const summary=[`${ok} OK`,alert?`${alert} com atenção`:null,unknown?`${unknown} não verificado${unknown===1?'':'s'}`:null].filter(Boolean).join(', ');
  return el('section',{class:'security-controls','aria-label':'Controles de segurança do Windows'},
    el('div',{class:'card-heading'},el('h3',{},'Controles de segurança'),el('span',{class:'neutral-count'},summary)),
    el('div',{class:'control-grid'},controls.map(c=>el('article',{class:'control-tile '+c.tone,'data-control':c.id},
      el('div',{class:'control-head'},el('p',{class:'tile-title'},icon(controlIcons[c.id]),c.title),el('span',{class:'control-state '+c.tone},toneText[c.tone])),
      el('strong',{},c.status),...c.details.map(text=>el('span',{},text)),c.rule?el('small',{class:'control-rule'},c.rule):null))),
    a.effective_state==='completed'?null:el('p',{class:'muted'},'Estes valores vêm do snapshot desta análise; confira os selos acima antes de tratá-los como estado atual.'));
}
function findingCard(f,{device=null,actions=null}={}) {
  const tone=f.severity==='Crítica'?'severity-critical':f.severity==='Alta'?'severity-high':f.severity==='Média'?'severity-medium':'';
  const section=(title,text)=>text?el('div',{},el('dt',{},title),el('dd',{},text)):null;
  return el('article',{class:'finding '+tone},
    el('div',{class:'finding-head'},badge(f.severity),el('div',{},el('strong',{},f.title),el('small',{class:'mono'},device?`${device} · ${f.rule_id}`:f.rule_id))),
    el('dl',{class:'finding-body'},section('O que foi encontrado',f.justification),section('Por que importa',f.risk_justification),section('Recomendação',f.recommendation)),
    actions?el('div',{class:'buttons'},actions):el('details',{class:'evidence-disclosure'},el('summary',{},'Evidência coletada'),el('pre',{},JSON.stringify(f.evidence,null,2))));
}
function securityPriorities() {
  const items=s.records.flatMap(row=>row.analysis?.currentness==='current'&&row.analysis?.freshness==='fresh'?
    row.analysis.findings.map(f=>({row,f})):[]);
  items.sort((a,b)=>severityOrder.indexOf(a.f.severity)-severityOrder.indexOf(b.f.severity)||a.row.endpoint_id.localeCompare(b.row.endpoint_id));
  // Same shape as the Defender "Security recommendations" list: one row per finding, worst first.
  return card('Achados de segurança',el('div',{},
    el('p',{class:'muted'},'Só entram achados de análises atuais, do mais grave ao mais leve. Computadores com dados incompletos aparecem na visão geral; nenhum achado não prova que está tudo seguro.'),
    items.length?table(['Achado','Computador','Gravidade','Recomendação','Ações'],items.map(({row,f})=>el('tr',{},
      el('td',{},el('strong',{class:'cell-main'},f.title),el('small',{class:'mono'},f.rule_id)),
      el('td',{},row.name??'Endpoint '+shortId(row.endpoint_id)),el('td',{},badge(f.severity)),
      el('td',{class:'recommendation-cell'},f.recommendation??'Sem recomendação registrada'),
      el('td',{},el('div',{class:'row-actions'},button('Ver detalhes',()=>selectDetail(row.endpoint_id,'security')),button('Inventário',()=>selectDetail(row.endpoint_id,'devices'))))))):
      el('p',{class:'notice'},'Nenhum achado atual disponível nesta página; verifique cobertura e lacunas.')));
}

function sessionView() {
  return [card('Sessão do operador',el('div',{},el('p',{class:'mono'},s.session?.operator_id),el('p',{},'Sessão válida enquanto houver uma aba do painel aberta. Ao fechar todas as abas, um novo login é solicitado.'),el('p',{class:'muted'},`Limite de segurança: ${date(s.session?new Date(s.session.expires_at*1000).toISOString():null)}`),el('p',{class:'muted'},'Autenticação OIDC no gateway. Credenciais e tokens não são enviados ao JavaScript.'),logout())),
    card('Clientes autorizados',table(['Cliente','Permissões de leitura'],s.clients.map(c=>el('tr',{},el('td',{},button(c.client_id,()=>selectClient(c.client_id))),el('td',{},c.permissions.join(', ')))))),
    card('Atualização automática',el('label',{},'Intervalo de consulta',el('select',{id:'poll',onchange:e=>{poller.interval=Number(e.target.value)*1000;restart();}},[10,30,60].map(n=>el('option',{value:n,selected:poller.interval===n*1000},`${n} segundos`)))) )];
}
function logout() {
  return el('form',{method:'post',action:'/auth/logout',onsubmit:async event=>{
    event.preventDefault();poller.stop();s.busy=true;render();
    try {
      // CORS-mode same-origin fetch preserves Origin even with no-referrer.
      // A native navigation POST may send Origin:null and is correctly rejected.
      const response=await fetch('/auth/logout',{method:'POST',mode:'cors',credentials:'same-origin',redirect:'manual',
        signal:AbortSignal.timeout(15000),body:new URLSearchParams({csrf:s.session.csrf})});
      if(response.type==='opaqueredirect'||response.status===303||response.status===401) location.assign('/auth/login');
      else throw new APIError(response.status);
    } catch(error) {handle(error);}
  }},el('input',{type:'hidden',name:'csrf',value:s.session?.csrf??''}),el('button',{type:'submit',class:'logout',disabled:s.busy},'Encerrar sessão'));
}
function render() {
  const interaction=captureInteraction(root);
  const main=el('main',{},...overviewHeader(s.view),
    s.error?el('div',{role:'alert',class:'notice'},s.error):null,
    !s.clients.length&&!s.busy?card('Sem clientes autorizados',el('p',{class:'muted'},'Solicite concessões ao administrador. Nenhum cliente é enumerado sem permissão.')):null,
    ...(s.view==='overview'?overview():s.view==='devices'?devices():s.view==='network'?networkView():s.view==='security'?security():s.view==='history'?security(true):sessionView()));
  root.replaceChildren(el('div',{class:'overview-shell'+(s.view==='overview'?'':' technical-shell')+(s.busy&&!s.last?' is-loading':''),'aria-busy':String(s.busy)},overviewTopbar(),main));
  restoreInteraction(root,interaction);
}
window.addEventListener('pagehide',()=>poller.stop());
window.addEventListener('keydown',event=>{if(event.key==='Escape'&&s.scopeOpen){s.scopeOpen=false;render();document.getElementById('scope-toggle')?.focus();}
  else if(event.key==='Escape'&&s.reportOpen){s.reportOpen=false;render();document.getElementById('report-toggle')?.focus();}
  else if(event.key==='Escape'&&s.drawerOpen&&s.view==='devices')closeDetail();
  else if(event.key==='Escape'&&s.netDevice&&s.view==='network')closeNetworkDevice();});
matchMedia('(max-width:600px)').addEventListener('change',()=>{if(s.view==='overview')render();});
matchMedia('(max-width:700px)').addEventListener('change',()=>{if(s.view==='overview')render();});
const peer=tabPeer(typeof BroadcastChannel==='function'?new BroadcastChannel('berga-sentinel-tab'):null,sessionStorage);
async function boot() {
  render();
  let session;
  try { session=await readJSON('/ui/session',AbortSignal.timeout(15000)); }
  catch(error) { if(error instanceof APIError&&error.status===401) return expired(); poller.start(); return; }
  if(await claimTab(sessionStorage,session,peer.ask)) { s.session=session; poller.start(); return; }
  // Every tab was closed since this login: end it here and ask for credentials again.
  root.replaceChildren(el('p',{class:'loading'},'A aba do painel foi fechada. Solicitando novo login…'));
  try { await fetch('/auth/logout',{method:'POST',credentials:'same-origin',redirect:'manual',signal:AbortSignal.timeout(15000),body:new URLSearchParams({csrf:session.csrf})}); } catch {}
  location.assign('/auth/login');
}
boot();
