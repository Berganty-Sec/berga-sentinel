import {networkEventText,networkCategory,networkKey,networkSystem,networkFilterValues,filterNetworkDevices,NETWORK_CATEGORIES,deviceFindingSummary,networkFindingWhere,FINDING_BASIS_TEXT,serviceLines,identificationLines,label,date,fieldLabel,observationValue,inventoryProfile,windowsSummary,bytes,duration,contactLine,contactSummary,currentAnalysis,overviewMetrics,priorityEntries,filterRecords,severityOrder,historyPage,APIError,readJSON,pagePath,Poller,recoverPagination,captureInteraction,restoreInteraction,ago,newestCollection,claimTab,tabPeer,securityControls,reportPath,fetchReport,REPORT_PERMISSIONS} from './core.js';

const root=document.getElementById('app');
const s={netFilter:{},netDevice:null,netDrawerShown:false,session:null,clients:[],total:null,client:null,view:'overview',cursor:null,back:[],records:[],page:null,worker:null,detail:null,currentDetail:null,inventory:null,analyses:null,analysisCursor:null,network:null,networkCursor:null,query:'',filter:'',priorityFilter:'all',historyState:'',historyAfter:'',expanded:false,scopeOpen:false,reportOpen:false,reportBusy:false,reportMessage:null,reportCompany:'',last:null,error:null,busy:true};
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
  const worker=await optional(`${base()}/worker`,'worker:read',signal);
  const network=await optional(pagePath(`${base()}/network`,s.networkCursor,50),'inventory:read',signal);
  let inventory=null,analyses=null,currentDetail=null;
  if(s.detail) {
    currentDetail=records.find(row=>row.endpoint_id===s.detail)?.analysis??null;
    inventory=await fullInventory(`${detailsBase()}/inventory`,signal);
    analyses=await optional(pagePath(`${detailsBase()}/analyses`,s.analysisCursor,5),'analyses:read',signal);
  }
  if (signal.aborted) return;
  Object.assign(s,{page,records,worker,network,inventory,analyses,currentDetail,last:new Date(),error:null,busy:false});render();
}
const poller=new Poller(refresh,handle);
function restart({clear=false}={}) {
  poller.stop();s.busy=true;s.error=null;
  if(clear) Object.assign(s,{records:[],page:null,worker:null,network:null,inventory:null,analyses:null,currentDetail:null,last:null});
  render();poller.start();
}
function selectClient(value) {
  if(value===s.client){s.scopeOpen=false;render();}
  else {s.client=value;s.reportOpen=false;s.reportMessage=null;s.reportCompany='';s.cursor=null;s.back=[];s.detail=null;s.analysisCursor=null;s.networkCursor=null;s.netFilter={};s.netDevice=null;s.priorityFilter='all';s.expanded=false;s.scopeOpen=false;restart({clear:true});}
  document.getElementById('scope-toggle')?.focus();
}
function selectDetail(value,view=s.view) {
  s.detail=value;s.view=view;s.drawerOpen=!!value&&view==='devices';s.drawerShown=false;s.analysisCursor=null;s.inventory=null;s.analyses=null;s.currentDetail=null;restart();
  // The profile opens above the list: bring it into view instead of leaving it off-screen.
  if(value&&view==='devices')document.getElementById('device-profile')?.scrollIntoView({block:'start',behavior:matchMedia('(prefers-reduced-motion:reduce)').matches?'auto':'smooth'});
  else window.scrollTo(0,0);
}
function nav(view) { s.view=view;s.drawerOpen=false;s.drawerShown=false;s.netDevice=null;s.netDrawerShown=false; render(); }
const card=(title,body)=>el('section',{class:'card'},el('h2',{},title),body);
function table(headers,rows) { for(const row of rows)for(const [index,cell] of [...row.children].entries())cell.dataset.label=headers[index]??''; return el('div',{class:'table-scroll'},el('table',{},el('thead',{},el('tr',{},headers.map(h=>el('th',{scope:'col'},h)))),el('tbody',{},rows))); }
function timestamps(meta,analysis) {
  return el('dl',{class:'facts'},...[
    ['Última coleta',meta?.completed_at],['Último recebimento',meta?.received_at],['Última projeção',meta?.projected_at],['Última análise',analysis?.analyzed_at]
  ].map(([title,value])=>el('div',{},el('dt',{},title),el('dd',{},date(value)))));
}
const stateNames={completed:'Completa e atual',partial:'Parcial',not_analyzable:'Não analisável',failed:'Falha de processamento',unknown:'Não verificada'};
const stateTones={completed:'blue',partial:'amber',not_analyzable:'slate',failed:'red',unknown:'dim'};
// Status tones (evidence states) and a single-hue ordinal ramp for severity; checked with the dataviz palette validator.
const chartColors={blue:'#4caf7d',amber:'#d9a23a',slate:'#7d8b99',red:'#e0564c',dim:'#3a4857'};
const severityColors=['#ffb889','#f09257','#d66f36','#b4572d','#8f4626'];
const clientName=()=>s.client?'Cliente '+shortId(s.client):'Nenhum cliente autorizado';
function overview() {
  const data=overviewMetrics(s.records),available=!!s.page,value=n=>available?n:'—';
  const panelHead=(title,extra)=>el('div',{class:'panel-heading'},el('h2',{},title),extra);
  const note=text=>el('div',{class:'panel-footnote'},el('span',{class:'info-icon','aria-hidden':true},'i'),el('span',{},text));
  const metric=(title,scope,id,number,description,hint)=>el('article',{class:'metric'},el('p',{},title,el('span',{class:'metric-scope'},scope)),el('strong',{class:'metric-value',id},number),el('span',{class:'metric-description'},description),el('small',{},hint));
  const metrics=el('section',{class:'metric-strip','aria-label':'Resumo do escopo'},
    metric('Computadores','no cliente','metric-endpoints',s.page?.metadata.total??'—','Registrados para o cliente selecionado',`${s.total??'—'} acessíveis ao operador em todos os clientes`),
    metric('Precisam de atenção','nesta página','metric-attention',value(data.attention.length),'Com achados ou com dados incompletos','Falta de dados não vira risco inventado'),
    metric('Achados atuais','nesta página','metric-findings',value(data.findings),'Fundamentados em evidências atuais','Inclui achados válidos de análises parciais'),
    metric('Análises completas','nesta página','metric-coverage',available?[data.complete,el('span',{class:'denominator'},' / ',data.total)]:'—','Completas e atuais nos controles suportados',available?`${data.unverified} sem conclusão completa e atual`:'Aguardando evidências autorizadas'));
  const tags=Object.entries(data.severities).filter(([,count])=>count).map(([name,count])=>el('span',{class:'severity-tag '+(name==='Crítica'?'critical-tag':'' )},name,' ',count));
  if(tags.length){const amount=metrics.children[2].querySelector('.metric-value'),line=el('div',{class:'metric-number-line'});amount.replaceWith(line);line.append(amount,...tags);}

  const donut=svg('svg',{id:'state-donut',viewBox:'0 0 220 220',role:'img','aria-label':available?Object.entries(data.states).map(([key,n])=>`${stateNames[key]??label(key)}: ${n}`).join('; '):'Análises ainda não consultadas'});
  const radius=78,circumference=2*Math.PI*radius;
  donut.append(svg('circle',{cx:110,cy:110,r:radius,fill:'none',stroke:'#223040','stroke-width':17}));
  let offset=0;
  for(const [key,count] of Object.entries(data.states)) {
    if(!count)continue;const length=count/data.total*circumference,dash=Math.max(0,length-5);
    donut.append(svg('circle',{cx:110,cy:110,r:radius,fill:'none',stroke:chartColors[stateTones[key]??'dim'],'stroke-width':17,'stroke-dasharray':`${dash} ${circumference-dash}`,'stroke-dashoffset':-offset,transform:'rotate(-90 110 110)'}));offset+=length;
  }
  const evidence=el('article',{class:'surface evidence-panel'},panelHead('Estado das análises',el('span',{class:'scope-label'},'Página atual')),
    el('div',{class:'evidence-body'},el('div',{class:'donut-wrap'},donut,el('div',{class:'donut-center'},el('strong',{id:'donut-total'},value(data.total)),el('span',{},'consultados'))),
    el('div',{class:'state-legend'},Object.entries(data.states).map(([key,n])=>el('div',{class:'legend-row'},el('span',{class:'legend-dot '+(stateTones[key]??'dim'),'aria-hidden':true}),el('span',{},stateNames[key]??label(key)),el('strong',{},value(n)))))),
    note(available?`${data.complete} de ${data.total} análises completas e atuais. Cobertura não é um score de risco.`:'Sem evidências autorizadas para avaliar a cobertura.'));
  const ceiling=Math.max(2,Math.ceil(Math.max(1,...Object.values(data.severities))*1.25));
  const severity=el('div',{id:'severity-bars',class:'severity-bars',role:'img','aria-label':available?Object.entries(data.severities).map(([key,n])=>`${key}: ${n}`).join('; '):'Achados ainda não consultados'},
    Object.entries(data.severities).map(([name,count],index)=>{
      const track=el('div',{class:'severity-track'},el('strong',{class:'bar-count'},value(count)));
      if(count){const height=count/ceiling*96,bar=svg('svg',{viewBox:`0 0 54 ${height}`,height,width:54,'aria-hidden':true,class:'severity-bar-shape'});
        const color=severityColors[index]??severityColors.at(-1);
        bar.append(svg('rect',{x:0,y:0,width:54,height,rx:4,fill:color}),svg('rect',{x:0,y:height-4,width:54,height:4,fill:color}));track.append(bar);
      }else track.append(el('span',{class:'zero-marker','aria-hidden':true}));
      return el('div',{class:'severity-cell'},track,el('span',{class:'severity-name'},name));
    }));
  const posture=el('article',{class:'surface severity-panel'},panelHead('Gravidade dos achados',el('span',{class:'finding-total'},el('strong',{},value(data.findings)),el('span',{},'achados'))),
    el('div',{class:'severity-chart'},severity),el('p',{class:'severity-legend'},data.findings?`${data.findings} ${data.findings===1?'achado atual':'achados atuais'} nesta página, por gravidade.`:'Nenhum achado atual nesta página.'),
    note('Somente análises atuais. Zero achados não comprova segurança.'));

  const all=priorityEntries(s.records,data),entries=priorityEntries(s.records,data,s.priorityFilter);
  const urgent=entries.filter(e=>['Crítica','Alta'].includes(e.highest)||e.record.analysis?.effective_state==='failed');
  const others=entries.filter(e=>!urgent.includes(e)),limit=Math.max(0,3-urgent.length);
  const shown=s.expanded?entries:[...urgent,...others.slice(0,limit)];
  const priorityRow=entry=>{
    const row=entry.record,old=row.inventory?.metadata.freshness==='stale'||row.analysis?.freshness==='stale';
    const findings=entry.hasFindings&&row.analysis?row.analysis.findings.length:0;
    const description=findings?`${findings} ${findings===1?'achado atual':'achados atuais'}, análise ${label(row.analysis.effective_state).toLowerCase()}`:old?'Dados antigos, sem conclusão atual':entry.hasGaps?'Evidências incompletas ou não verificadas':'Análise completa nos controles suportados';
    const status=entry.highest??(old?'Coleta antiga':entry.hasGaps?'Não verificado':'Controles avaliados');
    const titles=entry.hasFindings?row.analysis.findings.map(f=>f.title).filter(Boolean):[];
    const reasons=titles.length?[...titles,...entry.reasons.filter(reason=>!reason.endsWith('de segurança'))]:entry.reasons;
    const collected=row.inventory?.metadata.completed_at;
    return el('article',{class:'priority-row '+(entry.hasFindings?'has-findings':old?'old':'gap')},
      el('div',{class:'device-symbol'},icon('devices')),
      el('div',{class:'device-identity'},el('h3',{title:row.endpoint_id},row.name??'Endpoint '+shortId(row.endpoint_id)),el('p',{},description)),
      el('div',{class:'device-reason'},el('span',{class:'reason-label'},entry.hasFindings?'Corrigir':entry.hasGaps?'Conferir a coleta':'Sem pendências'),el('p',{},reasons.join('; '))),
      el('div',{class:'device-status'},el('span',{class:entry.hasFindings?'severity-tag '+(entry.highest==='Crítica'?'critical-tag':''):'evidence-tag'},status),el('small',{title:date(collected)},collected?'Coleta: '+new Date(collected).toLocaleDateString('pt-BR',{day:'2-digit',month:'short'}):'Sem coleta disponível')),
      el('button',{type:'button',id:'attention-'+row.endpoint_id,class:'review-button','aria-label':'Revisar '+(row.name??row.endpoint_id),onclick:()=>selectDetail(row.endpoint_id,'devices')},'Revisar'));
  };
  const filters=[['all','Toda a página',all.length],['findings','Com achados',all.filter(e=>e.hasFindings).length],['gaps','Com lacunas',all.filter(e=>e.hasGaps).length]];
  const attention=el('section',{class:'surface attention-center',id:'attention'},
    el('div',{class:'attention-heading'},el('div',{},el('h2',{},'O que precisa da sua atenção'),el('p',{class:'section-description'},'Primeiro os computadores com achados, depois os que têm dados incompletos.')),
      el('button',{type:'button',class:'text-button',onclick:()=>nav('devices')},'Ver todos os dispositivos')),
    el('div',{class:'priority-toolbar'},el('div',{class:'priority-filters',role:'group','aria-label':'Filtrar dispositivos desta página'},filters.map(([key,title,n])=>el('button',{type:'button',id:'priority-'+key,class:'filter '+(s.priorityFilter===key?'active':''),'aria-pressed':String(s.priorityFilter===key),onclick:()=>{s.priorityFilter=key;s.expanded=false;render();}},title,el('span',{},value(n))))),el('span',{class:'priority-caption'},'Sem dados de disponibilidade online')),
    el('div',{class:'priority-list'},shown.length?shown.map(priorityRow):el('p',{class:'empty'},available?'Nenhum dispositivo corresponde a este filtro da página.':'Ainda não há dados autorizados para avaliar esta página.')),
    el('div',{class:'priority-footer'},el('span',{},`Mostrando ${shown.length} de ${entries.length} dispositivos desta página`),
      entries.length>shown.length||s.expanded?el('button',{type:'button',class:'text-button',id:'show-more','aria-expanded':String(s.expanded),onclick:()=>{s.expanded=!s.expanded;render();}},s.expanded?'Mostrar menos':`Mostrar mais ${entries.length-shown.length}`):null));
  const workerNames={pending:'Pendentes',unregistered:'Agentes não registrados',delayed:'Aguardando nova tentativa',active_leases:'Reservas ativas',completed_total:'Processamentos concluídos',partial_total:'Resultados parciais',not_analyzable_total:'Resultados não analisáveis',blocked_total:'Tarefas bloqueadas',exhausted_total:'Limite de tentativas atingido',total_attempts:'Tentativas realizadas',next_delay_seconds:'Próxima tentativa em segundos'};
  const worker=s.worker?el('details',{class:'worker-disclosure','data-disclosure':'worker'},el('summary',{id:'worker-details'},'Fluxo de processamento',el('span',{class:'neutral-count'},s.worker.metrics.pending,' pendentes, ',s.worker.metrics.delayed,' aguardando nova tentativa')),
    el('dl',{class:'facts'},Object.entries(workerNames).map(([key,title])=>el('div',{},el('dt',{},title),el('dd',{},s.worker.metrics[key]??'Não disponível'))))):null;
  return [metrics,el('section',{class:'analytics','aria-label':'Distribuições da página'},evidence,posture),recommendations(),attention,
    el('footer',{class:'page-footer'},worker??el('span',{},'Métricas do processamento ausentes ou não autorizadas'),el('span',{},'A hora da consulta não é a hora da coleta. CPU e RAM são só descritivos.')),
    s.records.some(r=>r.analysisHasMore)?el('p',{class:'history-note'},'Históricos podem ter outras páginas. A avaliação atual é consultada separadamente.'):null,
    el('div',{class:'overview-pager'},pager())];
}
// "Top recommendations", as in the Defender and Intune consoles: each Windows control
// that needs attention, with how many of the consulted computers it affects.
function recommendations() {
  const checked=s.records.filter(r=>r.analysis).map(r=>({r,controls:securityControls(r.analysis).controls}));
  const byControl=new Map();
  for(const {r,controls} of checked)for(const c of controls)if(c.tone==='alert'){
    const entry=byControl.get(c.id)??{control:c,devices:[]};entry.devices.push(r);byControl.set(c.id,entry);}
  const list=[...byControl.values()].sort((a,b)=>b.devices.length-a.devices.length||a.control.title.localeCompare(b.control.title));
  const total=checked.length;
  const row=({control,devices})=>{
    const names=devices.map(r=>r.name??'Endpoint '+shortId(r.endpoint_id));
    const share=svg('svg',{class:'impact',viewBox:'0 0 100 6',preserveAspectRatio:'none','aria-hidden':true});
    share.append(svg('rect',{class:'impact-track',x:0,y:0,width:100,height:6,rx:3}),svg('rect',{class:'impact-fill',x:0,y:0,width:Math.max(4,devices.length/total*100),height:6,rx:3}));
    return el('li',{class:'recommendation'},el('span',{class:'recommendation-icon','aria-hidden':true},icon(controlIcons[control.id])),
      el('div',{class:'recommendation-text'},el('strong',{},control.title),el('span',{},devices.length===1?`${control.status} em ${names[0]}`:`${control.status} em ${names.join(', ')}`)),
      el('div',{class:'recommendation-impact'},el('span',{},`${devices.length} de ${total} ${total===1?'computador':'computadores'}`),share),
      el('button',{type:'button',class:'review-button','aria-label':`Ver ${control.title} em ${names[0]}`,onclick:()=>selectDetail(devices[0].endpoint_id,'security')},'Ver'));
  };
  return el('section',{class:'surface recommendations-panel','aria-label':'Principais recomendações'},
    el('div',{class:'panel-heading'},el('div',{},el('h2',{},'Principais recomendações'),el('p',{class:'section-description'},'Controles do Windows que precisam de ajuste, ordenados pelo número de computadores afetados.')),
      el('span',{class:'scope-label'},`${list.length} ${list.length===1?'recomendação':'recomendações'}`)),
    list.length?el('ul',{class:'recommendation-list'},list.map(row)):el('p',{class:'empty'},total?'Nenhum controle em atenção nos computadores consultados.':'Ainda não há análises para recomendar ajustes.'));
}
function shortId(value) { return value?value.slice(0,8)+'…'+value.slice(-4):'não selecionado'; }
function svg(tag,attrs={}) {const node=document.createElementNS('http://www.w3.org/2000/svg',tag);for(const [key,value] of Object.entries(attrs))node.setAttribute(key,String(value));return node;}
function icon(name) {
  const paths={overview:'M4 4h7v7H4z M13 4h7v7h-7z M4 13h7v7H4z M13 13h7v7h-7z',devices:'M3 4h18v12H3z M8 20h8 M12 16v4',shield:'M12 3l8 3v6c0 5-8 9-8 9S4 17 4 12V6z M9 12l2 2 4-4',attention:'M12 3L2 21h20z M12 9v5 M12 17v1',coverage:'M4 5h16v14H4z M8 9h8 M8 13h5',arrow:'M5 12h14 M14 7l5 5-5 5',scope:'M8 3H3v5 M16 3h5v5 M3 16v5h5 M21 16v5h-5 M8 12h8',history:'M4 8a9 9 0 1 1-1 7 M4 3v5h5 M12 7v6l4 2',processing:'M4 7h16 M4 12h16 M4 17h16 M8 5v4 M16 10v4 M10 15v4',info:'M12 8v1 M12 12v5 M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0',refresh:'M20 7a9 9 0 0 0-15-1L3 8 M3 3v5h5 M4 17a9 9 0 0 0 15 1l2-2 M16 16h5v5',windows:'M3 5l8-1v7H3z M13 4l8-1v8h-8z M3 13h8v7l-8-1z M13 13h8v8l-8-1z',cpu:'M7 7h10v10H7z M10 10h4v4h-4z M9 3v4 M15 3v4 M9 17v4 M15 17v4 M3 9h4 M3 15h4 M17 9h4 M17 15h4',disk:'M4 6c0-2 16-2 16 0v12c0 2-16 2-16 0z M4 6c0 2 16 2 16 0 M4 12c0 2 16 2 16 0',network:'M12 3v6 M5 15v-3h14v3 M3 15h4v5H3z M10 9h4v4h-4z M17 15h4v5h-4z',ethernet:'M4 6h16v12H4z M8 18v-4 M11 18v-4 M13 18v-4 M16 18v-4 M9 6v3h6V6',wifi:'M2 9a15 15 0 0 1 20 0 M5 12.5a10 10 0 0 1 14 0 M8.5 16a5 5 0 0 1 7 0 M12 19.5v.5',bluetooth:'M7 7l10 10-5 4V3l5 4L7 17',firewall:'M3 5h18v14H3z M3 10h18 M3 14h18 M9 5v5 M15 10v4 M9 14v5',uac:'M12 3l8 3v6c0 5-8 9-8 9S4 17 4 12V6z M12 8v5 M12 16v.5',lock:'M6 11h12v10H6z M8 11V7a4 4 0 0 1 8 0v4 M12 15v2',user:'M16 7a4 4 0 1 1-8 0 4 4 0 0 1 8 0 M4 21v-2a8 8 0 0 1 16 0v2',share:'M3 6h7l2 2h9v11H3z M12 12v4 M10 14h4',virus:'M12 7a5 5 0 1 1 0 10 5 5 0 0 1 0-10 M12 2v5 M12 17v5 M2 12h5 M17 12h5 M5 5l3.5 3.5 M15.5 15.5L19 19 M19 5l-3.5 3.5 M8.5 15.5L5 19',users:'M13 7a3.5 3.5 0 1 1-7 0 3.5 3.5 0 0 1 7 0 M2 20v-1a7 7 0 0 1 14 0v1 M16 4a3.5 3.5 0 0 1 0 7 M18 13a7 7 0 0 1 4 6v1'};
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
function networkView() {
  const meta=s.network?.metadata,items=s.network?.items??[];
  if(!meta)return [card('Rede do cliente',el('p',{class:'notice'},'Nenhuma varredura de rede recebida, ou sem permissão de inventário. Rode o auditor de rede com o envio ao servidor ligado.'))];
  const shown=filterNetworkDevices(items,s.netFilter),open=s.netDevice?items.find(d=>networkKey(d)===s.netDevice):null;
  const rows=shown.map(d=>el('tr',{class:s.netDevice===networkKey(d)?'selected':''},el('td',{},el('strong',{class:'mono'},d.ip),el('small',{},roleNames[d.role]??d.role),deviceFindingSummary(d)?el('small',{},badge(deviceFindingSummary(d).worst),' ',deviceFindingSummary(d).text):null,el('button',{type:'button',class:'ghost-button small-button','data-network-device':networkKey(d),onclick:()=>openNetworkDevice(networkKey(d))},'Detalhes')),el('td',{},d.hostname??'Sem nome'),el('td',{class:'mono'},d.mac??'—'),el('td',{},d.vendor??'—'),
    el('td',{title:d.basis?.length?`Por quê: ${d.basis.join('; ')}`:null},...identificationLines(d).map((line,i)=>i?el('small',{},line):line)),el('td',{},...(d.open_ports.length?serviceLines(d).map(line=>el('small',{class:'service-line'},line)):['Nenhuma da lista'])),el('td',{},d.discovered_by.join(', ')||'—'),el('td',{},badge(d.presence??(d.active?'online':'no_response')),el('small',{},d.last_seen_at?`Visto por último: ${date(d.last_seen_at)}`:'Nunca respondeu'),d.first_seen_at?el('small',{},`Primeira vez: ${date(d.first_seen_at)}`):null)));
  return [el('section',{class:'scope-strip','aria-label':'Resumo da varredura de rede'},
    el('div',{},el('strong',{id:'network-devices'},meta.device_count),el('span',{},'Dispositivos encontrados')),
    el('div',{},el('strong',{id:'network-active'},meta.presence_counts?.online??meta.active_count),el('span',{},'Online agora')),
    el('div',{},el('strong',{id:'network-offline'},(meta.presence_counts?.offline??0)+(meta.presence_counts?.no_response??0)),el('span',{},'Offline ou sem resposta')),
    el('div',{},el('strong',{class:'mono compact'},meta.scope),el('span',{},'Rede varrida')),
    el('div',{},el('strong',{class:'compact'},date(meta.completed_at)),el('span',{},'Varredura concluída')),
    el('div',{},el('strong',{class:'compact'},badge(meta.freshness)),el('span',{},'Frescor da varredura'))),
    el('p',{class:'muted view-note'},`Observações do auditor de rede (IP, MAC, fabricante, nome e portas abertas). Gateway: ${meta.gateway??'não identificado'} · computador do auditor: ${meta.local_ipv4??'não identificado'} · recebida em ${date(meta.received_at)}. Tipo e sistema são palpites; um aparelho só no cache ARP pode estar desligado. Offline: respondeu nos últimos ${meta.history?.days??30} dias e não agora.${meta.history?.source==='assets'?` Histórico de ${meta.history.assets_known} ${meta.history.assets_known===1?'aparelho':'aparelhos'} desde a primeira varredura.`:''}`),
    open?[el('div',{class:'drawer-backdrop','aria-hidden':true,onclick:closeNetworkDevice}),networkDetail(open,meta)]:null,
    networkFindingsCard(meta),
    card('Dispositivos na rede',[networkFilters(items),shown.length<items.length?el('p',{class:'muted',id:'network-filtered'},`Mostrando ${shown.length} de ${items.length} aparelhos desta página.`):null,shown.length?table(['Endereço','Nome','MAC','Fabricante','Tipo provável','Portas abertas','Descoberto por','Situação'],rows):el('p',{class:'muted'},items.length?'Nenhum aparelho com estes filtros.':'A varredura não encontrou dispositivos.')]),
    el('div',{class:'pager'},button('Início da lista',()=>{s.networkCursor=null;restart();},s.busy||!s.networkCursor),button('Mais dispositivos',()=>{s.networkCursor=s.network.page.next_cursor;restart();},!s.network?.page.next_cursor||s.busy)),
    meta.history?.source==='assets'?card('Mudanças na rede',(meta.events??[]).length?el('ol',{class:'event-list',id:'network-events'},meta.events.map(e=>el('li',{},el('span',{},networkEventText(e)),el('small',{},date(e.occurred_at))))):el('p',{class:'muted'},'Nenhuma mudança registrada desde a primeira varredura desta rede.')):null];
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
