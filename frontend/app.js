import {label,date,fieldLabel,observationValue,contactLine,contactSummary,currentAnalysis,overviewMetrics,priorityEntries,filterRecords,severityOrder,historyPage,APIError,readJSON,pagePath,Poller,recoverPagination,captureInteraction,restoreInteraction,claimTab,tabPeer} from './core.js';

const root=document.getElementById('app');
const s={session:null,clients:[],total:null,client:null,view:'overview',cursor:null,back:[],records:[],page:null,worker:null,detail:null,currentDetail:null,inventory:null,analyses:null,inventoryCursor:null,analysisCursor:null,network:null,networkCursor:null,query:'',filter:'',priorityFilter:'all',historyState:'',historyAfter:'',expanded:false,scopeOpen:false,last:null,error:null,busy:true};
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
async function refresh(signal) {
  return recoverPagination(refreshOnce,()=>{
    if(!s.cursor&&!s.inventoryCursor&&!s.analysisCursor&&!s.networkCursor)return false;
    s.cursor=null;s.back=[];s.inventoryCursor=null;s.analysisCursor=null;s.networkCursor=null;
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
    inventory=await optional(pagePath(`${detailsBase()}/inventory`,s.inventoryCursor,20),'inventory:read',signal);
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
  else {s.client=value;s.cursor=null;s.back=[];s.detail=null;s.inventoryCursor=null;s.analysisCursor=null;s.networkCursor=null;s.priorityFilter='all';s.expanded=false;s.scopeOpen=false;restart({clear:true});}
  document.getElementById('scope-toggle')?.focus();
}
function selectDetail(value,view=s.view) { s.detail=value;s.view=view;s.inventoryCursor=null;s.analysisCursor=null;s.inventory=null;s.analyses=null;s.currentDetail=null;restart(); }
function nav(view) { s.view=view; render(); }
const card=(title,body)=>el('section',{class:'card'},el('h2',{},title),body);
function table(headers,rows) { for(const row of rows)for(const [index,cell] of [...row.children].entries())cell.dataset.label=headers[index]??''; return el('div',{class:'table-scroll'},el('table',{},el('thead',{},el('tr',{},headers.map(h=>el('th',{scope:'col'},h)))),el('tbody',{},rows))); }
function timestamps(meta,analysis) {
  return el('dl',{class:'facts'},...[
    ['Última coleta',meta?.completed_at],['Último recebimento',meta?.received_at],['Última projeção',meta?.projected_at],['Última análise',analysis?.analyzed_at]
  ].map(([title,value])=>el('div',{},el('dt',{},title),el('dd',{},date(value)))));
}
const stateNames={completed:'Completa e atual',partial:'Parcial',not_analyzable:'Não analisável',failed:'Falha de processamento',unknown:'Não verificada'};
const stateTones={completed:'blue',partial:'amber',not_analyzable:'slate',failed:'red',unknown:'dim'};
const chartColors={blue:'#79cdb7',amber:'#d8b077',slate:'#8799b2',red:'#e68d94',dim:'#394963'};
const clientName=()=>s.client?'Cliente '+shortId(s.client):'Nenhum cliente autorizado';
function overview() {
  const data=overviewMetrics(s.records),available=!!s.page,value=n=>available?n:'—';
  const panelHead=(overline,title,extra)=>el('div',{class:'panel-heading'},el('div',{},el('p',{class:'section-overline'},overline),el('h2',{},title)),extra);
  const note=text=>el('div',{class:'panel-footnote'},el('span',{class:'info-icon','aria-hidden':true},'i'),el('span',{},text));
  const metric=(title,scope,id,number,description,hint)=>el('article',{class:'metric'},el('p',{},title,el('span',{class:'metric-scope'},scope)),el('strong',{class:'metric-value',id},number),el('span',{class:'metric-description'},description),el('small',{},hint));
  const metrics=el('section',{class:'metric-strip','aria-label':'Resumo do escopo'},
    metric('Endpoints no escopo','CLIENTE','metric-endpoints',s.page?.metadata.total??'—','Registrados para o cliente selecionado',`${s.total??'—'} acessíveis ao operador em todos os clientes`),
    metric('Exigem atenção','PÁGINA','metric-attention',value(data.attention.length),'Achados ou lacunas nas evidências','Ausência de dados não recebe risco artificial'),
    metric('Achados atuais','PÁGINA','metric-findings',value(data.findings),'Fundamentados em evidências atuais','Inclui achados válidos de análises parciais'),
    metric('Cobertura das análises','PÁGINA','metric-coverage',available?[data.complete,el('span',{class:'denominator'},' / ',data.total)]:'—','Completas e atuais nos controles suportados',available?`${data.unverified} sem conclusão completa e atual`:'Aguardando evidências autorizadas'));
  const tags=Object.entries(data.severities).filter(([,count])=>count).map(([name,count])=>el('span',{class:'severity-tag '+(name==='Crítica'?'critical-tag':'' )},name,' ',count));
  if(tags.length){const amount=metrics.children[2].querySelector('.metric-value'),line=el('div',{class:'metric-number-line'});amount.replaceWith(line);line.append(amount,...tags);}

  const donut=svg('svg',{id:'state-donut',viewBox:'0 0 220 220',role:'img','aria-label':available?Object.entries(data.states).map(([key,n])=>`${stateNames[key]??label(key)}: ${n}`).join('; '):'Análises ainda não consultadas'});
  const radius=78,circumference=2*Math.PI*radius;
  donut.append(svg('circle',{cx:110,cy:110,r:radius,fill:'none',stroke:'#23324a','stroke-width':17}));
  let offset=0;
  for(const [key,count] of Object.entries(data.states)) {
    if(!count)continue;const length=count/data.total*circumference,dash=Math.max(0,length-5);
    donut.append(svg('circle',{cx:110,cy:110,r:radius,fill:'none',stroke:chartColors[stateTones[key]??'dim'],'stroke-width':17,'stroke-dasharray':`${dash} ${circumference-dash}`,'stroke-dashoffset':-offset,'stroke-linecap':'round',transform:'rotate(-90 110 110)'}));offset+=length;
  }
  const evidence=el('article',{class:'surface evidence-panel'},panelHead('QUALIDADE DA EVIDÊNCIA','Estado das análises',el('span',{class:'scope-label'},'PÁGINA ATUAL')),
    el('div',{class:'evidence-body'},el('div',{class:'donut-wrap'},donut,el('div',{class:'donut-center'},el('strong',{id:'donut-total'},value(data.total)),el('span',{},'endpoints',el('br'),'consultados'))),
    el('div',{class:'state-legend'},Object.entries(data.states).map(([key,n])=>el('div',{class:'legend-row'},el('span',{class:'legend-dot '+(stateTones[key]??'dim'),'aria-hidden':true}),el('span',{},stateNames[key]??label(key)),el('strong',{},value(n)))))),
    note(available?`${data.complete} de ${data.total} análises completas e atuais. Cobertura não é um score de risco.`:'Sem evidências autorizadas para avaliar a cobertura.'));
  const ceiling=Math.max(2,Math.ceil(Math.max(1,...Object.values(data.severities))*1.25));
  const severity=el('div',{id:'severity-bars',class:'severity-bars',role:'img','aria-label':available?Object.entries(data.severities).map(([key,n])=>`${key}: ${n}`).join('; '):'Achados ainda não consultados'},
    Object.entries(data.severities).map(([name,count],index)=>{
      const track=el('div',{class:'severity-track'},el('strong',{class:'bar-count'},value(count)));
      if(count){const height=count/ceiling*96,bar=svg('svg',{viewBox:`0 0 54 ${height}`,height,width:54,'aria-hidden':true,class:'severity-bar-shape'});
        const color=chartColors[['red','amber','amber','blue','slate'][index]??'slate'];
        bar.append(svg('rect',{x:0,y:0,width:54,height,rx:6,fill:color}),svg('rect',{x:0,y:height-4,width:54,height:4,fill:color}));track.append(bar);
      }else track.append(el('span',{class:'zero-marker','aria-hidden':true}));
      return el('div',{class:'severity-cell'},track,el('span',{class:'severity-name'},name));
    }));
  const posture=el('article',{class:'surface severity-panel'},panelHead('POSTURA DE SEGURANÇA','Severidade dos achados',el('span',{class:'finding-total'},el('strong',{},value(data.findings)),el('span',{},'achados'))),
    el('div',{class:'severity-chart'},severity),el('div',{class:'severity-legend'},el('span',{class:'legend-dot amber','aria-hidden':true}),el('span',{},data.findings?`${data.findings} achados atuais fundamentados nesta página`:'Nenhum achado atual disponível nesta página')),
    note('Somente análises atuais. Zero achados não comprova segurança.'));

  const all=priorityEntries(s.records,data),entries=priorityEntries(s.records,data,s.priorityFilter);
  const urgent=entries.filter(e=>['Crítica','Alta'].includes(e.highest)||e.record.analysis?.effective_state==='failed');
  const others=entries.filter(e=>!urgent.includes(e)),limit=Math.max(0,3-urgent.length);
  const shown=s.expanded?entries:[...urgent,...others.slice(0,limit)];
  const priorityRow=entry=>{
    const row=entry.record,old=row.inventory?.metadata.freshness==='stale'||row.analysis?.freshness==='stale';
    const findings=entry.hasFindings&&row.analysis?row.analysis.findings.length:0;
    const description=findings?`${findings} ${findings===1?'achado atual':'achados atuais'} · ${label(row.analysis.effective_state)}`:old?'Dados antigos · sem conclusão atual':entry.hasGaps?'Evidências incompletas ou não verificadas':'Análise completa nos controles suportados';
    const status=entry.highest??(old?'Coleta antiga':entry.hasGaps?'Não verificado':'Controles avaliados');
    const titles=entry.hasFindings?row.analysis.findings.map(f=>f.title).filter(Boolean):[];
    const reasons=titles.length?[...titles,...entry.reasons.filter(reason=>!reason.endsWith('de segurança'))]:entry.reasons;
    const collected=row.inventory?.metadata.completed_at;
    return el('article',{class:'priority-row '+(entry.hasFindings?'has-findings':old?'old':'gap')},
      el('div',{class:'device-symbol'},icon('devices')),
      el('div',{class:'device-identity'},el('h3',{title:row.endpoint_id},row.name??'Endpoint '+shortId(row.endpoint_id)),el('p',{},description)),
      el('div',{class:'device-reason'},el('span',{class:'reason-label'},entry.hasFindings?'REVISAR CONFIGURAÇÃO':entry.hasGaps?'REVISAR EVIDÊNCIAS':'CONTROLES SUPORTADOS'),el('p',{},reasons.join(' · '))),
      el('div',{class:'device-status'},el('span',{class:entry.hasFindings?'severity-tag '+(entry.highest==='Crítica'?'critical-tag':''):'evidence-tag'},status),el('small',{title:date(collected)},collected?'Coleta: '+new Date(collected).toLocaleDateString('pt-BR',{day:'2-digit',month:'short'}):'Sem coleta disponível')),
      el('button',{type:'button',id:'attention-'+row.endpoint_id,class:'review-button','aria-label':'Revisar '+(row.name??row.endpoint_id),onclick:()=>selectDetail(row.endpoint_id,'devices')},'Revisar ↗'));
  };
  const filters=[['all','Toda a página',all.length],['findings','Com achados',all.filter(e=>e.hasFindings).length],['gaps','Com lacunas',all.filter(e=>e.hasGaps).length]];
  const attention=el('section',{class:'surface attention-center',id:'attention'},
    el('div',{class:'attention-heading'},el('div',{},el('p',{class:'section-overline'},'CENTRAL DE PRIORIZAÇÃO'),el('h2',{},'O que precisa da sua atenção'),el('p',{class:'section-description'},'Achados primeiro. Lacunas de evidência com contexto, sem presumir segurança.')),
      el('button',{type:'button',class:'text-button',onclick:()=>nav('devices')},'Explorar dispositivos ',el('span',{},'↗'))),
    el('div',{class:'priority-toolbar'},el('div',{class:'priority-filters',role:'group','aria-label':'Filtrar dispositivos desta página'},filters.map(([key,title,n])=>el('button',{type:'button',id:'priority-'+key,class:'filter '+(s.priorityFilter===key?'active':''),'aria-pressed':String(s.priorityFilter===key),onclick:()=>{s.priorityFilter=key;s.expanded=false;render();}},title,el('span',{},value(n))))),el('span',{class:'priority-caption'},'Sem dados de disponibilidade online')),
    el('div',{class:'priority-list'},shown.length?shown.map(priorityRow):el('p',{class:'empty'},available?'Nenhum dispositivo corresponde a este filtro da página.':'Ainda não há dados autorizados para avaliar esta página.')),
    el('div',{class:'priority-footer'},el('span',{},`${shown.length} de ${entries.length} dispositivos deste filtro · somente a página consultada`),
      entries.length>shown.length||s.expanded?el('button',{type:'button',class:'text-button',id:'show-more','aria-expanded':String(s.expanded),onclick:()=>{s.expanded=!s.expanded;render();}},s.expanded?'Recolher dispositivos ↑':`Ver mais ${entries.length-shown.length} dispositivos ↓`):null));
  const workerNames={pending:'Pendentes',unregistered:'Agentes não registrados',delayed:'Aguardando nova tentativa',active_leases:'Reservas ativas',completed_total:'Processamentos concluídos',partial_total:'Resultados parciais',not_analyzable_total:'Resultados não analisáveis',blocked_total:'Tarefas bloqueadas',exhausted_total:'Limite de tentativas atingido',total_attempts:'Tentativas realizadas',next_delay_seconds:'Próxima tentativa em segundos'};
  const worker=s.worker?el('details',{class:'worker-disclosure','data-disclosure':'worker'},el('summary',{id:'worker-details'},'Fluxo de processamento',el('span',{class:'neutral-count'},s.worker.metrics.pending,' pendentes · ',s.worker.metrics.delayed,' aguardando nova tentativa')),
    el('dl',{class:'facts'},Object.entries(workerNames).map(([key,title])=>el('div',{},el('dt',{},title),el('dd',{},s.worker.metrics[key]??'Não disponível'))))):null;
  return [metrics,el('section',{class:'analytics','aria-label':'Distribuições da página'},evidence,posture),attention,
    el('footer',{class:'page-footer'},worker??el('span',{},'Métricas do processamento ausentes ou não autorizadas'),el('span',{},'Consulta recente ≠ coleta recente · CPU e RAM são descritivos')),
    s.records.some(r=>r.analysisHasMore)?el('p',{class:'history-note'},'Históricos podem ter outras páginas. A avaliação atual é consultada separadamente.'):null,
    el('div',{class:'overview-pager'},pager())];
}
function shortId(value) { return value?value.slice(0,8)+'…'+value.slice(-4):'não selecionado'; }
function svg(tag,attrs={}) {const node=document.createElementNS('http://www.w3.org/2000/svg',tag);for(const [key,value] of Object.entries(attrs))node.setAttribute(key,String(value));return node;}
function icon(name) {
  const paths={devices:'M3 4h18v12H3z M8 20h8 M12 16v4',shield:'M12 3l8 3v6c0 5-8 9-8 9S4 17 4 12V6z M9 12l2 2 4-4',attention:'M12 3L2 21h20z M12 9v5 M12 17v1',coverage:'M4 5h16v14H4z M8 9h8 M8 13h5',arrow:'M5 12h14 M14 7l5 5-5 5',scope:'M8 3H3v5 M16 3h5v5 M3 16v5h5 M21 16v5h-5 M8 12h8',history:'M4 8a9 9 0 1 1-1 7 M4 3v5h5 M12 7v6l4 2',processing:'M4 7h16 M4 12h16 M4 17h16 M8 5v4 M16 10v4 M10 15v4',info:'M12 8v1 M12 12v5 M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0',refresh:'M20 7a9 9 0 0 0-15-1L3 8 M3 3v5h5 M4 17a9 9 0 0 0 15 1l2-2 M16 16h5v5'};
  const node=svg('svg',{viewBox:'0 0 24 24',width:20,height:20,'aria-hidden':'true',focusable:'false',class:'ov-icon'});
  node.append(svg('path',{d:paths[name]??paths.scope}));return node;
}
function overviewRefresh() {return el('button',{type:'button',id:'refresh',class:'refresh-button',onclick:()=>restart(),disabled:s.busy,'aria-label':'Atualizar'},icon('refresh'),el('span',{},'Atualizar'));}
function overviewTopbar() {
  const shield=svg('svg',{class:'brand-symbol',viewBox:'0 0 40 44','aria-hidden':true});
  shield.append(svg('path',{d:'M20 2 37 9v14c0 10-17 19-17 19S3 33 3 23V9Z'}),svg('path',{d:'M12 12h11c7 0 8 8 2 10 8 2 5 11-2 11H12Zm5 5v4h6c3 0 3-4 0-4Zm0 9v3h6c3 0 3-3 0-3Z'}));
  const account=svg('svg',{viewBox:'0 0 24 24','aria-hidden':true});account.append(svg('path',{d:'M16 7a4 4 0 1 1-8 0 4 4 0 0 1 8 0ZM4 21v-2a8 8 0 0 1 16 0v2'}));
  return el('header',{class:'topbar'},el('div',{class:'topbar-inner'},
    el('a',{class:'brand',href:'/',onclick:e=>{e.preventDefault();nav('overview');},'aria-label':'Berga Sentinel, visão geral'},shield,el('span',{},el('strong',{},'BERGA ',el('span',{},'SENTINEL')),el('small',{},'SECURITY INTELLIGENCE'))),
    el('nav',{'aria-label':'Navegação principal'},Object.entries(views).filter(([id])=>id!=='session').map(([id,name])=>el('button',{type:'button',id:'nav-'+id,class:'nav-item '+(s.view===id?'active':''),'aria-current':s.view===id?'page':null,onclick:()=>nav(id)},name))),
    el('div',{class:'account-controls'},matchMedia('(max-width:600px)').matches?overviewRefresh():null,
      el('button',{type:'button',class:'scope-button',id:'scope-toggle','aria-label':'Selecionar cliente autorizado','aria-expanded':String(s.scopeOpen),'aria-controls':'scope-menu',title:clientName(),onclick:()=>{s.scopeOpen=!s.scopeOpen;render();if(s.scopeOpen)document.getElementById('client')?.focus();}},icon('scope'),el('span',{},clientName()),el('span',{class:'chevron','aria-hidden':true},'⌄')),
      el('div',{class:'scope-menu',id:'scope-menu',hidden:!s.scopeOpen},el('label',{for:'client'},'Cliente autorizado'),el('select',{id:'client',onchange:e=>selectClient(e.target.value),'aria-label':'Cliente autorizado'},s.clients.map(c=>el('option',{value:c.client_id,selected:c.client_id===s.client},c.client_id))),el('p',{},'Somente clientes com permissões concedidas ao operador.')),
      el('button',{type:'button',class:'account-button',id:'nav-session','aria-label':'Clientes e sessão',title:'Clientes e sessão',onclick:()=>nav('session')},account))));
}
function overviewHeader() {
  return [el('section',{class:'page-heading'},el('div',{},el('p',{class:'eyebrow'},'OPERAÇÕES / VISÃO GERAL'),el('h1',{},'Visão geral',el('span',{},' do ambiente.')),el('p',{class:'page-description'},'Postura de segurança e qualidade dos dados do cliente selecionado.')),
      matchMedia('(max-width:600px)').matches?null:el('div',{class:'heading-actions'},overviewRefresh())),
    el('div',{class:'context-line'},el('div',{},el('span',{class:'context-name',title:s.client??''},clientName()),el('span',{class:'context-divider'}),el('span',{},s.page?`Página ${s.back.length+1} · ${s.records.length} de ${s.page.metadata.total} endpoints`:'Escopo aguardando consulta')),
      el('div',{class:'reference'},el('time',{datetime:s.last?.toISOString(),title:'Última consulta bem-sucedida; não é a data de coleta','aria-live':'polite'},s.busy?'Consultando…':s.last?'Consulta · '+s.last.toLocaleTimeString('pt-BR',{hour:'2-digit',minute:'2-digit'}):'Nenhuma consulta'),
        el('button',{type:'button',class:'auto-toggle','aria-label':'Configurar atualização automática',onclick:()=>nav('session')},`Automática · ${poller.interval/1000}s`)))];
}
function pager() {
  return el('div',{class:'pager'},button('Anterior',()=>{s.cursor=s.back.pop()??null;s.detail=null;restart({clear:true});},!s.back.length||s.busy),
    el('span',{class:'muted'},`${s.page?.page.returned??0} registros nesta página`),button('Próxima página',()=>{s.back.push(s.cursor);s.cursor=s.page.page.next_cursor;s.detail=null;restart({clear:true});},!s.page?.page.next_cursor||s.busy),
    button('Primeira página',()=>{s.cursor=null;s.back=[];s.detail=null;restart({clear:true});},s.busy));
}
function devices() {
  const rows=filterRecords(s.records,s.query,s.filter).map(r=>el('tr',{},
    el('td',{},button(r.name??r.endpoint_id,()=>selectDetail(r.endpoint_id)),el('small',{class:'mono'},r.endpoint_id),el('small',{class:'contact-line'},contactLine(r))),
    el('td',{},r.client_id),el('td',{},badge(r.analysis?.effective_state??'unknown'),el('small',{},`Inventário: ${label(r.inventory?.metadata.collection_state)}`)),
    el('td',{},badge(r.inventory?.metadata.freshness??'unknown')),el('td',{},date(r.inventory?.metadata.completed_at)),el('td',{},date(r.inventory?.metadata.received_at)),el('td',{},date(r.inventory?.metadata.projected_at)),el('td',{},date(r.analysis?.analyzed_at))));
  return [el('section',{class:'scope-strip','aria-label':'Escopo de dispositivos'},
    el('div',{},el('strong',{},s.page?.metadata.total??'—'),el('span',{},'Endpoints registrados · cliente')),
    el('div',{},el('strong',{},s.records.length),el('span',{},'Consultados · página')),
    el('div',{},el('strong',{id:'contact-on-schedule'},contactSummary(s.page?.metadata)?`${contactSummary(s.page.metadata).onSchedule} / ${contactSummary(s.page.metadata).enabled}`:'—'),el('span',{},'Em dia · cliente')),
    el('div',{},el('strong',{id:'contact-late'},contactSummary(s.page?.metadata)?.late??'—'),el('span',{},'Atrasados ou sem contato · cliente')),
    el('div',{},el('strong',{},overviewMetrics(s.records).attention.length),el('span',{},'Exigem revisão · página'))),
    el('div',{class:'toolbar'},el('label',{},'Busca na página',el('input',{id:'search',type:'search',value:s.query,placeholder:'Nome ou identificador',oninput:e=>{s.query=e.target.value;render();}})),
    el('label',{},'Estado na página',el('select',{id:'status',onchange:e=>{s.filter=e.target.value;render();}},...['','completed','partial','not_analyzable','failed','unknown'].map(value=>el('option',{value,selected:s.filter===value},value?label(value):'Todos'))))),
    card('Endpoints autorizados',rows.length?table(['Dispositivo','Cliente','Análise','Frescor','Coleta','Recebimento','Projeção','Análise realizada'],rows):el('p',{class:'muted'},'Nenhum endpoint disponível nesta página ou filtro.')),pager(),s.detail?inventoryDetail():null];
}
function networkView() {
  const meta=s.network?.metadata,items=s.network?.items??[];
  if(!meta)return [card('Rede do cliente',el('p',{class:'notice'},'Nenhuma varredura de rede recebida, ou sem permissão de inventário. Rode o auditor de rede com o envio ao servidor ligado.'))];
  const rows=items.map(d=>el('tr',{},el('td',{},el('strong',{class:'mono'},d.ip),el('small',{},roleNames[d.role]??d.role)),el('td',{},d.hostname??'Sem nome'),el('td',{class:'mono'},d.mac??'—'),el('td',{},d.vendor??'—'),
    el('td',{},d.device_type??d.os_hint??'—'),el('td',{},d.open_ports.length?d.open_ports.join(', '):'Nenhuma da lista'),el('td',{},d.discovered_by.join(', ')||'—'),el('td',{},badge(d.presence??(d.active?'online':'no_response')),el('small',{},d.last_seen_at?`Visto por último: ${date(d.last_seen_at)}`:'Nunca respondeu'))));
  return [el('section',{class:'scope-strip','aria-label':'Resumo da varredura de rede'},
    el('div',{},el('strong',{id:'network-devices'},meta.device_count),el('span',{},'Dispositivos encontrados')),
    el('div',{},el('strong',{id:'network-active'},meta.presence_counts?.online??meta.active_count),el('span',{},'Online agora')),
    el('div',{},el('strong',{id:'network-offline'},(meta.presence_counts?.offline??0)+(meta.presence_counts?.no_response??0)),el('span',{},'Offline ou sem resposta')),
    el('div',{},el('strong',{class:'mono'},meta.scope),el('span',{},'Rede varrida')),
    el('div',{},el('strong',{},date(meta.completed_at)),el('span',{},'Varredura concluída')),
    el('div',{},badge(meta.freshness),el('span',{},'Frescor'))),
    el('p',{class:'muted'},`Observações do auditor de rede (IP, MAC, fabricante, nome e portas abertas). Gateway: ${meta.gateway??'não identificado'} · computador do auditor: ${meta.local_ipv4??'não identificado'} · recebida em ${date(meta.received_at)}. Tipo e sistema são palpites; um aparelho só no cache ARP pode estar desligado. Offline: respondeu numa varredura dos últimos ${meta.history?.days??30} dias desta rede e não agora.`),
    card('Dispositivos na rede',rows.length?table(['Endereço','Nome','MAC','Fabricante','Tipo provável','Portas abertas','Descoberto por','Situação'],rows):el('p',{class:'muted'},'A varredura não encontrou dispositivos.')),
    el('div',{class:'pager'},button('Início da lista',()=>{s.networkCursor=null;restart();},s.busy||!s.networkCursor),button('Mais dispositivos',()=>{s.networkCursor=s.network.page.next_cursor;restart();},!s.network?.page.next_cursor||s.busy))];
}
const roleNames={gateway:'Gateway',auditor:'Computador do auditor',host:'Dispositivo'};
function inventoryDetail() {
  const meta=s.inventory?.metadata;
  return card('Inventário do endpoint',el('div',{},el('p',{class:'mono'},s.detail),meta?el('div',{},badge(meta.collection_state),' ',badge(meta.freshness),timestamps(meta,s.currentDetail),
    el('p',{class:'muted'},`Snapshot ${meta.snapshot_id} · ${meta.is_latest_received_snapshot?'último snapshot recebido':'há um recebimento posterior'}`),
    table(['Observação','Valor','Coleta','Procedência','Observado em','Frescor'],s.inventory.items.map(o=>el('tr',{},el('td',{},fieldLabel(o.field),el('small',{class:'mono field-path'},o.field)),el('td',{},observationValue(o)),el('td',{},badge(o.status)),el('td',{},o.source),el('td',{},date(o.observed_at)),el('td',{},badge(o.freshness)))))):el('p',{class:'notice'},'Inventário ausente ou não autorizado. Não representa configuração segura.'),
    button('Mais observações',()=>{s.inventoryCursor=s.inventory.page.next_cursor;restart();},!s.inventory?.page.next_cursor||s.busy),button('Início do inventário',()=>{s.inventoryCursor=null;restart();},s.busy),button('Ver segurança',()=>selectDetail(s.detail,'security'))));
}
function security(history=false) {
  const chooser=el('label',{},'Endpoint da página',el('select',{id:'endpoint',onchange:e=>selectDetail(e.target.value||null,s.view)},el('option',{value:''},'Selecione um endpoint'),s.records.map(r=>el('option',{value:r.endpoint_id,selected:s.detail===r.endpoint_id},r.name??r.endpoint_id))));
  const analyses=history?historyPage(s.analyses?.items??[],s.historyState,s.historyAfter):s.currentDetail?[s.currentDetail]:[];
  const filters=history?el('div',{class:'toolbar'},el('label',{},'Estado persistido nesta página',el('select',{id:'history-state',onchange:e=>{s.historyState=e.target.value;render();}},['','completed','partial','failed','not_analyzable'].map(value=>el('option',{value,selected:s.historyState===value},value?label(value):'Todos')))),el('label',{},'Analisado desde · UTC',el('input',{id:'history-after',type:'date',value:s.historyAfter,onchange:e=>{s.historyAfter=e.target.value;render();}}))):null;
  return [chooser,filters,el('p',{class:'muted'},history?'Linha do tempo desta página, por data registrada da análise. Paginação por identificadores; filtros locais não cobrem todo o histórico. Não é uma tendência estimada.':'Achados e avaliações do Core. Resultados parciais, antigos ou não analisáveis não comprovam segurança.'),
    !s.detail?(history?card('Selecione um dispositivo',el('p',{class:'muted'},'Abra um endpoint para consultar análises autorizadas.')):securityPriorities()):!analyses.length?card('Sem análise disponível',el('p',{class:'notice'},'Não há resultado nesta página, ou a consulta não é autorizada. Ausência de evidência não é ausência de risco.')):analyses.map(a=>{const section=card(history?'Análise persistida':'Postura Windows',el('div',{},
      el('div',{class:'toolbar'},badge(a.effective_state),badge(a.freshness),badge(a.currentness)),el('p',{class:'mono'},`Análise ${a.analysis_id} · snapshot ${a.snapshot_id}`),
      el('p',{},`Estado persistido: ${label(a.state)} · regras: ${a.rules_version} · mecanismo: ${a.engine_version}`),timestamps(a,a),
      a.error_code?el('p',{class:'notice'},`Erro: ${a.error_code}`):null,
      ...a.findings.map(f=>el('article',{class:'finding '+(f.severity==='Crítica'?'severity-critical':f.severity==='Alta'?'severity-high':'')},el('div',{class:'toolbar'},badge(f.severity),el('strong',{},f.title)),el('p',{},`${f.rule_id} · ${f.evaluation_state}`),el('p',{},f.justification),el('p',{},f.risk_justification),el('p',{},f.recommendation),el('pre',{},JSON.stringify(f.evidence,null,2)))),
      !a.findings.length?el('p',{class:'notice'},a.effective_state==='completed'?'Nenhum achado nas regras avaliadas deste snapshot. A conclusão se limita aos controles suportados.':'Sem achados publicáveis; a análise não permite uma conclusão segura.'):null,
      el('details',{},el('summary',{},'Avaliações, status de coleta e procedência'),el('pre',{},JSON.stringify(a.evaluations,null,2)))));
      if(history){section.classList.add('timeline-entry');section.querySelector('h2').append(el('time',{class:'timeline-date',datetime:a.analyzed_at},date(a.analyzed_at)));}return section;}),
    s.detail&&history?el('div',{class:'pager'},button('Início do histórico',()=>{s.analysisCursor=null;restart();},s.busy),button('Mais análises',()=>{s.analysisCursor=s.analyses.page.next_cursor;restart();},!s.analyses?.page.next_cursor||s.busy)):null];
}
function securityPriorities() {
  const items=s.records.flatMap(row=>row.analysis?.currentness==='current'&&row.analysis?.freshness==='fresh'?
    row.analysis.findings.map(f=>({row,f})):[]);
  items.sort((a,b)=>severityOrder.indexOf(a.f.severity)-severityOrder.indexOf(b.f.severity)||a.row.endpoint_id.localeCompare(b.row.endpoint_id));
  return card('Priorização de segurança · página consultada',el('div',{},
    el('p',{class:'muted'},'Somente achados atuais dos endpoints desta página. Lacunas continuam na Visão Geral; zero achados não comprova segurança.'),
    items.length?items.map(({row,f})=>el('article',{class:'finding '+(f.severity==='Crítica'?'severity-critical':f.severity==='Alta'?'severity-high':'')},
      el('div',{class:'toolbar'},badge(f.severity),el('strong',{},f.title)),
      el('p',{},row.name??row.endpoint_id),el('p',{},f.justification),
      button('Ver postura do endpoint',()=>selectDetail(row.endpoint_id,'security')),
      button('Ver inventário',()=>selectDetail(row.endpoint_id,'devices')))):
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
  const main=el('main',{},...(s.view==='overview'?overviewHeader():[el('header',{},el('div',{},el('p',{class:'eyebrow'},'BERGA CYBERSEC / SENTINEL'),el('h1',{},views[s.view]),el('p',{class:'muted'},'Inventário e postura de segurança · evidências centralizadas'),el('p',{class:'client-caption'},clientName()))),
    el('div',{class:'status-line'},el('span',{},s.busy?'Consultando…':`Última consulta bem-sucedida: ${s.last?date(s.last.toISOString()):'nenhuma'}`),el('span',{class:'muted'},'Consulta recente ≠ coleta recente'),button('Atualizar',()=>restart(),s.busy))]),
    s.error?el('div',{role:'alert',class:'notice'},s.error):null,
    !s.clients.length&&!s.busy?card('Sem clientes autorizados',el('p',{class:'muted'},'Solicite concessões ao administrador. Nenhum cliente é enumerado sem permissão.')):null,
    ...(s.view==='overview'?overview():s.view==='devices'?devices():s.view==='network'?networkView():s.view==='security'?security():s.view==='history'?security(true):sessionView()));
  root.replaceChildren(el('div',{class:'overview-shell'+(s.view==='overview'?'':' technical-shell')+(s.busy&&!s.last?' is-loading':''),'aria-busy':String(s.busy)},overviewTopbar(),main));
  restoreInteraction(root,interaction);
}
window.addEventListener('pagehide',()=>poller.stop());
window.addEventListener('keydown',event=>{if(event.key==='Escape'&&s.scopeOpen){s.scopeOpen=false;render();document.getElementById('scope-toggle')?.focus();}});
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
