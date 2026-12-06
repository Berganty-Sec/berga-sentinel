/* Isolated visual navigation only. No fetch, tokens, storage or backend imports. */
(() => {
  'use strict';
  const fixture=window.BERGA_CONCEPT_FIXTURE;
  const states=[['completed','Completa e atual','blue'],['partial','Parcial','amber'],['not_analyzable','Não analisável','slate'],['failed','Falha de processamento','red'],['unknown','Não verificada','dim']];
  const severity=['Crítica','Alta','Média','Baixa','Informativa'];
  const colors={blue:'#79a7f7',amber:'#d8b077',slate:'#8799b2',red:'#e68d94',dim:'#394963'};
  const $=id=>document.getElementById(id);
  const node=(tag,classes,text)=>{const n=document.createElement(tag);if(classes)n.className=classes;if(text!=null)n.textContent=text;return n;};
  const svg=(tag,attrs)=>{const n=document.createElementNS('http://www.w3.org/2000/svg',tag);for(const [k,v] of Object.entries(attrs))n.setAttribute(k,String(v));return n;};
  let client=fixture.clients[0],filter='all',expanded=false,previousFocus=null;
  const name=r=>r.name??'Endpoint '+r.id.slice(-4);
  const freshFindings=r=>r.current&&r.freshness==='fresh'?r.findings:[];
  function metrics(){
    const counts=Object.fromEntries(states.map(([key])=>[key,0]));
    const findings=Object.fromEntries(severity.map(key=>[key,0]));
    let complete=0;
    for(const r of client.records){counts[r.state]++;if(r.current&&r.freshness==='fresh'&&r.state==='completed')complete++;for(const f of freshFindings(r))findings[f.severity]++;}
    return {counts,findings,complete,total:client.records.length,found:Object.values(findings).reduce((a,b)=>a+b,0)};
  }
  function toast(message){$('toast').textContent=message;$('toast').hidden=false;clearTimeout(toast.timer);toast.timer=setTimeout(()=>{$('toast').hidden=true;},2400);}
  function showDialog(title,children){
    previousFocus=document.activeElement;$('dialog-title').textContent=title;$('dialog-body').replaceChildren(...children);$('detail-dialog').showModal();$('close-dialog').focus();
  }
  function detail(record){
    const facts=node('dl','detail-facts');
    const current=freshFindings(record);
    for(const [label,value] of [['Endpoint',record.id],['Cliente',client.id],['Última coleta',record.collected?new Date(record.collected).toLocaleString('pt-BR',{timeZone:'America/Sao_Paulo'}):'Não disponível'],['Estado da análise',states.find(([key])=>key===record.state)[1]],['Frescor',record.freshness==='fresh'?'Atual na referência da fixture':record.freshness==='stale'?'Antigo':'Não verificado'],['CPU / RAM',record.collected?'Test CPU · 8 GiB (inventário descritivo)':'Não disponíveis']]){
      const div=node('div');div.append(node('dt',null,label),node('dd',null,value));facts.append(div);
    }
    const content=[node('p','detail-reason',record.reason),facts];
    for(const f of current){const card=node('article','detail-finding');card.append(node('span','severity-tag','Severidade '+f.severity),node('h3',null,f.title),node('code',null,f.rule));content.push(card);}
    if(!current.length)content.push(node('p','detail-warning','Nenhum achado atual disponível. Isso não comprova ausência de risco.'));
    content.push(node('p','detail-context','Fonte: casos sintéticos do laboratório. Versões e diagnósticos privados não são simulados nesta prévia.'));
    showDialog(name(record),content);
  }
  function drawStates(m){
    const chart=$('state-donut');chart.replaceChildren();
    chart.setAttribute('aria-label',states.map(([key,title])=>`${title}: ${m.counts[key]}`).join('; '));
    const radius=78,circumference=2*Math.PI*radius;
    chart.append(svg('circle',{cx:110,cy:110,r:radius,fill:'none',stroke:'#23324a','stroke-width':17}));
    let offset=0;
    for(const [key,,tone] of states){const value=m.counts[key];if(!value)continue;const length=value/m.total*circumference;chart.append(svg('circle',{cx:110,cy:110,r:radius,fill:'none',stroke:colors[tone],'stroke-width':17,'stroke-dasharray':`${Math.max(0,length-5)} ${circumference-Math.max(0,length-5)}`,'stroke-dashoffset':-offset,'stroke-linecap':'round',transform:'rotate(-90 110 110)'}));offset+=length;}
    $('donut-total').textContent=m.total;
    $('state-legend').replaceChildren(...states.map(([key,title,tone])=>{const row=node('div','legend-row');row.append(node('span','legend-dot '+tone),node('span',null,title),node('strong',null,m.counts[key]));return row;}));
    $('evidence-note').textContent=`${m.complete} de ${m.total} análises completas e atuais. Cobertura não é um score de risco.`;
  }
  function drawSeverity(m){
    const chart=$('severity-bars');chart.replaceChildren();chart.setAttribute('aria-label',severity.map(key=>`${key}: ${m.findings[key]}`).join('; '));
    const max=Math.max(1,...Object.values(m.findings)),ceiling=Math.max(2,Math.ceil(max*1.25)),tones=['red','amber','amber','blue','slate'];
    // Fixed-size HTML labels stay readable; SVG is used only for the scaled bar shapes.
    severity.forEach((name,index)=>{
      const value=m.findings[name],height=value/ceiling*96;
      const cell=node('div','severity-cell'),track=node('div','severity-track');track.append(node('strong','bar-count',value));
      if(value){const bar=svg('svg',{viewBox:`0 0 54 ${height}`,height,width:54,'aria-hidden':true,class:'severity-bar-shape'});bar.append(svg('rect',{x:0,y:0,width:54,height,rx:6,fill:colors[tones[index]]}),svg('rect',{x:0,y:height-4,width:54,height:4,fill:colors[tones[index]]}));track.append(bar);}
      else track.append(node('span','zero-marker'));
      cell.append(track,node('span','severity-name',name));chart.append(cell);
    });
    $('severity-legend').replaceChildren(node('span','legend-dot amber'),node('span',null,m.found?`${m.findings.Alta} achados de severidade alta nesta página`:'Nenhum achado atual disponível nesta página'));
    $('finding-total').replaceChildren(node('strong',null,m.found),node('span',null,'achados'));
  }
  function drawPriority(){
    const all=client.records;
    const rows=all.filter(r=>filter==='all'||filter==='findings'&&freshFindings(r).length||filter==='gaps'&&(!r.current||r.state!=='completed'||r.collection!=='complete'));
    const shown=expanded?rows:rows.slice(0,3);
    $('priority-list').replaceChildren(...shown.map(record=>{
      const findings=freshFindings(record),kind=findings.length?'finding':record.freshness==='stale'?'old':'gap';
      const row=node('article','priority-row '+kind);
      const monitor=node('div','device-symbol');monitor.append(svg('svg',{viewBox:'0 0 24 24','aria-hidden':true}));monitor.firstChild.append(svg('path',{d:'M3 4h18v12H3z M8 20h8 M12 16v4'}));
      const identity=node('div','device-identity');identity.append(node('h3',null,name(record)),node('p',null,findings.length?`${findings.length} ${findings.length===1?'achado atual':'achados atuais'} · ${record.state==='partial'?'análise parcial':'análise completa'}`:record.freshness==='stale'?'Dados antigos · sem conclusão atual':'Observações ainda não disponíveis'));
      const reason=node('div','device-reason');reason.append(node('span','reason-label',findings.length?'REVISAR CONFIGURAÇÃO':'REVISAR EVIDÊNCIAS'),node('p',null,record.reason));
      const status=node('div','device-status');status.append(node('span',findings.length?'severity-tag':'evidence-tag',findings.length?'Alta':record.freshness==='stale'?'Coleta antiga':'Não verificado'),node('small',null,record.collected?record.freshness==='stale'?'Coleta: 10 out':'Coleta: 13 out':'Sem coleta disponível'));
      const action=node('button','review-button','Revisar ↗');action.setAttribute('aria-label','Revisar '+name(record));action.addEventListener('click',()=>detail(record));
      row.append(monitor,identity,reason,status,action);return row;
    }));
    if(!rows.length)$('priority-list').append(node('p','empty','Nenhum dispositivo corresponde a este filtro da fixture.'));
    $('priority-note').textContent=`${shown.length} de ${rows.length} dispositivos deste filtro · somente a página consultada`;
    $('show-more').hidden=rows.length<=3;$('show-more').textContent=expanded?'Recolher dispositivos ↑':`Ver mais ${rows.length-3} dispositivos ↓`;
    for(const b of document.querySelectorAll('[data-filter]')){b.classList.toggle('active',b.dataset.filter===filter);b.setAttribute('aria-pressed',String(b.dataset.filter===filter));}
  }
  function render(){
    const m=metrics(),all=fixture.clients.reduce((sum,c)=>sum+c.registered,0);
    $('top-client').textContent=client.label;$('context-name').textContent=client.label;$('page-scope').textContent=`Página 1 · ${m.total} de ${client.registered} endpoints`;
    $('metric-endpoints').textContent=client.registered;$('global-scope').textContent=`${all} endpoints no escopo sintético do operador`;
    $('metric-attention').textContent=client.records.filter(r=>freshFindings(r).length||!r.current||r.state!=='completed'||r.collection!=='complete').length;
    $('metric-findings').textContent=m.found;$('metric-high').hidden=!m.findings.Alta;$('metric-high').textContent=`Alta ${m.findings.Alta}`;
    $('metric-coverage').replaceChildren(node('span',null,m.complete),node('span','denominator',` / ${m.total}`));$('coverage-gap').textContent=`${m.total-m.complete} sem conclusão completa e atual`;
    $('count-all').textContent=client.records.length;$('count-findings').textContent=client.records.filter(r=>freshFindings(r).length).length;
    $('count-gaps').textContent=client.records.filter(r=>!r.current||r.state!=='completed'||r.collection!=='complete').length;
    drawStates(m);drawSeverity(m);drawPriority();
  }
  for(const c of fixture.clients){const option=node('option',null,c.label);option.value=c.id;$('client-select').append(option);}
  $('client-select').addEventListener('change',event=>{client=fixture.clients.find(c=>c.id===event.target.value);filter='all';expanded=false;render();$('scope-menu').hidden=true;$('scope-toggle').setAttribute('aria-expanded','false');});
  $('scope-toggle').addEventListener('click',()=>{const open=$('scope-menu').hidden;$('scope-menu').hidden=!open;$('scope-toggle').setAttribute('aria-expanded',String(open));if(open)$('client-select').focus();});
  document.addEventListener('keydown',event=>{if(event.key==='Escape'){$('scope-menu').hidden=true;$('scope-toggle').setAttribute('aria-expanded','false');}});
  for(const b of document.querySelectorAll('[data-filter]'))b.addEventListener('click',()=>{filter=b.dataset.filter;expanded=false;drawPriority();});
  $('show-more').addEventListener('click',()=>{expanded=!expanded;drawPriority();});
  $('explore-devices').addEventListener('click',()=>{filter='all';expanded=true;drawPriority();$('attention').scrollIntoView({behavior:'smooth'});});
  for(const b of document.querySelectorAll('[data-nav]'))b.addEventListener('click',()=>{
    for(const item of document.querySelectorAll('[data-nav]')){item.classList.toggle('active',item===b);item.toggleAttribute('aria-current',item===b);if(item===b)item.setAttribute('aria-current','page');}
    if(b.dataset.nav==='overview')window.scrollTo({top:0,behavior:'smooth'});
    if(b.dataset.nav==='devices'){$('attention').scrollIntoView({behavior:'smooth'});}
    if(b.dataset.nav==='security'){
      const entries=client.records.flatMap(r=>freshFindings(r).map(f=>{const entry=node('article','detail-finding');entry.append(node('span','severity-tag',f.severity),node('h3',null,f.title),node('p',null,name(r)),node('code',null,f.rule));return entry;}));
      showDialog('Achados atuais da página',entries.length?entries:[node('p','detail-warning','Nenhum achado atual disponível. Ausência de evidência não comprova segurança.')]);
    }
    if(b.dataset.nav==='history')showDialog('Contexto temporal da fixture',[node('p','detail-context','Esta prévia contém uma observação por endpoint. Não há séries temporais ou tendências simuladas.'),...client.records.filter(r=>r.collected).map(r=>node('p','history-entry',`${name(r)} · ${new Date(r.collected).toLocaleString('pt-BR',{timeZone:'America/Sao_Paulo'})} · ${states.find(([key])=>key===r.state)[1]}`))]);
  });
  $('session-button').addEventListener('click',()=>showDialog('Sessão de demonstração',[node('p','detail-context','Não existe autenticação neste protótipo isolado. O dashboard funcional mantém sua sessão OIDC, cookies e autorização existentes. Nenhum token é utilizado nesta prévia.')]));
  $('processing-button').addEventListener('click',()=>showDialog('Processamento da fixture',[node('p','detail-context','Nesta representação, os três snapshots coletados já foram processados. Os demais endpoints não possuem observações. Não há worker ou serviço em execução pelo protótipo.'),node('p','detail-warning','A análise parcial e a coleta antiga permanecem explicitamente sinalizadas.') ]));
  $('close-dialog').addEventListener('click',()=>$('detail-dialog').close());$('detail-dialog').addEventListener('close',()=>previousFocus?.focus());
  $('auto-toggle').addEventListener('click',()=>{const active=$('auto-toggle').getAttribute('aria-pressed')==='true';$('auto-toggle').setAttribute('aria-pressed',String(!active));$('auto-toggle').textContent=active?'Demo pausada':'Demo automática · 10s';toast('Controle visual apenas. Não há polling ou conexão de rede.');});
  $('refresh').addEventListener('click',()=>{document.body.classList.add('loading');$('refresh').disabled=true;document.querySelector('main').setAttribute('aria-busy','true');setTimeout(()=>{document.body.classList.remove('loading');$('refresh').disabled=false;document.querySelector('main').setAttribute('aria-busy','false');toast('Prévia recarregada. A fixture sintética permanece fixa.');},700);});
  const mobile=matchMedia('(max-width:600px)'),actions=document.querySelector('.heading-actions'),label=document.querySelector('.prototype-label'),eyebrow=document.querySelector('.eyebrow');
  function placeMobileControls(){
    if(mobile.matches){document.querySelector('.account-controls').prepend($('refresh'));eyebrow.append(label);actions.hidden=true;}
    else{actions.append(label,$('refresh'));actions.hidden=false;}
  }
  mobile.addEventListener('change',placeMobileControls);placeMobileControls();
  render();document.documentElement.dataset.ready='true';
})();
