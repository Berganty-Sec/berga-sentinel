// Real Edge -> SSH loopback tunnel -> HTTPS gateway -> real UDS -> SQLite.
// Must be explicitly run against the bounded synthetic laboratory, never production.
import {createRequire} from 'node:module';
import {mkdir,writeFile} from 'node:fs/promises';
import assert from 'node:assert/strict';
const require=createRequire(import.meta.url);
const modulePath=process.env.BERGA_PLAYWRIGHT_MODULE;
if(!modulePath||process.argv[2]!=='--lab') throw new Error('Explicit laboratory and local Playwright module required');
const {chromium}=require(modulePath);
const [,, ,primary,secondary,endpoint,output]=process.argv;
for(const value of [primary,secondary,endpoint]) if(!/^[0-9a-f-]{36}$/.test(value??''))throw new Error('Synthetic identifiers required');
const gateway='https://localhost:9453';
const browser=await chromium.launch({channel:'msedge',headless:true,args:['--disable-background-networking','--disable-component-update','--disable-sync','--no-first-run']});
let checks=0;const check=(value)=>{assert.ok(value);checks++;};
try {
 const context=await browser.newContext({ignoreHTTPSErrors:true,viewport:{width:1440,height:1000}});
 await context.route('**/*',route=>{
  const url=new URL(route.request().url());
  return url.hostname==='localhost'&&['9453','9454'].includes(url.port)?route.continue():route.abort();
 });
 const page=await context.newPage();const errors=[];page.on('pageerror',e=>errors.push(e.stack));
 async function authenticate(){
  await page.waitForURL('https://localhost:9454/**');
  await page.getByRole('button',{name:'Continue laboratory authentication'}).click();
  await page.waitForURL(gateway+'/');
  try { await page.locator('#client option').first().waitFor({state:'attached'}); }
  catch(error) { console.error(JSON.stringify({laboratory_failure:true,url:new URL(page.url()).origin,body:(await page.locator('body').innerText()).slice(0,1800),page_errors:errors}));throw error; }
  await page.getByRole('button',{name:'Atualizar',exact:true}).waitFor();
  await page.waitForFunction(()=>!(document.querySelector('#refresh')??document.querySelector('.status-line button')).disabled);
 }
 async function selectClient(value) {
  if(await page.locator('#scope-toggle').count()&&await page.locator('#client').isHidden())await page.locator('#scope-toggle').click();
  await page.locator('#client').selectOption(value);
 }
 await page.goto(gateway);await authenticate();checks++;
 await selectClient(primary);
 await page.waitForFunction(()=>!(document.querySelector('#refresh')??document.querySelector('.status-line button')).disabled);
 check(await page.getByText('Registrados para o cliente selecionado',{exact:true}).count()===1);
 check(await page.locator('.metric-value').first().innerText()==='10');
 check(await page.getByText('11 acessíveis ao operador em todos os clientes',{exact:true}).count()===1);
 check(await page.locator('.worker-disclosure').getAttribute('open')===null);
 check(!(await page.locator('main').innerText()).includes('active_leases'));
 check(await page.getByText('Consulta recente ≠ coleta recente · CPU e RAM são descritivos',{exact:true}).count()===1);
 await page.locator('nav').getByRole('button',{name:'Dispositivos'}).click();
 check(await page.locator('#client').count()===1);
 for(const [name,width,height] of [['desktop',1440,1000],['mobile',390,844]]) {
  await page.setViewportSize({width,height});
  check(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth));
  if(output){await mkdir(output,{recursive:true});await page.screenshot({path:output+'/devices-'+name+'.png',fullPage:true});}
 }
 await page.setViewportSize({width:1440,height:1000});
 let states=await page.locator('main').innerText();
 // Controlled expired-response injection after real authenticated reads.
 // Server expiry/signature distinction is independently tested against SQLite.
 let expiryReplies=0;
 await page.route('**/dashboard/v1/clients/*/endpoints?*',route=>{
  const url=new URL(route.request().url());
  if(url.searchParams.has('cursor')&&expiryReplies===0){expiryReplies++;return route.fulfill({status:400,contentType:'application/json',body:JSON.stringify({schema_version:'dashboard.v1',error:{code:'pagination_expired'}})});}
  return route.continue();
 });
 await page.getByRole('button',{name:'Próxima página',exact:true}).click();
 await page.waitForFunction(()=>!document.querySelector('.status-line button').disabled);
 check(expiryReplies===1&&await page.locator('tbody tr').count()===8);
 check(await page.getByRole('alert').count()===0);
 await page.unroute('**/dashboard/v1/clients/*/endpoints?*');
 await page.getByRole('button',{name:'Próxima página',exact:true}).click();
 await page.waitForFunction(()=>!(document.querySelector('#refresh')??document.querySelector('.status-line button')).disabled);
 check(await page.locator('tbody tr').count()===2);
 states+=await page.locator('main').innerText();
 check(states.includes('Parcial'));check(states.includes('Antigo'));check(states.includes('Não verificado'));
 await page.getByRole('button',{name:'Anterior',exact:true}).click();
 await page.waitForFunction(()=>!(document.querySelector('#refresh')??document.querySelector('.status-line button')).disabled);
 check(await page.locator('tbody tr').count()===8);
 // Polling must preserve focused text, selection, and anonymous controls.
 await page.locator('#search').fill('TEST');
 await page.locator('#search').evaluate(n=>{n.focus();n.setSelectionRange(1,3);});
 await page.evaluate(()=>document.querySelector('.status-line button').click());
 await page.waitForFunction(()=>!document.querySelector('.status-line button').disabled);
 check(await page.locator('#search').evaluate(n=>n===document.activeElement&&n.value==='TEST'&&n.selectionStart===1&&n.selectionEnd===3));
 await page.locator('#search').fill('');
 const firstDevice=page.locator('tbody tr button').first();await firstDevice.focus();
 const focusKey=await firstDevice.getAttribute('data-interaction-key');
 await page.evaluate(()=>document.querySelector('.status-line button').click());
 await page.waitForFunction(()=>!document.querySelector('.status-line button').disabled);
 check(await page.evaluate(key=>document.activeElement.dataset.interactionKey===key,focusKey));
 await page.locator('#search').fill('no-such-synthetic-endpoint');
 check(await page.getByText('Nenhum endpoint disponível nesta página ou filtro.').count()===1);
 await page.locator('#search').fill('');
 await page.locator('#status').selectOption('unknown');
 check(await page.locator('tbody tr').count()>0);
 await page.locator('#status').selectOption('');
 if(!await page.locator('tbody').getByText(endpoint,{exact:true}).count()){
  await page.getByRole('button',{name:'Próxima página',exact:true}).click();await page.waitForFunction(()=>!(document.querySelector('#refresh')??document.querySelector('.status-line button')).disabled);
 }
 const row=page.locator('tbody tr').filter({has:page.getByText(endpoint,{exact:true})});
 await row.getByRole('button').click();
 await page.waitForFunction(()=>!(document.querySelector('#refresh')??document.querySelector('.status-line button')).disabled);
 check(await page.getByText('Inventário do endpoint',{exact:true}).count()===1);
 check(await page.getByText('inventory.cpu',{exact:true}).count()===1);
 await page.getByRole('button',{name:'Ver segurança',exact:true}).click();
 await page.waitForFunction(()=>!(document.querySelector('#refresh')??document.querySelector('.status-line button')).disabled);
 check(await page.getByText('Postura Windows',{exact:true}).count()===1);
 check(await page.locator('.finding').count()===2);
 const currentSelection=await page.evaluate(async ({primary,endpoint})=>{
  const root='/dashboard/v1/clients/'+primary+'/endpoints/'+endpoint+'/analyses';
  const history=await (await fetch(root+'?limit=50')).json();
  const current=await (await fetch(root+'/current')).json();
  return history.items.length===50&&!!history.page.next_cursor&&current.items.length===1&&!history.items.some(a=>a.snapshot_id===current.items[0].snapshot_id);
 },{primary,endpoint});check(currentSelection);
 const detail=page.locator('main details').first();await detail.locator('summary').click();await detail.locator('pre').evaluate(n=>{n.scrollTop=50;});
 await page.evaluate(()=>document.querySelector('.status-line button').click());
 await page.waitForFunction(()=>!document.querySelector('.status-line button').disabled);
 check(await page.locator('main details').first().evaluate(n=>n.open));
 check(await page.locator('main details pre').first().evaluate(n=>n.scrollTop===50));
 check((await page.locator('main').innerText()).includes('mecanismo:'));
 await page.locator('nav').getByRole('button',{name:'Histórico'}).click();
 check(await page.getByRole('heading',{name:/^Análise persistida/}).count()===5);
 check(await page.getByRole('button',{name:'Mais análises',exact:true}).isEnabled());
 check(await page.locator('#client').count()===1);
 await page.locator('#history-state').selectOption('failed');
 check(await page.getByRole('heading',{name:/^Análise persistida/}).count()===0);
 await page.locator('#history-state').selectOption('');
 check(await page.getByRole('heading',{name:/^Análise persistida/}).count()===5);
 if(output)await page.screenshot({path:output+'/history-desktop.png',fullPage:true});
 await selectClient(secondary);
 await page.waitForFunction(()=>!(document.querySelector('#refresh')??document.querySelector('.status-line button')).disabled);
 check(!(await page.locator('main').innerText()).includes(endpoint));
 await page.locator('nav').getByRole('button',{name:'Dispositivos'}).click();
 check(await page.locator('tbody tr').count()===1);
 await selectClient(primary);
 await page.waitForFunction(()=>!(document.querySelector('#refresh')??document.querySelector('.status-line button')).disabled);
 let requestCount=0;page.on('request',r=>{if(r.url().endsWith('/ui/session'))requestCount++;});
 await page.waitForTimeout(11000);check(requestCount>=1);
 // Inject a browser connection loss only after proving all paths against real components.
 await page.route('**/dashboard/v1/clients/*/endpoints?*',r=>r.abort('connectionfailed'));
 await page.getByRole('button',{name:'Atualizar',exact:true}).click();
 await page.getByRole('alert').waitFor();check(await page.locator('tbody tr').count()>0);
 await page.unroute('**/dashboard/v1/clients/*/endpoints?*');
 await page.getByRole('button',{name:'Atualizar',exact:true}).click();
 await page.waitForFunction(()=>!(document.querySelector('#refresh')??document.querySelector('.status-line button')).disabled&&!document.querySelector('[role=alert]'));
 checks++;
 await page.locator('nav').getByRole('button',{name:'Visão geral'}).click();
 await page.locator('#worker-details').focus();await page.keyboard.press('Enter');
 check(await page.locator('.worker-disclosure').getAttribute('open')!==null);
 check(await page.getByText('Reservas ativas',{exact:true}).isVisible());
 await page.getByRole('button',{name:'Atualizar',exact:true}).click();
 await page.waitForFunction(()=>!(document.querySelector('#refresh')??document.querySelector('.status-line button')).disabled);
 check(await page.locator('.worker-disclosure').getAttribute('open')!==null);
 await page.locator('#worker-details').focus();await page.keyboard.press('Enter');
 check(await page.locator('.worker-disclosure').getAttribute('open')===null);
 await page.locator('#nav-overview').focus();
 check(await page.locator('#nav-overview').evaluate(node=>node.matches(':focus-visible')));
 // Same deterministic synthetic dataset at all three viewport sizes.
 check(await page.locator('.topbar').isVisible());
 check(await page.locator('#metric-findings').innerText()==='3');
 check((await page.locator('#metric-coverage').innerText()).replace(/\s+/g,'')==='1/8');
 check(await page.locator('#severity-bars .bar-count').allTextContents().then(values=>values.join(',')==='0,3,0,0,0'));
 await page.locator('#priority-findings').click();check(await page.locator('.priority-row').count()===2);
 await page.locator('#priority-gaps').click();check(await page.locator('.priority-row').count()===3);
 check(!(await page.locator('.priority-list').innerText()).includes('TEST-PC'));
 await page.locator('#priority-all').click();
 check(await page.locator('.priority-row').count()===3);
 await page.locator('#show-more').click();check(await page.locator('.priority-row').count()===8);
 await page.locator('#show-more').click();check(await page.locator('.priority-row').count()===3);
 check(await page.locator('nav').getByRole('button',{name:'Visão geral'}).getAttribute('aria-current')==='page');
 const samples=[];
 if(output)await mkdir(output,{recursive:true});
 for(const [name,width,height] of [['desktop',1440,1000],['notebook',1100,800],['mobile',390,844]]) {
  await page.setViewportSize({width,height});
  await page.evaluate(()=>{document.activeElement?.blur();window.scrollTo(0,0);});
  await page.waitForTimeout(150);
  check(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth));
  const counts=await page.locator('.metric-value').allTextContents();
  check(counts[0]==='10'&&counts[1]==='8'&&counts[2]==='3'&&counts[3].replace(/\s+/g,'')==='1/8');
  check(await page.locator('.bar-count').allTextContents().then(values=>values.join(',')==='0,3,0,0,0'));
  if(name==='mobile') {
   check(await page.locator('#refresh').evaluate(n=>n.getBoundingClientRect().width>=44&&n.getBoundingClientRect().height>=44));
   check(await page.locator('.review-button').first().evaluate(n=>n.getBoundingClientRect().height>=44));
   await page.locator('#scope-toggle').click();check(await page.locator('#client').isVisible());
   await page.keyboard.press('Escape');check(await page.locator('#client').isHidden());
  }
  const metrics={viewport:{width,height},counts,document:await page.evaluate(()=>({width:document.documentElement.scrollWidth,height:document.documentElement.scrollHeight}))};
  samples.push({name,...metrics});
  await page.evaluate(()=>document.activeElement?.blur());
  if(output){await page.screenshot({path:output+'/dashboard-'+name+'-'+width+'x'+height+'.png'});await page.screenshot({path:output+'/dashboard-'+name+'-full.png',fullPage:true});}
 }
 if(output)await writeFile(output+'/screenshots.json',JSON.stringify({dataset:'real-persisted-synthetic-laboratory',authenticated:true,https:true,uds:true,samples},null,2));
 await page.setViewportSize({width:1440,height:1000});
 await context.clearCookies();await page.getByRole('button',{name:'Atualizar',exact:true}).click();
 await authenticate();checks++;
 await page.getByRole('button',{name:'Clientes e sessão',exact:true}).click();
 check(await page.locator('#poll').count()===1);
 await page.locator('#poll').selectOption('30');
 await page.waitForFunction(()=>!(document.querySelector('#refresh')??document.querySelector('.status-line button')).disabled);
 await page.locator('main').getByRole('button',{name:'Encerrar sessão',exact:true}).click();
 await page.waitForURL('https://localhost:9454/**');checks++;
 const response=await context.request.get(gateway+'/ui/session');check(response.status()===401);
 check(errors.length===0);
 console.log(JSON.stringify({schema_version:'dashboard-browser-lab.v1',browser:'Microsoft Edge',browser_os:'Windows',backend_os:'Linux',checks_passed:checks,real_https:true,real_uds:true,synthetic_oidc:true,lab_only_tls_exception:true,page_errors:errors}));
 await context.close();
} finally {await browser.close();}
