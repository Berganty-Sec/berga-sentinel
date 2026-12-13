import {test} from 'node:test';
import assert from 'node:assert/strict';
import {networkEventText,networkCategory,networkKey,networkFilterValues,filterNetworkDevices,deviceFindingSummary,networkFindingWhere,serviceLines,identificationLines,ago,newestCollection,Poller,contactLine,contactSummary,currentAnalysis,distribution,filterRecords,pagePath,readJSON,APIError,overviewMetrics,priorityEntries,recoverPagination,historyPage,inventoryProfile,windowsSummary,adapterType,fieldLabel,observationValue,bytes,duration,label,POLICY_SOURCE,claimTab,tabPeer,TAB_MARKER,securityControls,UPDATE_ATTENTION_DAYS,reportPath,fetchReport,REPORT_PERMISSIONS,captureInteraction,restoreInteraction,INTERACTION_SELECTOR,postureCounts,scoreDelta,exposureCounts,findingCounts,topRecommendations,openSinceText,postureEventText,biggestDrop,networkNodeStatus,isRecentDevice,networkCategoryCounts,exposedServices,networkMapLayout,NETWORK_MAP_GROUPS,networkBaseline} from './core.js';
import {readFileSync} from 'node:fs';
test('identifier ordering cannot select superseded or historical analysis',()=>{
 const current={is_latest_processed_snapshot:true,is_latest_received_snapshot:true,is_current_rule_version:true,analyzed_at:'2026-10-10'};
 assert.equal(currentAnalysis([{...current,is_latest_received_snapshot:false,analyzed_at:'2026-10-12'},current]),current);
 assert.equal(currentAnalysis([{...current,is_current_rule_version:false}]),null);
});
test('absence and stale data never count as completed',()=>{
 assert.deepEqual(distribution([{}, {analysis:{effective_state:'not_analyzable'}}]),{completed:0,partial:0,not_analyzable:1,failed:0,unknown:1});
});
test('filters scoped page identifiers and explicit evaluation state',()=>{
 const rows=[{endpoint_id:'aaa',name:'Desk',analysis:{effective_state:'partial'}},{endpoint_id:'bbb'}];
 assert.equal(filterRecords(rows,'desk','partial').length,1);assert.equal(filterRecords(rows,'','unknown').length,1);
});
test('opaque cursor encoded without rewriting signed contents',()=>{
 assert.equal(new URL(pagePath('/test','abc+/=.'),'https://localhost').searchParams.get('cursor'),'abc+/=.');
});
test('polling waits for completion, stops and aborts old tenant request',async()=>{
 let resolve;let signal;let calls=0;const timers=[];
 const p=new Poller(s=>{calls++;signal=s;return new Promise(r=>{resolve=r;});},()=>assert.fail(),{setTimer:f=>timers.push(f),clearTimer:()=>{}});
 p.start();assert.equal(calls,1);assert.equal(timers.length,0);p.stop();assert.equal(signal.aborted,true);resolve();await new Promise(r=>setImmediate(r));assert.equal(timers.length,0);
});
test('errors schedule a single subsequent poll without a busy loop',async()=>{
 let errors=0;let timers=0;const p=new Poller(async()=>{throw new Error();},()=>errors++,{setTimer:()=>timers++,clearTimer:()=>{}});
 p.start();await new Promise(r=>setImmediate(r));assert.equal(errors,1);assert.equal(timers,1);p.stop();
});
test('authenticated JSON request uses cookies, cancellation and rejects invalid schema',async()=>{
 const controller=new AbortController();let options;
 const fetcher=async(_,o)=>{options=o;return new Response(JSON.stringify({schema_version:'dashboard.v1'}),{headers:{'content-type':'application/json'}});};
 await readJSON('/test',controller.signal,fetcher);assert.equal(options.signal.aborted,false);controller.abort();assert.equal(options.signal.aborted,true);assert.equal(options.credentials,'same-origin');assert.equal(options.redirect,'error');
 await assert.rejects(readJSON('/test',controller.signal,async()=>new Response('{}',{headers:{'content-type':'application/json'}})),APIError);
 await assert.rejects(readJSON('/test',controller.signal,async()=>new Response('{}',{status:401})),e=>e.status===401);
});
const inventory={metadata:{freshness:'fresh',collection_state:'complete',is_latest_received_snapshot:true}};
const analysis={currentness:'current',freshness:'fresh',effective_state:'completed',findings:[]};
test('overview coverage uses the consulted page, never a client or global total',()=>{
 const result=overviewMetrics([{endpoint_id:'a',inventory,analysis},{endpoint_id:'b'}]);
 assert.equal(result.total,2);assert.equal(result.complete,1);assert.equal(result.coverage,50);
 assert.equal(result.unverified,1);assert.equal(result.attention.length,1);assert.equal(result.findings,0);
});
test('overview counts only current fresh findings and preserves incomplete evaluation',()=>{
 const finding={severity:'Alta'};
 const result=overviewMetrics([
  {endpoint_id:'a',inventory,analysis:{...analysis,findings:[finding]}},
  {endpoint_id:'b',inventory,analysis:{...analysis,freshness:'stale',currentness:'stale',effective_state:'not_analyzable',findings:[finding]}},
  {endpoint_id:'c',inventory,analysis:{...analysis,effective_state:'partial',findings:[{severity:'Média'}]}}
 ]);
 assert.equal(result.findings,2);assert.equal(result.severities.Alta,1);assert.equal(result.severities.Média,1);
 assert.equal(result.complete,1);assert.equal(result.unverified,2);assert.equal(result.attention.length,3);
});
test('overview empty, unavailable and collection gaps never imply safety',()=>{
 assert.equal(overviewMetrics([]).coverage,null);
 const rows=[{endpoint_id:'a'},{endpoint_id:'b',analysis,inventory:{metadata:{freshness:'stale',collection_state:'partial',is_latest_received_snapshot:false}}}];
 const result=overviewMetrics(rows);assert.equal(result.attention.length,2);
 assert.ok(result.attention[0].reasons.length);assert.ok(result.attention[1].reasons.includes('Coleta antiga'));
 assert.ok(result.attention[1].reasons.includes('Coleta parcial'));assert.equal(result.findings,0);
});
test('overview prioritizes actual severities without inventing risk for missing evidence',()=>{
 const rows=[{endpoint_id:'a'},{endpoint_id:'b',inventory,analysis:{...analysis,findings:[{severity:'Alta'}]}}];
 const result=overviewMetrics(rows);
 assert.equal(result.attention[0].record.endpoint_id,'b');assert.equal(result.attention[1].highest,null);
 assert.equal(result.severities.Crítica,0);assert.equal(result.severities.Alta,1);
});
test('priority filters separate findings from gaps, preserving their overlap',()=>{
 const rows=[{endpoint_id:'a',inventory,analysis:{...analysis,findings:[{severity:'Alta'}]}},
 {endpoint_id:'b',inventory,analysis:{...analysis,effective_state:'partial',findings:[{severity:'Alta'}]}},
 {endpoint_id:'c'}, {endpoint_id:'d',inventory,analysis}];
 const m=overviewMetrics(rows);
 assert.deepEqual(priorityEntries(rows,m,'findings').map(e=>e.record.endpoint_id),['a','b']);
 assert.deepEqual(priorityEntries(rows,m,'gaps').map(e=>e.record.endpoint_id),['b','c']);
 assert.equal(priorityEntries(rows,m).length,4);
 assert.equal(priorityEntries(rows,m).find(e=>e.record.endpoint_id==='d').hasGaps,false);
 assert.equal(priorityEntries(rows,m).find(e=>e.record.endpoint_id==='c').highest,null);
});

test('expired cursor recovers exactly once and keeps invalid cursors visible',async()=>{
 const signal=new AbortController().signal;let calls=0,resets=0;
 await recoverPagination(async()=>{calls++;if(calls===1)throw new APIError(400,'pagination_expired');return 'ok';},()=>{resets++;return true;},signal);
 assert.equal(calls,2);assert.equal(resets,1);
 calls=0;resets=0;
 await assert.rejects(recoverPagination(async()=>{calls++;throw new APIError(400,'pagination_expired');},()=>{resets++;return true;},signal),APIError);
 assert.equal(calls,2);assert.equal(resets,1);
 calls=0;resets=0;
 await assert.rejects(recoverPagination(async()=>{calls++;throw new APIError(400);},()=>{resets++;return true;},signal),APIError);
 assert.equal(calls,1);assert.equal(resets,0);
});
test('aborted tenant and missing cursor do not recover',async()=>{
 const c=new AbortController();c.abort();let resets=0;
 await assert.rejects(recoverPagination(async()=>{throw new APIError(400,'pagination_expired');},()=>{resets++;return true;},c.signal),APIError);
 assert.equal(resets,0);
 await assert.rejects(recoverPagination(async()=>{throw new APIError(400,'pagination_expired');},()=>false,new AbortController().signal),APIError);
});
test('only the authenticated pagination-expired error enables recovery',async()=>{
 const signal=new AbortController().signal;
 await assert.rejects(readJSON('/test',signal,async()=>new Response(JSON.stringify({schema_version:'dashboard.v1',error:{code:'pagination_expired'}}),{status:400,headers:{'content-type':'application/json'}})),e=>e.code==='pagination_expired');
 await assert.rejects(readJSON('/test',signal,async()=>new Response(JSON.stringify({schema_version:'other',error:{code:'pagination_expired'}}),{status:400,headers:{'content-type':'application/json'}})),e=>e.code===null);
});

test('history uses recorded times within the loaded page and preserves API input',()=>{
 const a={state:'completed',analyzed_at:'2026-10-10T12:00:00Z',snapshot_id:'b',analysis_id:'x'};
 const b={state:'failed',analyzed_at:'2026-10-12T12:00:00Z',snapshot_id:'a',analysis_id:'y'};
 const input=[a,b];assert.deepEqual(historyPage(input),[b,a]);assert.deepEqual(input,[a,b]);
 assert.deepEqual(historyPage(input,'failed'),[b]);assert.deepEqual(historyPage(input,'','2026-10-11'),[b]);
 assert.deepEqual(historyPage(input,'','invalid'),[]);
});
test('contact line never claims availability without a receipt',()=>{
 assert.equal(contactLine({enabled:false,contact_state:'on_schedule',last_contact_at:'2026-12-08T12:00:00+00:00'}),'Registro desativado');
 assert.equal(contactLine({enabled:true,contact_state:'never_received',last_contact_at:null}),'Nunca enviou · nenhum snapshot recebido');
 assert.match(contactLine({enabled:true,contact_state:'overdue',last_contact_at:'2026-12-08T12:00:00+00:00'}),/^Atrasado · último contato /);
 assert.match(contactLine({enabled:true,last_contact_at:null}),/^Não verificado/);
});
test('contact summary folds overdue and silent, absent metadata stays unknown',()=>{
 assert.equal(contactSummary({}),null);
 assert.deepEqual(contactSummary({contact_summary:{enabled_endpoints:5,on_schedule:2,overdue:1,silent:1,never_received:1,future:0}}),{enabled:5,onSchedule:2,late:2,never:1,future:0});
});
test('inventory observations never render a bare null',()=>{
 const base={source:'CIM/Win32_OperatingSystem',collection_error:null,value:null};
 assert.equal(observationValue({...base,field:'identity.hostname',status:'unknown',source:POLICY_SOURCE}),'Não coletado · grupo desativado na configuração do agente');
 assert.equal(observationValue({...base,field:'identity.hostname',status:'not_available'}),'Não informado pelo Windows');
 assert.equal(observationValue({...base,field:'inventory.cpu',status:'collection_failed',collection_error:'permission_denied'}),'Falha na coleta · permissão negada');
 assert.equal(observationValue({...base,field:'inventory.cpu',status:'not_applicable'}),'Não se aplica a este sistema');
 for(const status of ['unknown','not_available','collection_failed','not_applicable'])assert.doesNotMatch(observationValue({...base,field:'x',status}),/null|undefined/);
 for(const status of ['not_available','collection_failed','not_applicable'])assert.notEqual(label(status),status);
});
test('inventory values are readable and field paths are named',()=>{
 const ok=(field,value)=>observationValue({field,value,status:'ok',source:'s'});
 assert.equal(ok('inventory.ram_total_bytes',34202464256),`${(34202464256/1024**3).toLocaleString('pt-BR',{maximumFractionDigits:1})} GB`);
 assert.equal(ok('identity.uptime_seconds',83602),'23 h 13 min');
 assert.equal(ok('identity.uptime_seconds',3*86400+7200),'3 d 2 h');
 assert.equal(ok('inventory.interfaces[0].enabled',true),'Sim');
 assert.equal(ok('inventory.disks_status',1),'1 disco');
 assert.equal(ok('inventory.disks_status',2),'2 discos');
 assert.equal(ok('identity.windows_build','26300'),'26300');
 assert.equal(bytes(512),'512 B');assert.equal(duration(59),'0 min');
 assert.equal(fieldLabel('identity.hostname'),'Nome do computador');
 assert.equal(fieldLabel('inventory.disks[1].free_bytes'),'Disco 2 · espaço livre');
 assert.equal(fieldLabel('inventory.interfaces[0].description'),'Adaptador 1 · descrição');
 assert.equal(fieldLabel('inventory.unknown_field'),'inventory.unknown_field');
});
function memoryStorage(){const m=new Map();return {getItem:k=>m.get(k)??null,setItem:(k,v)=>m.set(k,String(v))};}
function bus(){const listeners=new Set();return ()=>{const own=new Set();return {addEventListener:(_,f)=>{own.add(f);listeners.add([own,f]);},removeEventListener:(_,f)=>{own.delete(f);},postMessage:data=>{for(const [set,f] of listeners) if(set!==own&&set.has(f)) f({data});}};};}
test('login survives reload and other open tabs but not closing every tab',async()=>{
 const never=()=>{throw new Error('peer asked');};
 const fresh=memoryStorage();
 assert.equal(await claimTab(fresh,{new_login:true},never),true);
 assert.equal(fresh.getItem(TAB_MARKER),'1');
 assert.equal(await claimTab(fresh,{new_login:false},never),true); // reload of the same tab
 const reopened=memoryStorage();
 assert.equal(await claimTab(reopened,{new_login:false},async()=>false),false);
 assert.equal(reopened.getItem(TAB_MARKER),null);
 const vouched=memoryStorage();
 assert.equal(await claimTab(vouched,{new_login:false},async()=>true),true);
 const broken={getItem(){throw new Error('denied');},setItem(){}};
 assert.equal(await claimTab(broken,{new_login:true},never),false);
});
test('only a marked open tab vouches for a new tab',async()=>{
 const channel=bus();const timers=[];
 const fakeTimer=(f)=>{timers.push(f);return timers.length;};
 const openTab=memoryStorage();openTab.setItem(TAB_MARKER,'1');
 tabPeer(channel(),openTab);
 assert.equal(await tabPeer(channel(),memoryStorage(),500,fakeTimer,()=>{}).ask(),true);
 const lonely=bus();const unmarked=memoryStorage();tabPeer(lonely(),unmarked);
 const pending=tabPeer(lonely(),memoryStorage(),500,fakeTimer,()=>{}).ask();
 timers.at(-1)();
 assert.equal(await pending,false);
 assert.equal(await tabPeer(null,memoryStorage()).ask(),false);
});
test('inventory profile groups each disk and adapter into one entry',()=>{
 const ok=(field,value)=>({field,value,status:'ok',source:'CIM'});
 const GB=1024**3;
 const profile=inventoryProfile([ok('identity.hostname','PC'),ok('identity.windows_edition','Windows 11 Pro'),ok('identity.windows_build','26100'),
  ok('inventory.disks_status',2),ok('inventory.disks[0].name','C:'),ok('inventory.disks[0].total_bytes',100*GB),ok('inventory.disks[0].free_bytes',5*GB),ok('inventory.disks[0].used_bytes',95*GB),
  ok('inventory.disks[1].name','D:'),ok('inventory.disks[1].total_bytes',200*GB),ok('inventory.disks[1].free_bytes',150*GB),
  ok('inventory.interfaces_status',2),ok('inventory.interfaces[0].name','Ethernet'),ok('inventory.interfaces[0].description','Realtek PCIe GbE Family Controller'),ok('inventory.interfaces[0].enabled',true),
  ok('inventory.interfaces[1].name','Wi-Fi'),{field:'inventory.interfaces[1].description',value:null,status:'collection_failed',collection_error:'timeout'},ok('inventory.interfaces[1].enabled',false)]);
 assert.equal(profile.hostname,'PC');assert.equal(windowsSummary(profile.windows),'Windows 11 Pro · build 26100');
 assert.equal(profile.disks.length,2);assert.equal(profile.diskCount,2);
 assert.deepEqual(profile.disks[0],{name:'C:',total:100*GB,free:5*GB,used:95*GB,percent:95,low:true});
 // used_bytes missing: derived from total-free, never invented when either side is missing.
 assert.equal(profile.disks[1].used,50*GB);assert.equal(profile.disks[1].percent,25);assert.equal(profile.disks[1].low,false);
 assert.deepEqual(profile.storage,{total:300*GB,free:155*GB,percent:48});
 assert.deepEqual(profile.adapters.map(a=>[a.name,a.type,a.enabled]),[['Ethernet','Ethernet',true],['Wi-Fi','Wi-Fi',false]]);
 assert.equal(profile.adapters[1].description,null);assert.equal(profile.activeAdapters,1);
 assert.equal(profile.gaps.length,1);assert.match(profile.gaps[0].value,/Falha na coleta · tempo esgotado/);
});
test('inventory profile keeps unknown sizes unknown and classifies adapter types',()=>{
 const profile=inventoryProfile([{field:'inventory.disks[0].name',value:'C:',status:'ok'},{field:'inventory.disks[0].total_bytes',value:null,status:'not_available'}]);
 assert.deepEqual(profile.disks[0],{name:'C:',total:null,free:null,used:null,percent:null,low:false});
 assert.equal(profile.storage,null);assert.equal(windowsSummary(profile.windows),null);
 assert.equal(adapterType('Conexão de Rede Bluetooth','Bluetooth Device (Personal Area Network)'),'Bluetooth');
 assert.equal(adapterType('Ethernet 2','Intel(R) Ethernet Controller I210'),'Ethernet');
 assert.equal(adapterType('Wi-Fi','Intel(R) Wi-Fi 6 AX200 160MHz'),'Wi-Fi');
 assert.equal(adapterType('Rede','Adaptador desconhecido'),'Outro');
 assert.equal(adapterType('Ethernet 2','VirtualBox Host-Only Ethernet Adapter'),'Virtual');
 assert.equal(label('complete'),'Completa');
 assert.equal(inventoryProfile(undefined).observations,0);
});
test('collection age is relative to the newest collected snapshot',()=>{
 const now=Date.parse('2026-12-09T12:00:00Z');
 assert.equal(ago('2026-12-09T11:48:00Z',now),'há 12 min');assert.equal(ago('2026-12-09T09:00:00Z',now),'há 3 h');
 assert.equal(ago('2026-12-05T12:00:00Z',now),'há 4 dias');assert.equal(ago(null,now),null);assert.equal(ago('2026-12-09T11:59:40Z',now),'agora há pouco');
 assert.equal(newestCollection([{inventory:{metadata:{completed_at:'2026-12-09T10:00:00Z'}}},{},{inventory:{metadata:{completed_at:'2026-12-09T11:00:00Z'}}}]),'2026-12-09T11:00:00Z');
 assert.equal(newestCollection([]),null);
});
const sec=(field,value,status='ok',extra={})=>({field,value,status,source:'test',observed_at:'2026-12-10T13:00:00+00:00',collection_error:null,...extra});
const healthy=()=>[sec('security.active_profiles[0]','Private'),sec('security.active_profiles_status',1),sec('security.defender_enabled',true),
  sec('security.defender_realtime_enabled',true),sec('security.defender_signature_version','1.421.5.0'),
  ...['Domain','Private','Public'].flatMap((n,i)=>[sec(`security.firewall_profiles[${i}].name`,n),sec(`security.firewall_profiles[${i}].enabled`,true)]),
  sec('security.firewall_status',3),sec('security.uac_enabled',true),sec('security.updates_last_install','2026-12-05T12:00:00+00:00'),sec('security.updates_service_state','Stopped'),
  sec('security.defender_signature_updated','2026-12-10T11:00:00+00:00'),sec('security.defender_tamper_protected',true),sec('security.bitlocker_system_drive',1),
  sec('security.secure_boot_enabled',true),sec('security.remote_desktop_enabled',false),sec('security.remote_desktop_nla',true),sec('security.reboot_pending',false),
  sec('security.guest_account_enabled',false),sec('security.admin_account_enabled',false),sec('security.smb1_enabled',false),
  sec('security.updates_pending_count',0),sec('security.updates_last_search','2026-12-10T11:00:00+00:00'),sec('security.defender_running_mode','Normal'),
  sec('security.uac_admin_prompt',5),sec('security.uac_secure_desktop',true),sec('security.updates_service_start','Manual'),
  sec('security.firewall_domain_inbound','Block'),sec('security.firewall_private_inbound','NotConfigured'),sec('security.firewall_public_inbound','Block'),
  sec('security.antivirus_status',1),sec('security.antivirus_products[0].name','Windows Defender'),sec('security.antivirus_products[0].enabled',true),
  sec('security.antivirus_products[0].up_to_date',true),sec('security.local_users_enabled',3),sec('security.local_admins_enabled',1)];
const evaluations=state=>['windows.defender.antivirus_enabled','windows.uac.enable_lua','windows.firewall.disabled_profiles'].map(k=>({evidence_kind:k,state,observations:[]}));
test('security controls show each Windows control state, not only findings',()=>{
  const r=securityControls({security_observations:healthy(),evaluations:evaluations('no_finding')});
  assert.deepEqual(r.controls.map(c=>c.id),['firewall','defender','updates','bitlocker','uac','secure_boot','remote_desktop','smb1','guest','antivirus','local_accounts']);
  assert.ok(r.controls.every(c=>c.tone==='ok'),JSON.stringify(r.controls.filter(c=>c.tone!=='ok')));
  assert.deepEqual([r.ok,r.alert,r.unknown],[11,0,0]);
  const [fw,def,upd,bl,uac,sb,rdp,smb,guest,av,acc]=r.controls;
  assert.equal(fw.status,'Ativado em todos os perfis');
  assert.deepEqual(fw.details,['Domínio: ativado · entrada bloqueada','Privado: ativado · entrada bloqueada','Público: ativado · entrada bloqueada','Rede em uso: Privada']);
  assert.deepEqual([av.status,av.details[0]],['Windows Defender ativo e atualizado','Windows Defender: ativo · atualizado']);
  assert.deepEqual([acc.status,acc.details.slice(0,2)],['3 contas ativas, 1 administradora',['Contas locais ativas: 3','Administradoras ativas: 1']]);
  assert.equal(fw.rule,'Regra avaliada · sem achado');
  assert.equal(def.status,'Antivírus ativo');
  assert.ok(def.details.includes('Versão das assinaturas: 1.421.5.0'));
  assert.ok(def.details.includes('Assinaturas de vírus atualizadas no dia da coleta'));
  assert.ok(def.details.includes('Proteção contra adulteração: ativada'));
  assert.deepEqual([bl.status,sb.status,rdp.status,smb.status,guest.status],['Ativada','Ativada','Desativada','Desativado','Desativadas']);
  assert.ok(upd.details.includes('Reinício pendente: não'));
  assert.ok(upd.details.includes('Disponíveis sem instalar: 0'));
  assert.ok(upd.details.some(d=>d.startsWith('Última busca do Windows: 10/12/2026')));
  assert.equal(uac.status,'Ativado');
  assert.equal(upd.status,'Atualização instalada há 5 dias');
  assert.ok(upd.details.some(d=>d.startsWith('Última instalação: 05/12/2026')));
  assert.ok(upd.details.some(d=>d.startsWith('Serviço Windows Update: parado no momento')));
  assert.match(upd.rule,/sem regra de achado/);
});
test('disabled controls are alerts and missing data is never shown as safe',()=>{
  const obs=healthy().map(o=>o.field==='security.firewall_profiles[2].enabled'?{...o,value:false}:o.field==='security.defender_realtime_enabled'?{...o,value:false}:
    o.field==='security.uac_enabled'?{...o,value:null,status:'collection_failed',collection_error:'permission_denied'}:
    o.field==='security.updates_last_install'?{...o,value:'2026-10-01T12:00:00+00:00'}:o.field==='security.bitlocker_system_drive'?{...o,value:2}:
    o.field==='security.remote_desktop_enabled'?{...o,value:true}:o.field==='security.remote_desktop_nla'?{...o,value:false}:o.field==='security.smb1_enabled'?{...o,value:true}:
    o.field==='security.guest_account_enabled'?{...o,value:true}:o.field==='security.secure_boot_enabled'?{...o,value:null,status:'not_available'}:
    o.field==='security.defender_signature_updated'?{...o,value:'2026-11-20T12:00:00+00:00'}:o);
  const r=securityControls({security_observations:obs,evaluations:[{evidence_kind:'windows.firewall.disabled_profiles',state:'finding'},{evidence_kind:'windows.uac.enable_lua',state:'missing'}]});
  const [fw,def,upd,bl,uac,sb,rdp,smb,guest]=r.controls;
  assert.deepEqual([fw.tone,fw.status,fw.rule],['alert','Desativado em 1 perfil','Regra avaliada · gerou achado']);
  assert.deepEqual([bl.tone,bl.status],['alert','Desativada']);
  assert.deepEqual([sb.tone,sb.status],['unknown','Não disponível neste computador (BIOS legado)']);
  assert.deepEqual([rdp.tone,rdp.status],['alert','Ativada sem autenticação prévia']);
  assert.ok(rdp.details.includes('Autenticação no nível da rede (NLA): não exigida'));
  assert.deepEqual([smb.tone,guest.tone],['alert','alert']);
  assert.ok(def.details.includes('Assinaturas de vírus atualizadas há 20 dias'));
  assert.deepEqual([def.tone,def.status],['alert','Antivírus ativo, proteção em tempo real desligada']);
  assert.deepEqual([uac.tone,uac.status,uac.rule],['unknown','Falha na coleta · permissão negada','Regra não avaliada · Ausente']);
  assert.equal(upd.tone,'alert');assert.ok(70>UPDATE_ATTENTION_DAYS);
  assert.equal(upd.status,'Sem instalar atualizações há 70 dias');
});
test('a pending restart or old signatures turn an otherwise healthy control into attention',()=>{
  const obs=healthy().map(o=>o.field==='security.reboot_pending'?{...o,value:true}:o.field==='security.defender_signature_updated'?{...o,value:'2026-11-01T12:00:00+00:00'}:o);
  const r=securityControls({security_observations:obs});
  const def=r.controls.find(c=>c.id==='defender'),upd=r.controls.find(c=>c.id==='updates');
  assert.deepEqual([def.tone,def.status],['alert','Antivírus ativo, assinaturas de 39 dias atrás']);
  assert.deepEqual([upd.tone,upd.status],['alert','Reinício pendente para concluir atualizações']);

  const rb=securityControls({security_observations:healthy().map(o=>o.field==='security.reboot_pending'?{...o,value:true}:o.field==='security.updates_pending_count'?{...o,value:4}:o)}).controls.find(c=>c.id==='updates');
  assert.equal(rb.status,'Reinício pendente e 4 atualizações sem instalar');
  const avail=securityControls({security_observations:healthy().map(o=>o.field==='security.updates_pending_count'?{...o,value:3}:o)}).controls.find(c=>c.id==='updates');
  assert.deepEqual([avail.tone,avail.status],['alert','3 atualizações disponíveis sem instalar']);
  const tweak=(f,v)=>securityControls({security_observations:[...healthy().filter(o=>o.field!==f),sec(f,v)]}).controls;
  const upd2=tweak('security.updates_service_start','Disabled').find(c=>c.id==='updates');
  assert.deepEqual([upd2.tone,upd2.status],['alert','Serviço Windows Update desativado']);
  const upd3=tweak('security.updates_paused_until','2026-12-20T13:00:00+00:00').find(c=>c.id==='updates');
  assert.deepEqual([upd3.tone,upd3.status],['alert','Atualizações pausadas até 20/12/2026']);
  assert.equal(tweak('security.updates_paused_until','2026-12-01T00:00:00+00:00').find(c=>c.id==='updates').tone,'ok');
  const def2=tweak('security.defender_running_mode','Passive Mode').find(c=>c.id==='defender');
  assert.deepEqual([def2.tone,def2.status],['alert','Em modo passivo: outro antivírus está no controle']);
  const uac2=tweak('security.uac_admin_prompt',0).find(c=>c.id==='uac');
  const g=tweak('security.admin_account_enabled',true).find(c=>c.id==='guest');
  assert.deepEqual([g.tone,g.status],['alert','Administrador interno ativado']);
  // Yesterday's signatures are 1 day old even if fewer than 24 h passed.
  const d=tweak('security.defender_signature_updated','2026-12-09T13:33:10+00:00').find(c=>c.id==='defender');
  assert.ok(d.details.includes('Assinaturas de vírus atualizadas há 1 dia'),JSON.stringify(d.details));
  assert.deepEqual([uac2.tone,uac2.status],['alert','Ativado, mas administradores não recebem confirmação']);
});
test('each card shows the outcome and worst severity of the rules behind it',()=>{
  const kinds=['windows.defender.antivirus_enabled','windows.defender.protection','windows.uac.enable_lua','windows.uac.admin_prompt',
    'windows.firewall.disabled_profiles','windows.updates.status','windows.bitlocker.system_drive','windows.secure_boot.enabled',
    'windows.remote_desktop.exposure','windows.smb1.enabled','windows.accounts.builtin'];
  const id=k=>'posture.'+k.replaceAll('.','_');
  const hits={'windows.bitlocker.system_drive':'Alta','windows.updates.status':'Baixa'};
  const r=securityControls({security_observations:healthy(),
    evaluations:kinds.map(k=>({evidence_kind:k,rule_id:id(k),state:k in hits?'finding':k==='windows.defender.protection'?'missing':'no_finding',observations:[]})),
    findings:Object.entries(hits).map(([k,severity])=>({rule_id:id(k),severity}))});
  const by=Object.fromEntries(r.controls.map(c=>[c.id,c.rule]));
  assert.equal(by.bitlocker,'Regra avaliada · gerou achado (gravidade Alta)');
  assert.equal(by.updates,'Regra avaliada · gerou achado (gravidade Baixa)');
  assert.equal(by.defender,'Regra não avaliada por completo · Ausente');
  for (const c of ['firewall','uac','secure_boot','remote_desktop','smb1','guest']) assert.equal(by[c],'Regra avaliada · sem achado',c);
  // An analysis from before these rules keeps the indicative text.
  const old=securityControls({security_observations:healthy(),evaluations:evaluations('no_finding')});
  assert.equal(old.controls.find(c=>c.id==='bitlocker').rule,'Indicativo · análise anterior sem regra de achado');
});
test('older analyses without security observations fall back to rule evidence',()=>{
  const r=securityControls({evaluations:[{evidence_kind:'windows.defender.antivirus_enabled',state:'no_finding',observations:[sec('security.defender_enabled',true)]}]});
  assert.equal(r.controls[1].status,'Antivírus ativo');assert.equal(r.controls[1].tone,'unknown');
  assert.ok(r.controls.filter(c=>c.id!=='defender').every(c=>c.tone==='unknown'));
  assert.equal(r.controls.find(c=>c.id==='bitlocker').status,'Não verificado · requer o agente atualizado');
  assert.ok(securityControls(null).controls.every(c=>c.tone==='unknown'));
});
test('schema 1.2 controls: inbound firewall default, antivirus from Security Center and local administrators',()=>{
  const tweak=(changes,drop=[])=>securityControls({security_observations:[...healthy().filter(o=>!(o.field in changes)&&!drop.includes(o.field)),
    ...Object.entries(changes).map(([f,v])=>Array.isArray(v)?sec(f,...v):sec(f,v))]}).controls;
  const byId=(list,id)=>list.find(c=>c.id===id);
  const fw=byId(tweak({'security.firewall_public_inbound':'Allow'}),'firewall');
  assert.deepEqual([fw.tone,fw.status],['alert','Entrada liberada por padrão: Público']);
  assert.ok(fw.details.includes('Público: ativado · entrada liberada'));
  // An older agent (schema 1.1) has no inbound fields: the card stays as before.
  const old=byId(tweak({},['security.firewall_domain_inbound','security.firewall_private_inbound','security.firewall_public_inbound']),'firewall');
  assert.deepEqual([old.tone,old.details[0]],['ok','Domínio: ativado']);
  // No active antivirus, outdated signatures, none registered, Windows Server.
  assert.deepEqual((({tone,status})=>[tone,status])(byId(tweak({'security.antivirus_products[0].enabled':false}),'antivirus')),['alert','Nenhum antivírus ativo']);
  assert.deepEqual((({tone,status})=>[tone,status])(byId(tweak({'security.antivirus_products[0].up_to_date':false}),'antivirus')),['alert','Assinaturas desatualizadas: Windows Defender']);
  const none=byId(tweak({'security.antivirus_status':0},['security.antivirus_products[0].name','security.antivirus_products[0].enabled','security.antivirus_products[0].up_to_date']),'antivirus');
  assert.deepEqual([none.tone,none.status],['alert','Nenhum antivírus registrado']);
  const server=byId(tweak({'security.antivirus_status':[null,'not_available']},['security.antivirus_products[0].name','security.antivirus_products[0].enabled','security.antivirus_products[0].up_to_date']),'antivirus');
  assert.deepEqual([server.tone,server.status],['unknown','Não disponível neste Windows (sem Central de Segurança)']);
  // A third-party antivirus in control: Defender passive or off is expected, not attention.
  const third={'security.antivirus_status':2,'security.antivirus_products[0].enabled':false,'security.antivirus_products[1].name':'Fictional AV',
    'security.antivirus_products[1].enabled':true,'security.antivirus_products[1].up_to_date':true,'security.defender_running_mode':'Passive Mode'};
  const list=tweak(third);
  assert.deepEqual((({tone,status})=>[tone,status])(byId(list,'defender')),['ok','Em modo passivo: Fictional AV protege o computador']);
  assert.deepEqual((({tone,status})=>[tone,status])(byId(list,'antivirus')),['ok','Fictional AV ativo e atualizado']);
  assert.ok(byId(list,'antivirus').details.includes('Windows Defender: desligado · atualizado'));
  const off=byId(tweak({...third,'security.defender_enabled':false}),'defender');
  assert.deepEqual([off.tone,off.status],['ok','Desativado: Fictional AV protege o computador']);
  // ...but not when that antivirus is itself out of date.
  assert.equal(byId(tweak({...third,'security.antivirus_products[1].up_to_date':false}),'defender').tone,'alert');
  // Local administrators.
  const acc=byId(tweak({'security.local_admins_enabled':2}),'local_accounts');
  assert.deepEqual([acc.tone,acc.status],['alert','2 contas administradoras ativas']);
  assert.ok(acc.details.includes('Deixe uma só conta administradora e use contas comuns no dia a dia'));
  assert.equal(byId(tweak({'security.local_users_enabled':1,'security.local_admins_enabled':0}),'local_accounts').status,'1 conta ativa, nenhuma administradora');
  const legacy=byId(tweak({},['security.local_users_enabled','security.local_admins_enabled']),'local_accounts');
  assert.deepEqual([legacy.tone,legacy.status],['unknown','Não verificado · requer o agente atualizado']);
});

// The PDF report (backend/dashboard_report.py) mirrors securityControls(); both sides check this file.
test('PDF report parity fixture matches the security cards',()=>{
 const parity=JSON.parse(readFileSync(new URL('../tests/fixtures/security_controls_parity.json',import.meta.url),'utf8'));
 assert.ok(parity.cases.length>=10);
 const utc=new Date(0).getTimezoneOffset()===0;
 for(const c of parity.cases){
  const r=securityControls(c.analysis);
  assert.deepEqual(r.controls.map(x=>[x.id,x.tone,x.status]),c.expected.controls.map(x=>[x.id,x.tone,x.status]),c.name);
  assert.deepEqual([r.ok,r.alert,r.unknown],[c.expected.ok,c.expected.alert,c.expected.unknown],c.name);
  // Details carry local dates: compared exactly where the fixture was generated (UTC, as in CI).
  if(utc) assert.deepEqual(r.controls.map(x=>x.details),c.expected.controls.map(x=>x.details),c.name);
 }
});
test('report path carries only the company name and the viewer offset',()=>{
 const id='11111111-2222-4333-8444-555555555555';
 assert.equal(reportPath(id,'',-180),`/dashboard/v1/clients/${id}/report?utc_offset=-180`);
 assert.equal(reportPath(id,'  Padaria São João & Cia  ',0),`/dashboard/v1/clients/${id}/report?company=Padaria+S%C3%A3o+Jo%C3%A3o+%26+Cia&utc_offset=0`);
 assert.equal(new URL(reportPath(id,'x'.repeat(200),60),'https://h').searchParams.get('company').length,80);
 assert.equal(reportPath(id,'',9999),`/dashboard/v1/clients/${id}/report`);
 assert.deepEqual([...REPORT_PERMISSIONS],['endpoints:read','inventory:read','analyses:read']);
});
test('report download accepts only a bounded PDF with the server file name',async()=>{
 const pdf=(body='%PDF-1.4 x',headers={})=>async()=>new Response(body,{status:200,headers:{'content-type':'application/pdf','content-disposition':'attachment; filename="relatorio-seguranca-acme-20261210.pdf"',...headers}});
 const signal=new AbortController().signal;
 const ok=await fetchReport('/r',signal,pdf());
 assert.equal(ok.filename,'relatorio-seguranca-acme-20261210.pdf');
 assert.equal(await ok.blob.text(),'%PDF-1.4 x');
 assert.equal((await fetchReport('/r',signal,pdf(undefined,{'content-disposition':'attachment; filename="../evil.exe"'}))).filename,'relatorio-seguranca.pdf');
 for(const fetcher of [pdf('<html>'),pdf(undefined,{'content-type':'text/html'}),async()=>new Response('{}',{status:200,headers:{'content-type':'application/json'}})])
  await assert.rejects(fetchReport('/r',signal,fetcher),e=>e instanceof APIError&&e.status===503);
 for(const status of [401,404,503])
  await assert.rejects(fetchReport('/r',signal,async()=>new Response('{}',{status,headers:{'content-type':'application/json'}})),e=>e instanceof APIError&&e.status===status);
});
// Minimal DOM: matches tag names, .class and [attribute] selectors, enough for the
// interaction keys. The drawer is rebuilt by every 10 s refresh and must keep its scroll.
function fakeTree(scrollTop=0) {
 const node=(tag,attrs={},...children)=>({tagName:tag.toUpperCase(),id:attrs.id??'',className:attrs.class??'',dataset:{},scrollTop:0,scrollLeft:0,children,
  getAttribute:name=>attrs[name]??null,hasAttribute(name){return name==='data-interaction-key'?'interactionKey' in this.dataset:name in attrs;},textContent:attrs.text??''});
 const drawer=node('section',{id:'device-profile',class:'surface device-profile','data-keep-scroll':''},node('button',{id:'close-detail',text:'Fechar'}));
 drawer.scrollTop=scrollTop;
 const list=node('section',{class:'surface list-panel'},node('button',{text:'DESKTOP'}));
 const all=[drawer,...drawer.children,list,...list.children];
 const matches=(n,sel)=>sel.split(',').some(part=>part.startsWith('.')?n.className.split(' ').includes(part.slice(1)):part.startsWith('[')?n.hasAttribute(part.slice(1,-1)):n.tagName===part.toUpperCase());
 const root={ownerDocument:{activeElement:null},contains:()=>false,querySelectorAll:sel=>all.filter(n=>matches(n,sel))};
 return {root,drawer};
}
test('inventory drawer keeps its scroll position when the refresh rebuilds it',()=>{
 assert.ok(INTERACTION_SELECTOR.split(',').includes('[data-keep-scroll]'));
 const old=fakeTree(400);
 restoreInteraction(old.root,{focus:null,open:[],scroll:[]});
 const state=captureInteraction(old.root);
 assert.deepEqual(state.scroll,[['id:device-profile|0',0,400]]);
 const rebuilt=fakeTree(0);
 restoreInteraction(rebuilt.root,state);
 assert.equal(rebuilt.drawer.scrollTop,400);
});
test('network change events read as one sentence each',()=>{
 assert.equal(networkEventText({kind:'new_device',ip:'192.168.0.50',detail:{hostname:null,vendor:'Fabricante X'}}),'Dispositivo novo na rede: 192.168.0.50 · Fabricante X');
 assert.equal(networkEventText({kind:'port_opened',ip:'192.168.0.1',detail:{port:22}}),'192.168.0.1: porta 22 abriu');
 assert.equal(networkEventText({kind:'ip_changed',ip:'192.168.0.41',detail:{before:'192.168.0.40',after:'192.168.0.41'}}),'Mudou de IP: 192.168.0.40 para 192.168.0.41');
 assert.equal(networkEventText({kind:'hostname_changed',ip:'192.168.0.10',detail:{before:'A',after:'B'}}),'192.168.0.10 mudou de nome: A para B');
 assert.equal(networkEventText({kind:'back_online',ip:'192.168.0.9',detail:{}}),'192.168.0.9 voltou a responder');
 assert.match(networkEventText({kind:'went_offline',ip:'192.168.0.9',detail:{last_seen_at:'2026-12-09T12:00:00+00:00'}}),/^192\.168\.0\.9 parou de responder \(visto por último .+\)$/);
 assert.equal(networkEventText({kind:'port_closed',ip:'192.168.0.1',detail:{port:80}}),'192.168.0.1: porta 80 fechou');
 assert.equal(networkEventText({kind:'unknown',ip:'192.168.0.1'}),'192.168.0.1: mudança registrada');
});

test('network v2 services and identification read as observed facts', () => {
  const d={open_ports:[22,443,6379],device_type:'Linux/Unix provável',type_confidence:75,os_hint:'Linux (Ubuntu)',os_confidence:82,
    services:[{port:22,name:'SSH',product:'OpenSSH 8.9p1 (Ubuntu)',detail:null,flags:[]},{port:443,name:'HTTPS',product:null,detail:'TLSv1.2',flags:['cert_self_signed','tls','tls_legacy']}]};
  assert.deepEqual(serviceLines(d),['22 · OpenSSH 8.9p1 (Ubuntu)','443 · HTTPS · certificado autoassinado, aceita TLS antigo (1.0/1.1)','6379']);
  assert.deepEqual(identificationLines(d),['Linux/Unix provável (75%)','Sistema: Linux (Ubuntu) (82%)']);
  // network_scan.v1 devices: no confidence, no services; nothing is invented.
  assert.deepEqual(serviceLines({open_ports:[80]}),['80']);
  assert.deepEqual(identificationLines({device_type:null,os_hint:'Provável Windows',os_confidence:null}),['Sistema: Provável Windows']);
  assert.deepEqual(identificationLines({}),['—']);
});

test('network findings summary picks the worst severity and says where', () => {
  assert.equal(deviceFindingSummary({findings:[]}),null);
  assert.deepEqual(deviceFindingSummary({findings:[{severity:'Média'},{severity:'Alta'},{severity:'Informativa'}]}),{count:3,worst:'Alta',text:'3 achados'});
  assert.equal(deviceFindingSummary({findings:[{severity:'Baixa'}]}).text,'1 achado');
  assert.equal(networkFindingWhere({hostname:'NAS',ip:'192.168.0.5',port:443}),'NAS · 192.168.0.5 · porta 443');
  assert.equal(networkFindingWhere({hostname:null,ip:'192.168.0.9',port:null}),'192.168.0.9');
});

test('network categories, filters and keys', () => {
  const items=[
    {ip:'192.168.0.1',mac:'aa:00:00:00:00:01',device_type:'Roteador (gateway da rede)',vendor:'Nokia',os_hint:null,presence:'online',findings:[{severity:'Informativa'}]},
    {ip:'192.168.0.10',mac:'aa:00:00:00:00:0a',device_type:'Windows provável',vendor:'Micro-Star',os_hint:'Windows',presence:'online',hostname:'RECEPCAO-01',findings:[{severity:'Alta'}]},
    {ip:'192.168.0.20',mac:null,device_type:'Impressora de rede provável',vendor:'HP',os_hint:null,presence:'offline',findings:[]},
    {ip:'192.168.0.41',mac:'3e:00:00:00:00:01',device_type:'Celular ou tablet provável (MAC privado)',vendor:null,os_hint:'Android',active:false,findings:[]},
    {ip:'192.168.0.50',mac:'8c:00:00:00:00:03',device_type:'TV ou aparelho de mídia provável',vendor:'Samsung',presence:'online',findings:[]},
    {ip:'192.168.0.60',device_type:'Dispositivo de rede não classificado',presence:'online'}];
  assert.deepEqual(items.map(networkCategory),['Roteador ou Wi-Fi','Computador','Impressora','Celular ou tablet','TV ou mídia','Outro']);
  assert.equal(networkKey(items[2]),'ip:192.168.0.20');
  assert.equal(networkKey(items[0]),'aa:00:00:00:00:01');
  const values=networkFilterValues(items);
  assert.deepEqual(values.vendors,['HP','Micro-Star','Nokia','Samsung']);
  assert.deepEqual(values.systems,['Android','Não identificado','Windows']);
  const ips=f=>filterNetworkDevices(items,f).map(d=>d.ip);
  assert.equal(ips({}).length,6);
  assert.deepEqual(ips({category:'Impressora'}),['192.168.0.20']);
  assert.deepEqual(ips({presence:'no_response'}),['192.168.0.41']);
  assert.deepEqual(ips({severity:'Alta'}),['192.168.0.10']);
  assert.deepEqual(ips({severity:'Informativa'}),['192.168.0.1','192.168.0.10']);
  assert.deepEqual(ips({severity:'none'}),['192.168.0.20','192.168.0.41','192.168.0.50','192.168.0.60']);
  assert.deepEqual(ips({query:'recepcao'}),['192.168.0.10']);
  assert.deepEqual(ips({os:'Não identificado',vendor:'Nokia'}),['192.168.0.1']);
});
// Overview score, exposure, recommendations and the trend annotation.
const withBitlockerOff=(id,extra=[])=>({endpoint_id:id,name:id.toUpperCase(),analysis:{currentness:'current',freshness:'fresh',effective_state:'completed',
  security_observations:healthy().map(o=>o.field==='security.bitlocker_system_drive'?{...o,value:2}:o).concat(extra),
  evaluations:[{evidence_kind:'windows.bitlocker.system_drive',rule_id:'r.bitlocker',state:'finding',observations:[]}],
  findings:[{rule_id:'r.bitlocker',severity:'Alta',title:'BitLocker desligado'}]}});
const clean=id=>({endpoint_id:id,name:id,analysis:{currentness:'current',freshness:'fresh',effective_state:'completed',security_observations:healthy(),evaluations:[],findings:[]}});
test('posture counts approved over evaluated checks and keeps unverified apart',()=>{
  const rows=[withBitlockerOff('a'),clean('b'),{endpoint_id:'c',analysis:null}];
  const p=postureCounts(rows);
  assert.equal(p.computers,2);assert.equal(p.ok+p.alert+p.unknown,22);assert.equal(p.alert,1);
  assert.equal(p.score,Math.round(p.ok*100/(p.ok+p.alert)));
  assert.equal(postureCounts([]).score,null);
});
test('the delta needs a score today and on an earlier day',()=>{
  assert.equal(scoreDelta([{date:'1',score:80},{date:'2',score:null},{date:'3',score:89}]),9);
  assert.equal(scoreDelta([{date:'1',score:80},{date:'2',score:null}]),null);
  assert.equal(scoreDelta([{date:'1',score:80}]),null);
});
test('exposure follows the most severe current finding, and missing analysis is its own bucket',()=>{
  const rows=[withBitlockerOff('a'),clean('b'),{endpoint_id:'c'},{endpoint_id:'d',analysis:{findings:[{severity:'Informativa'}]}}];
  assert.deepEqual(exposureCounts(rows),{high:1,medium:0,low:1,none:1,unanalysed:1});
  assert.deepEqual(findingCounts(rows),{'Crítica':0,'Alta':1,'Média':0,'Baixa':0,'Informativa':1});
});
test('recommendations group computers per control with severity, gain and age',()=>{
  const rows=[withBitlockerOff('a'),withBitlockerOff('b'),clean('c')];
  const list=topRecommendations(rows,{evaluated:40,today:'2026-12-13',windowDays:7,
    openSince:[{endpoint_id:'a',control_id:'bitlocker',since:'2026-12-11',before_window:false},{endpoint_id:'b',control_id:'bitlocker',since:'2026-12-12',before_window:false}]});
  assert.equal(list.length,1);
  const [r]=list;
  assert.equal(r.title,'Ligar o BitLocker no disco do sistema');assert.equal(r.severity,'Alta');
  assert.deepEqual(r.devices.map(d=>d.endpoint_id),['a','b']);assert.equal(r.gain,5);
  assert.equal(r.sinceText,'Aberta há 2 dias');
  assert.equal(openSinceText({since:'2026-12-13'},'2026-12-13',7),'Nova hoje');
  assert.equal(openSinceText({since:'2026-12-12'},'2026-12-13',7),'Aberta desde ontem');
  assert.equal(openSinceText({since:'2026-12-07',before_window:true},'2026-12-13',7),'Há 7 dias ou mais');
  assert.equal(openSinceText(null,'2026-12-13',7),'Sem histórico');
  assert.equal(topRecommendations(rows)[0].gain,null);
});
test('changes read as one sentence and the steepest fall is annotated with its cause',()=>{
  assert.equal(postureEventText({control_id:'uac',change:'alert'},'FINANCEIRO-01'),'UAC em atenção em FINANCEIRO-01');
  assert.equal(postureEventText({control_id:'smb1',change:'ok'},'RECEPCAO'),'SMBv1 voltou ao normal em RECEPCAO');
  const series=[{date:'d1',score:90},{date:'d2',score:85},{date:'d3',score:null},{date:'d4',score:70},{date:'d5',score:95}];
  const drop=biggestDrop(series,[{date:'d4',change:'alert',control_id:'uac'}]);
  assert.equal(drop.date,'d2');assert.equal(drop.event,null);
  assert.equal(biggestDrop([{date:'a',score:90},{date:'b',score:70}],[{date:'b',change:'alert',control_id:'uac'}]).event.control_id,'uac');
  assert.equal(biggestDrop([{date:'a',score:70},{date:'b',score:90}],[]),null);
});
test('network map: node status follows the worst finding, then presence',()=>{
  assert.equal(networkNodeStatus({findings:[{severity:'Baixa'},{severity:'Alta'}]}),'high');
  assert.equal(networkNodeStatus({findings:[{severity:'Média'}],presence:'offline'}),'medium');
  assert.equal(networkNodeStatus({presence:'online'}),'ok');
  assert.equal(networkNodeStatus({active:true}),'ok');
  assert.equal(networkNodeStatus({presence:'no_response'}),'offline');
});
test('network map: recent means first seen within 7 days of the scan',()=>{
  const ref='2026-12-13T12:00:00Z';
  assert.equal(isRecentDevice({first_seen_at:'2026-12-10T00:00:00Z'},ref),true);
  assert.equal(isRecentDevice({first_seen_at:'2026-12-01T00:00:00Z'},ref),false);
  assert.equal(isRecentDevice({first_seen_at:'2026-12-14T00:00:00Z'},ref),false);
  assert.equal(isRecentDevice({},ref),false);
  const items0=[{first_seen_at:'2026-12-09T10:00:00Z'},{first_seen_at:'2026-12-09T10:20:00Z'},{first_seen_at:'2026-12-12T08:00:00Z'}];
  const base=networkBaseline(items0);assert.equal(base,'2026-12-09T10:00:00.000Z');
  assert.deepEqual(items0.map(d=>isRecentDevice(d,ref,base)),[false,false,true]);
  assert.equal(networkBaseline([]),null);
  const items=[{ip:'1',first_seen_at:'2026-12-12T00:00:00Z'},{ip:'2',first_seen_at:'2026-11-01T00:00:00Z'}];
  assert.deepEqual(filterNetworkDevices(items,{recent:true,reference:ref}).map(d=>d.ip),['1']);
});
test('network map: counts per type and exposed services by group',()=>{
  const items=[{device_type:'Roteador',open_ports:[80,53]},{device_type:'Computador Windows',open_ports:[445,135,3306]},
    {device_type:'Impressora',open_ports:[9100,80]},{device_type:'Celular Android',open_ports:[]}];
  const counts=networkCategoryCounts(items);
  assert.deepEqual(Object.keys(counts),[...NETWORK_MAP_GROUPS]);
  assert.equal(counts['Computador'],1);assert.equal(counts['Celular ou tablet'],1);assert.equal(counts['Outro'],0);
  const rows=Object.fromEntries(exposedServices(items).map(r=>[r.name,r.devices]));
  assert.equal(rows['Páginas web (HTTP/HTTPS)'],2);assert.equal(rows['Bancos de dados'],1);assert.equal(rows['Outras portas'],1);
  assert.equal(rows['Acesso remoto'],undefined);
});
test('network map: gateway in the middle, groups around it, nothing overlaps',()=>{
  const items=[{ip:'192.168.1.1',role:'gateway',device_type:'Roteador'},
    ...Array.from({length:5},(_,i)=>({ip:`192.168.1.${10+i}`,device_type:'Computador Windows'})),
    {ip:'192.168.1.30',device_type:'Impressora'},{ip:'192.168.1.40',device_type:'Celular Android'}];
  const map=networkMapLayout(items);
  assert.equal(map.gateway.ip,'192.168.1.1');
  assert.equal(map.nodes.length,7);
  assert.deepEqual(map.hubs.map(h=>[h.category,h.count]),[['Computador',5],['Impressora',1],['Celular ou tablet',1]]);
  const pos=new Set(map.nodes.map(n=>`${n.x},${n.y}`));assert.equal(pos.size,7);
  for(const n of map.nodes)assert.ok(Math.hypot(n.x,n.y)>100,'node too close to the gateway');
  const [x,y,w,h]=map.viewBox;
  for(const n of map.nodes)assert.ok(n.x>x&&n.x<x+w&&n.y>y&&n.y<y+h);
  assert.equal(map.nodes.find(n=>n.d.ip==='192.168.1.30').grouped,false);
  const pcs=map.hubs[0];assert.ok(pcs.frame);
  for(const n of map.nodes.filter(n=>n.category==='Computador'))assert.ok(n.x>pcs.frame.x&&n.x<pcs.frame.x+pcs.frame.w&&n.y>pcs.frame.y&&n.y<pcs.frame.y+pcs.frame.h);
  assert.ok(Math.abs(pcs.x-(pcs.frame.x+pcs.frame.w))<=1||Math.abs(pcs.y-pcs.frame.y)<=1||Math.abs(pcs.y-(pcs.frame.y+pcs.frame.h))<=1,'line ends on the frame edge');
  assert.deepEqual(networkMapLayout([]).nodes,[]);
});
