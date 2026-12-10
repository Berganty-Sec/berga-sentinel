// Regenerates security_controls_parity.json from securityControls() in frontend/core.js.
// Run after changing the cards, then mirror the change in backend/dashboard_report.py:
//   TZ=UTC node tests/fixtures/security_controls_parity.mjs
// core.test.mjs and tests/test_dashboard_report.py both check the JSON. The rule line of
// each card is not part of the PDF, so it is not mirrored.
if(new Date(0).getTimezoneOffset()!==0) throw new Error('Run with TZ=UTC');
import {securityControls} from '../../frontend/core.js';
import {writeFileSync} from 'node:fs';
const AT='2026-12-10T12:00:00+00:00', SRC='PowerShell/Get-MpComputerStatus';
const o=(field,value,status='ok',extra={})=>({field,value,status,source:extra.source??SRC,observed_at:extra.observed_at??AT,error:extra.error??null});
const base=(over={})=>{
  const f={
    'security.firewall_status':o('security.firewall_status',3),
    'security.firewall_profiles[0].name':o('security.firewall_profiles[0].name','Domain'),
    'security.firewall_profiles[0].enabled':o('security.firewall_profiles[0].enabled',true),
    'security.firewall_profiles[1].name':o('security.firewall_profiles[1].name','Private'),
    'security.firewall_profiles[1].enabled':o('security.firewall_profiles[1].enabled',true),
    'security.firewall_profiles[2].name':o('security.firewall_profiles[2].name','Public'),
    'security.firewall_profiles[2].enabled':o('security.firewall_profiles[2].enabled',true),
    'security.active_profiles_status':o('security.active_profiles_status',1),
    'security.active_profiles[0]':o('security.active_profiles[0]','Private'),
    'security.defender_enabled':o('security.defender_enabled',true),
    'security.defender_realtime_enabled':o('security.defender_realtime_enabled',true),
    'security.defender_signature_version':o('security.defender_signature_version','1.421.1234.0'),
    'security.uac_enabled':o('security.uac_enabled',true),
    'security.updates_service_state':o('security.updates_service_state','Running'),
    'security.updates_last_install':o('security.updates_last_install','2026-12-03T12:00:00+00:00'),
  };
  const hardening={
    'security.defender_signature_updated':o('security.defender_signature_updated','2026-12-09T12:00:00+00:00'),
    'security.defender_tamper_protected':o('security.defender_tamper_protected',true),
    'security.defender_running_mode':o('security.defender_running_mode','Normal'),
    'security.bitlocker_system_drive':o('security.bitlocker_system_drive',1),
    'security.secure_boot_enabled':o('security.secure_boot_enabled',true),
    'security.remote_desktop_enabled':o('security.remote_desktop_enabled',false),
    'security.remote_desktop_nla':o('security.remote_desktop_nla',true),
    'security.reboot_pending':o('security.reboot_pending',false),
    'security.guest_account_enabled':o('security.guest_account_enabled',false),
    'security.admin_account_enabled':o('security.admin_account_enabled',false),
    'security.smb1_enabled':o('security.smb1_enabled',false),
    'security.updates_pending_count':o('security.updates_pending_count',0),
    'security.updates_last_search':o('security.updates_last_search','2026-12-10T11:00:00+00:00'),
    'security.uac_admin_prompt':o('security.uac_admin_prompt',5),
    'security.uac_secure_desktop':o('security.uac_secure_desktop',true),
    'security.updates_service_start':o('security.updates_service_start','Manual'),
    'security.updates_paused_until':o('security.updates_paused_until',null,'not_available'),
  };
  const coverage={
    'security.firewall_domain_inbound':o('security.firewall_domain_inbound','Block'),
    'security.firewall_private_inbound':o('security.firewall_private_inbound','NotConfigured'),
    'security.firewall_public_inbound':o('security.firewall_public_inbound','Block'),
    'security.local_users_enabled':o('security.local_users_enabled',3),
    'security.local_admins_enabled':o('security.local_admins_enabled',1),
    'security.antivirus_status':o('security.antivirus_status',1),
    'security.antivirus_products[0].name':o('security.antivirus_products[0].name','Windows Defender'),
    'security.antivirus_products[0].enabled':o('security.antivirus_products[0].enabled',true),
    'security.antivirus_products[0].up_to_date':o('security.antivirus_products[0].up_to_date',true),
  };
  const all={...f,...(over.legacy?{}:hardening),...(over.legacy||over.v11?{}:coverage)};
  for(const [k,v] of Object.entries(over.set??{})) all[k]=v===undefined?undefined:(v&&typeof v==='object'&&'status' in v?{field:k,source:SRC,observed_at:AT,error:null,...v}:o(k,v));
  for(const k of over.drop??[]) delete all[k];
  return {security_observations:Object.values(all).filter(Boolean).sort((a,b)=>a.field<b.field?-1:1),evaluations:over.evaluations??[]};
};
const cases=[
  ['tudo_ok',base()],
  ['pc_do_dono_bitlocker_reinicio_pendencias',base({set:{'security.bitlocker_system_drive':2,'security.reboot_pending':true,'security.updates_pending_count':4}})],
  ['agente_antigo_1_0',base({legacy:true})],
  ['firewall_publico_desligado_defender_passivo',base({set:{'security.firewall_profiles[2].enabled':false,'security.active_profiles[0]':'Public','security.defender_running_mode':'Passive Mode'}})],
  ['defender_tempo_real_assinaturas_adulteracao',base({set:{'security.defender_realtime_enabled':false,'security.defender_signature_updated':'2026-11-30T12:00:00+00:00','security.defender_tamper_protected':false}})],
  ['assinaturas_antigas_so',base({set:{'security.defender_signature_updated':'2026-11-30T12:00:00+00:00'}})],
  ['uac_silencioso_boot_legado_rdp_smb_contas',base({set:{'security.uac_admin_prompt':0,'security.uac_secure_desktop':false,'security.secure_boot_enabled':{value:null,status:'not_available'},'security.remote_desktop_enabled':true,'security.remote_desktop_nla':false,'security.smb1_enabled':true,'security.guest_account_enabled':true,'security.admin_account_enabled':true}})],
  ['updates_pausadas_servico_desativado',base({set:{'security.updates_paused_until':'2026-12-20T12:00:00+00:00','security.updates_service_start':'Disabled','security.updates_service_state':'Stopped'}})],
  ['updates_pausadas_so',base({set:{'security.updates_paused_until':'2026-12-20T12:00:00+00:00'}})],
  ['falhas_de_coleta_e_politica',base({set:{'security.firewall_status':{value:null,status:'collection_failed',error:'timeout'},'security.defender_enabled':{value:null,status:'not_available'},'security.bitlocker_system_drive':{value:null,status:'not_available',source:'Local/collection-policy'},'security.uac_enabled':{value:null,status:'not_applicable'},'security.smb1_enabled':{value:null,status:'collection_failed'}}})],
  ['updates_antigas_sem_pendencia',base({set:{'security.updates_last_install':'2026-11-01T12:00:00+00:00'}})],
  ['update_no_dia_e_um_dia',base({set:{'security.updates_last_install':'2026-12-10T08:00:00+00:00','security.defender_signature_updated':'2026-12-10T09:00:00+00:00'}})],
  ['update_ontem_uma_pendente',base({set:{'security.updates_last_install':'2026-12-09T12:00:00+00:00','security.updates_pending_count':1}})],
  ['reinicio_sem_pendencias',base({set:{'security.reboot_pending':true}})],
  ['sem_instalacao_registrada',base({set:{'security.updates_last_install':null}})],
  ['bitlocker_suspenso_rdp_nla_admin_edr',base({set:{'security.bitlocker_system_drive':5,'security.remote_desktop_enabled':true,'security.admin_account_enabled':true,'security.defender_running_mode':'EDR Block Mode'}})],
  ['bitlocker_estados',base({set:{'security.bitlocker_system_drive':3,'security.secure_boot_enabled':false,'security.guest_account_enabled':true}})],
  ['contas_parciais',base({drop:['security.admin_account_enabled'],set:{'security.guest_account_enabled':false}})],
  ['firewall_perfil_sem_estado',base({set:{'security.firewall_profiles[1].enabled':{value:null,status:'collection_failed'}},drop:['security.active_profiles[0]']})],
  ['regras_avaliadas',base({set:{'security.defender_enabled':false,'security.uac_enabled':false},evaluations:[
    {rule_id:'R1',state:'finding',evidence_kind:'windows.defender.antivirus_enabled',observations:[],evidence:[]},
    {rule_id:'R2',state:'no_finding',evidence_kind:'windows.firewall.disabled_profiles',observations:[],evidence:[]},
    {rule_id:'R3',state:'not_evaluated',evidence_kind:'windows.uac.enable_lua',observations:[o('security.uac_enabled',false)],evidence:[]}]})],
  ['agente_0_2_0_sem_cobertura',base({v11:true})],
  ['entrada_liberada_publico_e_privado',base({set:{'security.firewall_public_inbound':'Allow','security.firewall_private_inbound':'Allow'}})],
  ['antivirus_terceiro_defender_passivo',base({set:{'security.defender_running_mode':'Passive Mode','security.antivirus_status':2,'security.antivirus_products[0].enabled':false,
    'security.antivirus_products[1].name':'Fictional AV','security.antivirus_products[1].enabled':true,'security.antivirus_products[1].up_to_date':true}})],
  ['antivirus_terceiro_defender_desligado',base({set:{'security.defender_enabled':false,'security.defender_realtime_enabled':false,'security.antivirus_status':2,'security.antivirus_products[0].enabled':false,
    'security.antivirus_products[1].name':'Fictional AV','security.antivirus_products[1].enabled':true,'security.antivirus_products[1].up_to_date':true}})],
  ['antivirus_terceiro_desatualizado',base({set:{'security.defender_running_mode':'Passive Mode','security.antivirus_status':2,'security.antivirus_products[0].enabled':false,
    'security.antivirus_products[1].name':'Fictional AV','security.antivirus_products[1].enabled':true,'security.antivirus_products[1].up_to_date':false}})],
  ['nenhum_antivirus_ativo',base({set:{'security.antivirus_products[0].enabled':false}})],
  ['nenhum_antivirus_registrado',base({set:{'security.antivirus_status':0},drop:['security.antivirus_products[0].name','security.antivirus_products[0].enabled','security.antivirus_products[0].up_to_date']})],
  ['windows_server_sem_central',base({set:{'security.antivirus_status':{value:null,status:'not_available'}},drop:['security.antivirus_products[0].name','security.antivirus_products[0].enabled','security.antivirus_products[0].up_to_date']})],
  ['duas_administradoras',base({set:{'security.local_admins_enabled':2}})],
  ['uma_conta_sem_administradora',base({set:{'security.local_users_enabled':1,'security.local_admins_enabled':0}})],
  ['analise_vazia',{}],
];
const out={comment:'Gerado de securityControls() em frontend/core.js com TZ=UTC. core.test.mjs e tests/test_dashboard_report.py conferem este arquivo; ao mudar um lado, regenere e espelhe o outro.',cases:cases.map(([name,analysis])=>{
  const r=securityControls(analysis);
  return {name,analysis,expected:{controls:r.controls.map(c=>({id:c.id,tone:c.tone,status:c.status,details:c.details})),ok:r.ok,alert:r.alert,unknown:r.unknown}};
})};
writeFileSync(new URL('./security_controls_parity.json',import.meta.url),JSON.stringify(out,null,1)+'\n');
console.log(`${out.cases.length} casos gravados`);
