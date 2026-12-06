// Entirely synthetic, fixed representations of tests/gateway_uds_lab.py cases.
// TEST-PC: Defender/UAC false; LAB-0: UAC false + Defender collection timeout;
// LAB-1: aged snapshot. Remaining agents have no persisted observation here.
// No real customer names, operational credentials, certificates or raw snapshots.
window.BERGA_CONCEPT_FIXTURE=Object.freeze({
  reference:'2026-10-13T00:16:24-03:00',
  clients:[
    {id:'3fc62a47-be19-4507-b048-cff7b8144021',label:'Cliente 3fc62a47…4021',registered:10,records:[
      {id:'aa2bbe19-0b26-42b7-bce7-fa577c01d24a',name:'TEST-PC',state:'completed',current:true,collected:'2026-10-13T00:16:23-03:00',collection:'complete',freshness:'fresh',reason:'Defender e UAC reportados como desabilitados.',findings:[{rule:'posture.windows_defender_antivirus_enabled',title:'Microsoft Defender não reporta antivírus ativo',severity:'Alta'},{rule:'posture.windows_uac_enable_lua',title:'UAC desabilitado',severity:'Alta'}]},
      {id:'00000000-0000-4000-8000-000000000002',name:'LAB-0',state:'partial',current:true,collected:'2026-10-13T00:16:23-03:00',collection:'partial',freshness:'fresh',reason:'UAC desabilitado. Coleta do Defender falhou com timeout.',findings:[{rule:'posture.windows_uac_enable_lua',title:'UAC desabilitado',severity:'Alta'}]},
      {id:'00000000-0000-4000-8000-000000000003',name:'LAB-1',state:'not_analyzable',current:false,collected:'2026-10-10T00:16:23-03:00',collection:'complete',freshness:'stale',reason:'Coleta com três dias. A análise não permite uma conclusão atual.',findings:[]},
      ...[4,5,6,7,8].map(n=>({id:'00000000-0000-4000-8000-'+String(n).padStart(12,'0'),name:null,state:'unknown',current:false,collected:null,collection:null,freshness:'unknown',reason:'Endpoint registrado; inventário e análise não disponíveis nesta fixture.',findings:[]}))
    ]},
    {id:'beb462c5-1fa7-4a31-9b6b-6919c6ce2e81',label:'Cliente beb462c5…2e81',registered:1,records:[{id:'00000000-0000-4000-8000-000000000011',name:null,state:'unknown',current:false,collected:null,collection:null,freshness:'unknown',reason:'Endpoint de outro cliente sintético, sem observações nesta prévia.',findings:[]}]}
  ]
});
