# Changelog

Mudanças do Berga Sentinel por versão. Datas no fuso de São Paulo.

## 0.2.0rc1 — em andamento (dezembro de 2026)

### Adicionado
- Aba Rede com mapa da rede no padrão Lansweeper/CrowdStrike: blocos por tipo
  de aparelho que filtram o mapa e a tabela; o gateway no centro e os aparelhos
  agrupados por tipo, com a situação na borda (achado, online, offline) e
  marca para os novos nos últimos 7 dias; busca e filtros rápidos; painel
  lateral do aparelho selecionado; mudanças recentes e serviços expostos por
  grupo de portas. Sem rota nova: usa a mesma leitura da rede.
- Nova Visão geral no padrão dos consoles de segurança (Microsoft Defender,
  Tenable): pontuação de conformidade (verificações aprovadas sobre as
  avaliadas; as não verificadas ficam à parte e nunca contam como falha), com a
  variação desde ontem e o gráfico de evolução de 7 ou 30 dias, em que a maior
  queda vem anotada com a mudança que a causou; computadores por exposição
  (achado mais grave), achados atuais por gravidade, cobertura da coleta,
  principais recomendações (computadores afetados, gravidade, ganho na
  pontuação e há quanto tempo está aberta, mais os achados da rede),
  computadores mais expostos e mudanças recentes (controles que entraram em
  atenção ou voltaram ao normal, e o histórico da rede).
- Rota `GET /dashboard/v1/clients/{id}/posture?days=7|30&utc_offset=MIN`
  (permissões `endpoints:read` e `analyses:read`): calcula a evolução diária a
  partir das análises que o servidor já guarda, sem tabela nova; cada dia usa a
  última coleta analisada de cada computador até aquele dia, com as mesmas
  regras dos cartões. O gateway aceita só `days` e `utc_offset` nessa rota.

### Corrigido
- Painel: o inventário do computador (painel lateral em Dispositivos) não volta
  mais ao topo enquanto se rola; a atualização automática a cada 10 s mantém a
  posição da rolagem e a animação de entrada só roda ao abrir o painel.

### Adicionado
- Aba Rede com painel por aparelho e filtros. O botão "Detalhes" abre um painel
  lateral com identificação (tipo e sistema com confiança e o "por quê"),
  serviços por porta (programa e detalhe observados), achados com a
  recomendação e o histórico (primeira e última vez visto, IPs e nomes
  anteriores, mudanças recentes). Filtros por categoria (computador, celular,
  impressora, roteador/Wi-Fi, TV/mídia, outro), fabricante, sistema, situação e
  achados, além de busca por IP, nome, MAC ou fabricante (filtram a página
  carregada, de até 50 aparelhos). O relatório PDF ganhou a tabela "Achados da
  rede" e a contagem por severidade no resumo executivo.
- Achados e alertas de rede. A aba Rede ganhou o quadro "Achados da rede" e
  cada aparelho mostra quantos achados tem e o pior. As regras usam o que a
  varredura observou: Telnet, FTP sem TLS, SMBv1 e Área de Trabalho Remota sem
  NLA (Alta), TLS antigo e certificado vencido (Média), certificado
  autoassinado (Informativa); bancos de dados, administração remota, gravadores
  de câmera e MQTT abertos ficam "a investigar" (no máximo Média, porque uma
  porta aberta sozinha não confirma problema); porta de administração que abriu
  e aparelho novo não identificado nos últimos 7 dias vêm do histórico. Os de
  severidade em `alert_severities` vão por e-mail e webhook como os achados do
  Windows. Nada é gravado: as regras valem na hora para todas as varreduras.
- Identificação mais rica na aba Rede (contrato `network_scan.v2`). O auditor
  passa a tentar 44 portas (novas: Oracle, MQTT, Redis, MongoDB, TR-069, Winbox
  do MikroTik, câmeras/DVR Dahua e XMEye, RTSP alternativo, NAS e UPnP) e lê,
  sem login e sem enviar comandos, o que cada serviço mostra: versão do SSH,
  MySQL/MariaDB e VNC, título da página inicial (GET /), dados públicos do
  certificado TLS (titular, emissor, validade, autoassinado ou vencido) e se a
  Área de Trabalho Remota exige NLA (só o pedido de conexão inicial). O sistema
  operacional agora é uma pontuação de evidências (portas do Windows, nome
  padrão, anúncios, SSH, servidor web, TTL) com confiança, e só aparece quando
  as pistas concordam. Cada aparelho leva os fatos observados que sustentam a
  identificação. O painel mostra produto e observações por porta, a confiança
  do tipo e do sistema, e o "por quê" ao passar o mouse. O servidor aceita v1 e
  v2; o envio tenta v2 e, se o servidor ainda não foi atualizado (HTTP 422),
  manda a mesma varredura como v1. Textos legais 1.6. Quem tem `ports` próprio
  no `.toml` continua com a lista antiga até atualizá-la.
- Histórico de dispositivos na aba Rede. O servidor passa a guardar cada
  aparelho visto na rede (pelo MAC, ou pelo IP quando não há MAC) com a
  primeira e a última vez que apareceu, IPs e nomes recentes e portas, e
  registra as mudanças: aparelho novo, voltou à rede, sumiu há mais de 2 h,
  troca de IP ou de nome, porta aberta ou fechada. A aba Rede mostra
  "Primeira vez" de cada aparelho, os aparelhos que sumiram há até 30 dias
  (antes só cerca de 12 h, as últimas 50 varreduras) e o quadro "Mudanças na
  rede". A primeira varredura é a linha de base (não gera "aparelho novo"); a
  atualização do servidor reconstrói o histórico a partir das varreduras já
  guardadas. Retenção e eliminação seguem as das varreduras. O contrato
  `network_scan.v1` não muda. Textos legais 1.5.
- Aba Rede mais precisa. A base de fabricantes por MAC passou de 52 para os
  35 mil prefixos do registro da IEEE (antes o roteador, PCs e muitos
  aparelhos ficavam "não identificado"). O auditor também escuta, por 45 s em
  paralelo à varredura, os anúncios que os aparelhos fazem na rede (mDNS/DNS-SD,
  SSDP/UPnP, WS-Discovery, LLMNR e NetBIOS) e faz as perguntas de descoberta
  padrão pela interface auditada; da descrição UPnP anunciada pelo próprio
  aparelho lê nome, fabricante e modelo. Novos tipos: "Roteador (gateway da
  rede)", "Roteador ou ponto de acesso Wi-Fi provável", "TV ou aparelho de
  mídia provável" e "Computador provável (Windows com firewall)" para o PC que
  não responde a nada mas tem MAC de placa-mãe ou notebook. Impressoras passam
  a ser reconhecidas também pelo serviço anunciado (IPP, LPD, JetDirect, WSD) e
  o Windows também pelo nome padrão (DESKTOP-/LAPTOP-) e pelos anúncios.
  `passive_listen_seconds` na seção `[scan]` (0 desliga). O contrato
  `network_scan.v1` enviado ao servidor não muda.
- Visual novo do painel: tema escuro mais sóbrio, menu lateral com ícones e,
  na visão geral, "Principais recomendações" no padrão do Microsoft Defender e
  do Intune: cada controle do Windows em atenção, quantos computadores afeta e
  um botão para abrir a segurança do computador. Em Dispositivos, coluna
  "Problemas" e detalhes do computador num painel lateral sobre a lista (como
  o inventário do Defender); em Segurança, os achados numa tabela com
  computador, gravidade e recomendação. Cor de situação
  só aparece junto de uma marca ou palavra. Gravidade dos achados numa escala
  de um só tom e estados das análises com cores de situação, conferidas pelo
  validador de paleta (inclusive daltonismo). Textos sem rótulos em caixa
  alta, sem setas decorativas e com linguagem mais simples ("Computadores",
  "Precisam de atenção", "Revisar"). O CSS foi reescrito do zero.
- Achados dos controles do agente 0.3.0: perfil do firewall que aceita entrada
  sem regra (Alta), nenhum antivírus ligado (Alta), antivírus com assinaturas
  desatualizadas (Média) e mais de uma conta administradora local ativa (Média),
  com recomendação em português e alertas. O Defender passivo deixa de gerar o
  achado Informativo quando outro antivírus ligado e atualizado está no
  controle. Nova versão de regras; com agente 0.2.0 esses 3 controles ficam
  "não avaliados" e a análise fica parcial.
- Agente 0.3.0 (contrato de snapshot 1.2) cobre as lacunas que faltavam na aba
  Segurança, tudo lido sem administrador: ação padrão de entrada de cada perfil
  do Firewall (política efetiva, `ActiveStore`; "entrada liberada" vira
  Atenção), quantas contas locais estão ativas e quantas são administradoras
  (só contagens, sem nomes; mais de uma administradora vira Atenção) e os
  antivírus registrados na Central de Segurança do Windows (`SecurityCenter2`,
  com ligado e atualizado). Novo cartão Antivírus; com outro antivírus ativo e
  atualizado, o Defender em modo passivo ou desligado deixa de ser Atenção. No
  Windows Server, sem Central de Segurança, o antivírus fica "não disponível"
  (nunca "sem antivírus"). Novos grupos `firewall_inbound`, `local_accounts`,
  `antivirus`. O servidor continua aceitando snapshots 1.0 (agente 0.1.0) e 1.1
  (agente 0.2.0) sem alterar o conteúdo canônico. A aba Segurança mostra 11
  cartões. Textos legais 1.3.
- Instalação simples para clientes. Servidor: `deploy/instalar-servidor.sh`
  instala tudo num Ubuntu 24.04 com um comando, perguntando só o domínio e o
  e-mail do administrador (o login do painel é o e-mail), em duas etapas por
  causa do certificado assinado na CA offline, e pode ser rodado de novo.
  Agente: `BergaSentinel-Agent-<versão>-x64.msi` (WiX 5, gerado por
  `packaging/build-agent-msi.py`, assinado com a CA de assinatura própria) com
  Python isolado, agente, auditor de rede e a tarefa "Berga Sentinel" como
  SYSTEM; instala em silêncio por Intune, GPO ou `msiexec`, cria a chave CNG e o
  pedido de certificado sozinho numa pasta de cadastro e se configura quando o
  certificado assinado aparece. Cadastro da frota em lote com
  `production_ca sign-agents --requests-dir` e `registry register-signed`.
  Guias `docs/GUIA_INSTALACAO_SERVIDOR.md` (instalação rápida) e
  `docs/GUIA_INSTALACAO_AGENTE.md`; laboratórios no CI
  `tests/server_install_lab.py` e `tests/agent_msi_windows_lab.py`.
- Achados e alertas dos controles do Windows: BitLocker, Secure Boot, Área de
  Trabalho Remota (com e sem NLA), SMBv1, contas internas, nível do UAC, saúde
  do Defender (tempo real, assinaturas, adulteração, modo passivo) e Windows
  Update (serviço desativado, mais de 35 dias sem instalar, pausado, pendências)
  viram achados com gravidade e recomendação em português, entram na lista de
  prioridades do painel e nos alertas por e-mail e webhook (que agora levam a
  recomendação). Cada cartão da aba Segurança mostra o resultado da regra e a
  gravidade. Nova versão de regras: o worker reanalisa o snapshot mais recente;
  análises antigas continuam legíveis com o escopo que tinham.
- Relatório de segurança em PDF por cliente: botão "Relatório PDF" no topo do
  painel (nome da empresa na capa é opcional). O servidor gera um PDF A4 com
  capa e indicadores, resumo executivo com os principais pontos de atenção e
  recomendações, matriz dos 11 controles por computador, uma seção por
  computador (Windows, hardware, discos, controles com detalhes e achados) e a
  última varredura da rede com online/offline. Rota
  `GET /dashboard/v1/clients/{id}/report` (exige `endpoints:read`,
  `inventory:read` e `analyses:read`), lida pelas mesmas consultas autorizadas
  do painel; datas no fuso de quem baixa. A leitura dos cartões é a mesma do
  painel, conferida por `tests/fixtures/security_controls_parity.json` nos
  testes Python e JavaScript.
- Login do painel: quem passa do tempo, recarrega a página de retorno ou é
  recusado vê uma página simples "O login não foi concluído" com o link
  "Entrar de novo", em vez do JSON `authentication_required`. O tempo para
  concluir o login (`flow_seconds`) passa de 2 para 5 minutos no padrão e no
  modelo, para dar tempo do segundo fator.
- Agente 0.2.0 (contrato de snapshot 1.1) coleta mais controles de proteção,
  todos lidos sem administrador: criptografia do disco do sistema (BitLocker,
  pela propriedade do Shell), Secure Boot, Área de Trabalho Remota e NLA (com a
  política de grupo prevalecendo), reinício pendente, contas internas Convidado e Administrador (RID 501/500),
  SMBv1 (driver `mrxsmb10` e servidor), data das assinaturas, proteção contra
  adulteração e modo do Defender (passivo vira Atenção), nível de confirmação
  do UAC, tipo de início e pausa do Windows Update, e quantas atualizações o
  Windows já encontrou e não instalou (só o cache local, `Online=$false`, sem
  busca online). Novos grupos `bitlocker`, `secure_boot`, `remote_desktop`,
  `reboot_pending`, `guest_account`, `smb1`, `updates_pending` (no modelo
  `agent.json.example`). O
  servidor continua aceitando snapshots 1.0 do agente 0.1.0 (fila local e
  histórico), sem os campos novos e com o mesmo conteúdo canônico. A aba
  Segurança mostra 9 cartões; com agente antigo os novos aparecem como "Não
  verificado · requer o agente atualizado". Textos legais 1.2.
- Aba Segurança: o cartão "Postura Windows" mostra o estado de cada controle
  coletado, em cartões simples com OK / Atenção / Não verificado: Firewall do
  Windows (cada perfil e a rede em uso), Microsoft Defender (antivírus, proteção
  em tempo real e versão das assinaturas), UAC e Windows Update (data da última
  instalação, há quantos dias e estado do serviço). Antes só aparecia "Nenhum
  achado". A análise passa a devolver `security_observations` (todos os campos
  `security.*` do snapshot analisado, lidos com a permissão de análises). Windows
  Update é indicativo: acima de 35 dias sem instalar fica em Atenção, sem gerar
  achado.
- Painel: o login dura enquanto houver uma aba do painel aberta. Fechar todas
  as abas e abrir de novo pede usuário, senha e segundo fator. Limites no
  servidor: 10 min sem nenhuma aba consultando (`idle_seconds`) e 12 h no total
  (`session_seconds`, até 24 h). Antes a sessão caía em poucos minutos.
- Painel com visual novo: o inventário de cada computador vira um perfil com
  cartões de Windows, Hardware, Armazenamento e Rede, um item por disco (uso,
  livre, total e aviso de pouco espaço) e um item por adaptador (tipo e estado),
  em vez de uma linha por propriedade; a tabela técnica fica em "Evidência
  técnica". Cabeçalho único nas abas, tabela de dispositivos mais enxuta e
  achados divididos em "o que foi encontrado / por que importa / recomendação".
- Rede no painel: o auditor de rede pode enviar cada varredura concluída ao
  servidor (`[server]` no `berga-sentinel.toml`, ou
  `agent.runner --send-network-scan`), usando o certificado mTLS do agente do
  mesmo computador. Rota `/v1/network-scans` com validação estrita
  (`network_scan.v1`: só rede privada, IP dentro do escopo, sem banners nem
  credenciais), tabela própria criada pelo `install.py`, 100 varreduras por
  cliente, retenção e `erase-endpoint` cobrindo as varreduras, e aba **Rede** no
  painel com a varredura mais recente. Textos legais 1.1.
- Rede: estado Online / Sem resposta / Offline com "visto por último", comparando
  com as varreduras dos últimos 30 dias da mesma rede (pelo MAC);
  `python -m berga_sentinel scan-and-send` para varredura periódica sem tela;
  scanner com 3 rodadas de ARP, nova rodada no fim e pings extras para quem só
  está no cache (celulares em economia de energia); MAC aleatório classificado
  como celular ou tablet provável.
- Auditor: nome do dispositivo também pelo nome que ele anuncia na rede local
  (NetBIOS e mDNS, pergunta unicast só ao próprio aparelho, só em rede privada)
  quando o DNS reverso não tem nome; nomes como "Galaxy-S23" e "iPhone" ajudam
  a dizer o tipo provável.
- Servidor: `admin erase-endpoint` apaga todos os dados de um endpoint
  desativado (ou de todos os de um cliente), inclusive o último snapshot, com
  confirmação e registro em `admin-audit.jsonl`. Guia de instalação do
  servidor passo a passo em `docs/GUIA_INSTALACAO_SERVIDOR.md` e modelos de
  timer de backup em `deploy/backup.*.example`.
- Textos legais em `docs/legal/`: licença de uso (EULA), acordo de tratamento
  de dados, aviso de privacidade e teste de legítimo interesse, revisados pela
  legislação brasileira vigente sem advogado (v1.0; v1.1 cobre o envio da
  varredura de rede).
- CA de produção do mTLS dos agentes
  (`python -m berga_sentinel.backend.production_ca new-root | sign-server |
  sign-agents`), separada da CA de assinatura e guardada offline. Guia em
  `docs/MTLS_PRODUCTION_CA.md`. Socket da ingestão com grupo configurável
  (`socket_group`) para o NGINX, modelo `deploy/nginx-sentinel.conf.template`
  e lock de dependências também para Linux ARM64.
- Agente: grupos opcionais `hostname` (nome do computador e tempo ligado),
  `disks` e `interfaces`, todos somente leitura. O modelo
  `deploy/agent.json.example` agora liga todos os grupos, para o dashboard não
  mostrar campos vazios por configuração.
- Dashboard: inventário com nomes legíveis, tamanhos em GB, tempo ligado em
  dias/horas, Sim/Não e o motivo de cada campo não coletado no lugar de `null`.
- Backend: grupo que a configuração do agente não pediu não deixa mais a coleta
  "parcial"; só falhas e campos ausentes de grupos pedidos contam. Projeções
  já gravadas com a regra antiga continuam legíveis.
- Assinatura de código com CA própria do Sentinel, separada da CA mTLS
  (`packaging/CodeSigning.ps1`): o build assina instalador, host de serviço,
  DLL e scripts, publica os certificados públicos no `SHA256SUMS.txt` e o TI do
  cliente confia na raiz por GPO ou Intune. Não substitui um certificado
  público para venda ampla. Guia em `docs/CODE_SIGNING.md`.
- Expurgo automático dos dados antigos no backend, com 90 dias por padrão e
  prazo configurável (`admin maintenance` / `admin purge`).
- Alertas por e-mail (TLS obrigatório) e por webhook HTTPS assinado com
  HMAC: endpoint em silêncio e achado Crítico ou Alto. Modelos de timer em
  `deploy/maintenance.*.example`.
- Renovação de certificados da frota: `registry enroll-batch --renew` emite um
  certificado novo para agentes já cadastrados, sem interromper a coleta.
- `registry list`: agentes e credenciais cadastrados, somente leitura.
- Administração de operadores: `admin list-operators`, `admin revoke-read` e
  `admin disable-operator`.
- Backup online, verificação e restauração do banco do backend:
  `admin backup`, `admin verify` e `admin restore`.
- Inventário de licenças de terceiros em `docs/THIRD_PARTY_NOTICES.md`.
- Cadastro em lote da frota com CA offline (`registry enroll-batch`).
- Fila do agente cifrada com DPAPI no Windows (`protect_queue`, ligado por padrão).
- Último contato de cada endpoint no dashboard, com aviso de agentes em silêncio.
- Candidata integrada H1-B: runner periódico do agente, host de serviço Windows,
  worker e análises centrais, gateway OIDC, dashboard, instalador Windows e
  pacote offline Ubuntu.

### Corrigido
- Agente: depois de uma queda do servidor, cada execução da tarefa (a cada 15
  minutos) enviava só a coleta mais antiga da fila e fazia uma nova, então a
  fila nunca diminuía e o painel ficava horas atrasado para sempre. Agora a
  execução envia todas as coletas pendentes, uma por segundo, e para no
  primeiro erro. A execução única (`--cycles`) sai com código 3 quando a
  coleta falha ou algo fica sem enviar, para a tarefa agendada mostrar o
  problema em vez de sempre 0.
- Relatório PDF: os números da capa concordam com o texto no singular
  ("1 computador", "1 ponto de atenção") em vez de "1 computadores".
- Renovação do certificado do agente instalado pelo .msi: depois de instalar o
  certificado, a cópia do pedido ficava em `C:\ProgramData\BergaSentinel\pedido`
  e, 30 dias antes do vencimento, a tarefa a reaproveitava em vez de criar uma
  chave nova; como a pasta de cadastro já tinha esse pedido em `processados`,
  nada era enviado e o certificado vencia. Agora o pedido atendido é apagado e
  a renovação gera chave e pedido novos (o log da tarefa diz "renovacao em
  andamento").
- Relatório PDF: a matriz de controles não quebra mais palavras no meio, o
  título dos achados não fica sozinho no fim da página, as evidências das
  regras aparecem em português ("desligado", "pendente") e a capa usa o
  singular quando há um só computador registrado.
- Snapshots que esgotavam as tentativas durante uma queda longa do backend
  ficavam parados; agora voltam a ser enviados quando o backend responde.
- A coleta parava depois de cerca de 8 horas porque as entradas já confirmadas
  não saíam da fila; agora são apagadas a cada ciclo.
- Condição de corrida quando dois processos criavam a mesma pasta de fila.
- CSR gerado no Windows (BOM, UTF-16, CRLF) era recusado pelo assinador.

### Segurança
- Autoavaliação de segurança (dezembro de 2026, não é um pentest independente):
  - NGINX do IdP publica só o realm `sentinel` e `/resources/`; o realm
    `master` do Keycloak (administrador, password grant pelo `admin-cli`) não é
    mais alcançável de fora. `server_tokens off` nos três nomes.
  - `production_ca new-root --permit-dns SUFIXO`: raiz mTLS com NameConstraints,
    para que a chave da raiz, se roubada, não emita certificados para outros sites
    nas máquinas que confiam nela.
  - Raiz de assinatura de código limitada à EKU de assinatura de código: instalada
    em Autoridades Raiz Confiáveis, não serve para validar sites TLS.
  - `admin verify`/`restore` tratam o backup como não confiável
    (`trusted_schema=OFF`, nomes de tabela escapados).
  - Guia do servidor: SSH só com chave, proteção contra força bruta no realm
    `master` e remoção da senha inicial do operador.
- Dependências atualizadas para versões sem vulnerabilidades conhecidas
  (pillow 13.0.0, filelock 4.3.3, setuptools 84.1.0, certifi 2026.10.18,
  msgpack 1.2.3, opentelemetry-api 1.45.2, platformdirs 4.12.2).

### Testado
- Início com o Windows e com o servidor depois de queda de energia: o
  laboratório do .msi confere o gatilho de inicialização da tarefa (SYSTEM,
  sem logon, recupera execuções perdidas) e o do servidor confere que todos os
  serviços estão habilitados no boot e voltam pelos alvos de boot.
- Laboratório do .msi no CI (`tests/agent_msi_windows_lab.py`) cobre a
  renovação de ponta a ponta: certificado com 20 dias, pedido com chave nova
  enquanto o atual ainda envia, segundo lote instalado sozinho, servidor
  aceitando a credencial nova e envio normal depois de desativar a antiga.
- No Windows real: corte de energia em HDD e SSD sem perda de dados, kills
  forçados repetidos e reenvio depois de 90 s de backend fora do ar.
- Servidor Ubuntu real com Keycloak, NGINX mTLS e CA de produção: envio real
  do agente com mTLS, login no painel e varreduras de rede no painel.
- CI no Windows (Python 3.11 a 3.14) e no Ubuntu (Python 3.12, com UDS real).

## 0.1.0 — Fase 2C.3 (12/10/2026)
- Homologação técnica de laboratório: 51 de 51 gates em Windows 11 e
  Ubuntu 24.04.5, com dados sintéticos. Detalhes em
  `docs/PHASE_2C_3_CLOSEOUT.md`.
