# Instalação, atualização e operação — laboratório autorizado

## Windows: sem instalação manual de Python
Confira SHA256SUMS.txt antes de executar o EXE. O runtime está embutido.
.NET Framework e Windows amd64 são pré-requisitos. O instalador só é assinado
quando o build recebe a CA de assinatura própria (ver docs/CODE_SIGNING.md).

    BergaSentinel-Agent-0.2.0rc1-x64.exe install --target DESTINO_EXCLUSIVO --config CONFIG_APROVADA.json
    BergaSentinel-Agent-0.2.0rc1-x64.exe update --target MESMO_DESTINO
    BergaSentinel-Agent-0.2.0rc1-x64.exe rollback --target MESMO_DESTINO
    BergaSentinel-Agent-0.2.0rc1-x64.exe status --target MESMO_DESTINO
    BergaSentinel-Agent-0.2.0rc1-x64.exe uninstall --target MESMO_DESTINO

Sem argumentos abre seleção de destino/configuração. Não usar diretório com
arquivos preexistentes não gerenciados. Instalação sem configuração permanece
inativa. Configuração exige client_id, endpoint_id, URL HTTPS:443 /v1/snapshots,
thumbprint de certificado existente, grupos explícitos, referência/responsável/
propósito/expiração e três declarações separadas authorized_collection,
authorized_storage e authorized_transmission. Não colocar chaves ou senhas nela.

## Grupos de coleta e o que aparece no dashboard
Cada grupo em `groups` liga um coletor somente leitura. Grupo fora da lista não é
coletado e aparece no dashboard como "Não coletado · grupo desativado na
configuração do agente". O modelo `deploy/agent.json.example` já vem com todos.

| Grupo | O que preenche |
|---|---|
| `identity` | Edição, versão, build e arquitetura do Windows |
| `hostname` | Nome do computador e tempo ligado (exige `identity`) |
| `cpu`, `ram` | Processador e memória total |
| `disks` | Discos locais: capacidade, livre e usado |
| `interfaces` | Adaptadores de rede físicos: nome, descrição e se estão ativos |
| `firewall`, `active_profiles` | Perfis do Firewall do Windows e perfil de rede ativo |
| `defender`, `uac` | Antivírus, proteção em tempo real, assinatura e UAC |
| `updates_service`, `updates_last` | Serviço do Windows Update e última instalação |
| `updates_pending` | Atualizações já encontradas pelo Windows e não instaladas, última busca e pausa (só o cache local do Windows Update, sem busca online) |
| `bitlocker`, `secure_boot`, `remote_desktop`, `reboot_pending`, `guest_account`, `smb1` | Criptografia do disco do sistema, Secure Boot, Área de Trabalho Remota e NLA, reinício pendente, contas internas Convidado e Administrador e SMBv1 (agente 0.2.0, contrato 1.1; lidos sem administrador) |
| `firewall_inbound`, `local_accounts`, `antivirus` | Ação padrão de entrada de cada perfil do Firewall (política efetiva), quantas contas locais ativas e quantas administradoras (só contagens, sem nomes) e antivírus da Central de Segurança do Windows com estado e atualização (agente 0.3.0, contrato 1.2; lidos sem administrador; no Windows Server o antivírus aparece como "não disponível") |
| `services` | Estado dos serviços de segurança da lista fixa |

Sem `defender`, `uac` e `firewall` a análise de postura fica sem evidência e o
endpoint aparece como não analisável. Para mudar os grupos de um agente
instalado, edite `state\agent.json` como administrador e reinicie o serviço.

## Rede: varredura do auditor no painel

O auditor de rede (aplicativo desktop) pode enviar cada varredura concluída ao
servidor, e o painel mostra os dispositivos na aba **Rede**: IP, nome, MAC,
fabricante, tipo provável, portas abertas, como foi descoberto e se respondeu.
O nome vem do DNS reverso e, se ele não souber, do nome que o próprio aparelho
anuncia na rede local: o auditor pergunta só a ele por NetBIOS (UDP 137) e mDNS
(UDP 5353), e só em redes privadas.
O envio usa o agente instalado no mesmo computador: o mesmo certificado mTLS, o
mesmo servidor e a mesma data de autorização do `agent.json`. Sem agente nesse
computador não há envio. O servidor só aceita redes privadas (10/8, 172.16/12,
192.168/16, de /16 até um endereço), no máximo 4096 dispositivos e 1 MiB por
varredura, e guarda as 100 mais recentes de cada cliente; `admin purge` aplica
o mesmo prazo de retenção (a mais recente fica) e `admin erase-endpoint` apaga
as varreduras enviadas pelo endpoint apagado. Quem tem `inventory:read` no
cliente vê a aba Rede.

Para ligar, crie `berga-sentinel.toml` na pasta de onde o auditor é aberto:

    [server]
    agent_config = "C:\\Users\\VOCE\\AppData\\Local\\berga-sentinel-prod-agent\\agent.json"
    send_after_scan = true

Ao fim de cada varredura (não cancelada), o auditor grava `auditoria-completa.json`
e chama o agente; o resultado aparece no log da tela e no log do cliente. Para
reenviar uma varredura já feita, ou enviar sem o desktop:

    python -m berga_sentinel.agent.runner --config C:\...\agent.json --send-network-scan C:\...\auditoria-completa.json

Para o painel saber quem está online agora, agende uma varredura sem tela, por
exemplo a cada 15 minutos, no Agendador de Tarefas do Windows (conta do usuário
que tem o certificado do agente, "não iniciar nova instância se já estiver em
execução"):

    python -m berga_sentinel scan-and-send --config C:\...\berga-sentinel.toml --output C:\...\varredura-automatica

Ela varre a rede da interface ativa, guarda só o último resultado
(`ultima-varredura.json`) e envia pelo agente. Na aba Rede cada aparelho fica
**Online** (respondeu na última varredura), **Sem resposta** (só no cache ARP do
Windows) ou **Offline** (respondeu numa varredura dos últimos 30 dias da mesma
rede e não agora), com "visto por último". Aparelhos são reconhecidos entre
varreduras pelo MAC; celulares com MAC aleatório mantêm o mesmo MAC na mesma
rede Wi-Fi, e aparecem como "Celular ou tablet provável (MAC privado)".

Celulares com a tela apagada respondem devagar: o scanner faz 3 rodadas de ARP,
uma nova rodada no fim e mais 2 pings para quem só está no cache. Mesmo assim um
celular dormindo pode ficar "Sem resposta" numa varredura e voltar na seguinte.

A saída é uma linha JSON (`network_scan_sent` com o número de dispositivos, ou
`network_scan_not_sent` com o motivo). Reenviar a mesma varredura não duplica:
o servidor responde que ela já existia. O servidor precisa da versão com a rota
`/v1/network-scans` no NGINX (veja o guia do servidor, seção 6) e do esquema de
rede, criado pelo `install.py` na instalação e na atualização.

Antes de ligar, atualize o aviso de privacidade e o teste de legítimo interesse
(`docs/legal/`, versão 1.1): a varredura registra IP e MAC de todos os
dispositivos da rede, inclusive celulares e visitantes no Wi-Fi.

## Fila local criptografada (DPAPI)
No Windows o runner grava cada snapshot da fila (`spool/queue.sqlite3`) cifrado com
DPAPI no escopo da conta do serviço (`protect_queue`, padrão `true`). A cifra é
vinculada ao cliente, agente, endpoint, URL e snapshot: um blob copiado para outra
linha ou outra fila não abre, e qualquer byte alterado bloqueia a entrada
(`payload_integrity_failed`) em vez de enviá-la. O envio ao backend continua sendo
o JSON original, por mTLS. Entradas antigas em texto claro continuam legíveis.
Ficam em claro só os metadados da fila: id do snapshot, digest, estado e horários.

Limites: só quem roda como a conta do serviço (ou administrador que a personifique)
consegue ler a fila, o que é o objetivo; trocar a conta do serviço deixa as entradas
pendentes ilegíveis e elas ficam bloqueadas, assim como já ocorre com a chave CNG.
Versões anteriores a esta não leem entradas cifradas: antes de um rollback, deixe
a fila esvaziar (todas as entradas confirmadas) ou aceite que as pendentes fiquem
bloqueadas. `protect_queue: false` desativa a cifra para novas entradas.

O runner apaga da fila, a cada ciclo, as entradas já confirmadas (ACK) pelo
backend. Antes desta versão elas ficavam guardadas e, ao atingir `max_items`
(32, cerca de 8 h com intervalo de 15 min), a coleta parava com
`queue_unavailable`. Entradas corrompidas nunca são apagadas automaticamente.

Na primeira instalação é gerado UUID aleatório persistente em state/agent-id.txt.
O administrador deve registrar esse UUID com cliente/endpoint/certificado no
backend; não ocorre cadastro silencioso. Atualização preserva config/UUID/fila;
identidade ausente em instalação existente exige recuperação administrativa.
Não substituir configuração por uma nova durante upgrade: renovação de autorização
é operação local explícita, com vínculo mantido e processo parado.

O service host da release aceita --root DESTINO --check sem coletar/transmitir.
Registro H1-B.0: usar Windows PowerShell 5.1 x64 Desktop, .NET Framework4.6+
e conta dedicada local não administradora. O registrador novo exige -Root,
-Journal fora do root, -Account, -Thumbprint, -ApprovedServiceHostSha256,
-Apply e -ApprovedH1Environment. Sem -Apply apenas preview, sem acessar SCM,
credenciais ou certificados. Get-Credential solicita segredo em memória apenas
na aplicação explicitamente autorizada. Nunca usar senha em argv/arquivo.
Não usar o procedimento antigo LocalSystem/CertificateContextConfirmed.
Pré-criar perfil, direito SERVICE, contexto CNG não exportável, diretório privado
ROOT.registration-admin e validar ACLs sob autorização operacional. O pacote
precria spool/control/control.runtime e locks, sem registrar/iniciar serviços.
Recuperação transacional: -Operation Recover com o mesmo root/journal e os
parâmetros públicos do contexto. SCM/CNG reais ainda NÃO HOMOLOGADOS.
Host usa state/control/service.stop; runner também respeita marcador legado.
Journals nativos existentes bloqueiam update/rollback/uninstall até revisão
administrativa do serviço. Não apagar journals para contornar essa proteção.
Remoção nativa automatizada não está implementada nesta candidata: planejar
remoção explicitamente autorizada antes de desativação/upgrade registrado.
Depois de validar conta, certificado e consentimento, Start-Service inicia o
runner; Stop-Service pede parada e aguarda operação limitada. Esse passo requer
autorização operacional específica.

Desinstalação padrão desativa pointer/launcher e pede parada; preserva estado,
configuração, identidade e archives de releases. É deliberadamente conservadora:
não remove dados nem um serviço permanente. Remoção de serviço exige procedimento administrativo separado e autorizado. Não apagar state para “resolver” falhas.

## Ubuntu: pacote offline

    sha256sum -c SHA256SUMS.txt
    tar -xzf BergaSentinel-Ubuntu-0.2.0rc1-amd64.tar.gz
    ./berga-sentinel/install.sh install --target DESTINO_EXCLUSIVO
    ./berga-sentinel/install.sh update --target MESMO_DESTINO
    ./berga-sentinel/install.sh rollback --target MESMO_DESTINO

Requer Ubuntu amd64, /usr/bin/python3 3.12 e venv disponíveis. Sem apt, downloads
ou instalação global. Instala 25 dependências aprovadas por hashes e wheel em
venv privado. Cria apenas banco NOVO com schemas aditivos; banco existente é
validado, não reconstruído. Estado/backend.sqlite3 fica fora das releases.

As quatro unidades de ingestão, worker, API interna e gateway são escritas em
DESTINO/units; não são aplicadas ao sistema. O launcher escolhe release corrente,
assim rollback não depende de reescrever a base. Operação local:

    /usr/bin/python3 DESTINO/launch.py status
    /usr/bin/python3 DESTINO/launch.py worker

Worker é foreground e não expõe porta pública. Parar com SIGTERM/Ctrl-C.
Gateway/ingestão exigem configurações revisadas e arquivos privados, não inclusos
no pacote. Ver deploy/gateway.json.example e deploy/ingestion.json.example.
Secrets devem ser distintos, arquivos privados do executor, diretório 0700.
Nunca colocar segredos, certificados privados ou bancos na distribuição.

configure-server-services.py --root DESTINO é preview. --apply exige root e
configurações existentes; instala somente unidades ausentes/iguais e faz
daemon-reload, sem iniciar. --enable é opção explícita adicional. Arquivos
diferentes são preservados para revisão. Não foi aplicado à VM nesta rodada.

Gateway HTTPS liga em loopback; proxy/TLS externo e IdP devem ser homologados.
Ingestão só aceita UDS, segredo dedicado e asserção mTLS verificada pelo proxy.
Não servir create_app(local_test_only=True) nem aceitar headers do navegador.
NGINX e conta de execução precisam de plano de permissões consistente com UDS
privado; não mudar usuário/ACL/certificado automaticamente no servidor existente.

## Onboarding
1. Aprovar cliente, endpoint, finalidade, grupos, retenção e prazo.
2. Instalar agente inativo e obter seu UUID local; preservar esse arquivo.
3. Provisionar certificado CNG não exportável no contexto aprovado.
4. Registrar public certificate/UUID/cliente/endpoint pela CLI backend.registry
   com --apply e confirmação APPLY REGISTRY; nunca transmitir chave privada.
   Para vários endpoints, use o cadastro em lote (seção abaixo).
5. Registrar operador OIDC pelo backend.admin register-operator; grant-read
   concede explicitamente apenas permissões necessárias ao cliente.
6. Confirmar gates HTTPS/mTLS/OIDC/UDS e então autorizar execução periódica.

## Cadastro em lote da frota (CA offline)
Com a CA de produção em mídia offline, sem o banco ao lado, use o fluxo
`production_ca sign-agents` + `registry register` de docs/MTLS_PRODUCTION_CA.md.

Cada endpoint gera a chave CNG não exportável e o CSR com
`lab/mtls/Create-ClientRequest.ps1` (ou `certreq`). O operador junta os CSRs e um
manifesto JSON, numa máquina administrativa onde a chave da CA fica offline:

    [{"client_id": "UUID", "endpoint_id": "UUID", "agent_id": "UUID do state/agent-id.txt",
      "csr_file": "endpoint-01.csr"}]

    python -m berga_sentinel.backend.registry --database BANCO enroll-batch \
      --manifest manifest.json --ca-certificate ca.pem --ca-key ca.key.pem \
      --output PASTA_NOVA --days 365

Sem `--apply` o comando só valida (CSRs, UUIDs, duplicados, agentes já cadastrados)
e não assina nada. Com `--apply`, depois de `APPLY REGISTRY` e da senha da CA,
assina todos e registra todos numa única transação: se um falhar, nenhum entra.
A pasta de saída recebe `<agent_id>.pem` (certificado público, para instalar no
endpoint) e `enrollment.json` com o thumbprint SHA-1 (campo `thumbprint` do agente)
e o fingerprint SHA-256. Só aceita RSA 2048–4096; validade máxima de 397 dias; o
nome pedido no CSR é ignorado (CN = `berga-agent-<agent_id>`). Revogar um endpoint:
`registry --apply disable --agent-id UUID` ou `--fingerprint SHA256`; o backend
recusa a credencial na hora, mesmo com o certificado ainda válido na CA.

Para ver o que está cadastrado (somente leitura, sem `--apply`):

    python -m berga_sentinel.backend.registry --database BANCO list

## Renovação de certificados dos agentes
Os certificados valem no máximo 397 dias, então a frota precisa ser renovada
antes do vencimento. Cada endpoint gera uma chave e um CSR novos, como no
cadastro. O manifesto é o mesmo formato, com os UUIDs já cadastrados:

    python -m berga_sentinel.backend.registry --database BANCO enroll-batch --renew \
      --manifest manifest.json --ca-certificate ca.pem --ca-key ca.key.pem \
      --output PASTA_NOVA --days 365

O lote só é aceito se todos os agentes já existirem, estiverem ativos e com o
mesmo cliente e endpoint; senão nada é assinado. O certificado novo é somado ao
antigo, que continua válido para não interromper a coleta. Depois de instalar o
novo certificado no endpoint e trocar o `thumbprint` na configuração, desative o
antigo com `registry --apply disable --fingerprint SHA256_ANTIGO`.

## Operadores do dashboard
Todos os comandos abaixo só mostram uma prévia sem `--apply`.

    python -m berga_sentinel.backend.admin --database BANCO list-operators
    python -m berga_sentinel.backend.admin --database BANCO revoke-read \
      --operator-id UUID --client-id UUID --permissions analyses:read --apply
    python -m berga_sentinel.backend.admin --database BANCO disable-operator --operator-id UUID --apply

A revogação e a desativação valem já na próxima requisição do dashboard, sem
reiniciar o gateway. O `list-operators` não mostra o `subject` do IdP.

## Backup, verificação e restauração do banco
O backup usa a API de backup do SQLite e pode rodar com os serviços no ar: só
entram transações já confirmadas. O arquivo de saída é novo (nunca sobrescreve),
fica com permissão 0600 e é verificado (integridade, chaves estrangeiras e
contagem por tabela) antes de o comando terminar.

    python -m berga_sentinel.backend.admin --database BANCO backup --output /caminho/absoluto/backup.sqlite3
    python -m berga_sentinel.backend.admin --database /caminho/absoluto/backup.sqlite3 verify

A restauração nunca substitui um banco existente. Pare os serviços, mova o banco
danificado para outro nome, rode a prévia e depois aplique:

    python -m berga_sentinel.backend.admin --database BANCO restore --from BACKUP
    python -m berga_sentinel.backend.admin --database BANCO restore --from BACKUP --apply

Um backup corrompido ou que não seja do Sentinel é recusado sem criar nada.

## Retenção de dados e alertas
O comando `maintenance` faz duas coisas: apaga os dados antigos e envia alertas
por e-mail e por webhook. Ele foi feito para rodar por um timer do systemd a
cada 15 minutos. Os modelos estão em `deploy/maintenance.service.example`,
`deploy/maintenance.timer.example` e `deploy/maintenance.json.example`; o backup
diário em `deploy/backup.service.example` e `deploy/backup.timer.example`. A
instalação completa do servidor está em docs/GUIA_INSTALACAO_SERVIDOR.md.

    python -m berga_sentinel.backend.admin --database BANCO maintenance --config maintenance.json
    python -m berga_sentinel.backend.admin --database BANCO maintenance --config maintenance.json --apply

Sem `--apply` só mostra o que faria. O código de saída é 2 quando um canal de
alerta falha, para o systemd registrar a falha.

**Retenção.** O padrão é 90 dias (`retention_days`, de 7 a 3650), contados pela
data em que o backend recebeu o snapshot. Saem juntos o snapshot, a projeção, as
observações, as análises e as tarefas do worker. O snapshot mais recente de cada
agente nunca é apagado, mesmo que seja antigo, para o dashboard continuar
mostrando o estado atual. Snapshots ainda em processamento esperam a próxima
execução. Cada execução apaga no máximo 5000 snapshots numa única transação.
Para rodar só o expurgo: `admin purge --retention-days 90 --apply`. Os backups
seguem o mesmo prazo: apague os mais velhos que o prazo acordado com o cliente.

**Alertas.** Há dois tipos:
- endpoint em silêncio (`alert_contact_states`, padrão `silent`: sem snapshot há
  mais de `silent_after_seconds`, 24 h por padrão; `overdue` também é aceito);
- achado na análise mais recente com severidade em `alert_severities`
  (padrão Crítica e Alta);
- achado de rede na varredura mais recente do auditor, com a mesma regra de
  severidade (tabela "Achados de rede" abaixo).

Achados de postura do Windows (agente 0.2.0) e a gravidade padrão de cada um
(a gravidade sai da pontuação e dos limites `severity_thresholds`, 80/60/40/20):

| Controle | Condição | Gravidade |
|---|---|---|
| Firewall | algum perfil desligado | Média |
| Defender | antivírus desligado | Alta |
| Defender | proteção em tempo real desligada | Alta |
| Defender | assinaturas com mais de 7 dias / proteção contra adulteração desligada | Média |
| Defender | modo passivo sem outro antivírus ativo e atualizado na Central de Segurança | Informativa |
| UAC | desligado | Alta |
| UAC | administradores elevam sem confirmação | Média |
| Windows Update | serviço desativado / mais de 35 dias sem instalar | Alta |
| Windows Update | atualizações pausadas | Média |
| Windows Update | atualizações sem instalar ou reinício pendente | Baixa |
| BitLocker | disco do sistema sem criptografia, suspenso ou descriptografando | Alta |
| Secure Boot | desligado | Média |
| Área de Trabalho Remota | ligada sem NLA | Alta |
| Área de Trabalho Remota | ligada (com NLA) | Média |
| SMBv1 | ligado | Alta |
| Contas internas | Convidado ligada (sozinha ou com o Administrador) | Alta |
| Contas internas | Administrador interno ligado | Média |
| Firewall (agente 0.3.0) | algum perfil aceita conexões de entrada sem regra | Alta |
| Antivírus (agente 0.3.0) | nenhum antivírus ligado na Central de Segurança | Alta |
| Antivírus (agente 0.3.0) | antivírus ligado com assinaturas desatualizadas | Média |
| Contas locais (agente 0.3.0) | mais de uma conta administradora local ativa | Média |

Um controle que o agente não conseguiu ler fica "não avaliado", nunca seguro; um
agente 0.1.0 não coleta os controles novos e a análise fica parcial; um agente
0.2.0 deixa parciais só a regra de entrada do firewall, os antivírus e as contas
locais. No Windows Server (sem Central de Segurança) o antivírus fica "não
avaliado". Para receber
também os de gravidade Média, use `"alert_severities": ["Crítica", "Alta", "Média"]`.

**Achados de rede.** Calculados a cada leitura a partir da última varredura do
auditor (aparelhos que responderam) e das mudanças dos últimos 7 dias; aparecem
no quadro "Achados da rede" da aba Rede e nos alertas. Cada um diz como foi
conhecido: "observado" (o próprio serviço mostrou), "a investigar" (só uma porta
aberta, que sozinha não confirma problema e nunca passa de Média) ou "mudança".
Nenhuma regra chama um aparelho de malicioso nem deduz falha pela versão.

| Regra | Condição | Base | Gravidade |
|---|---|---|---|
| net.telnet | serviço respondeu com o protocolo Telnet | observado | Alta |
| net.ftp_no_tls | FTP não oferece AUTH TLS | observado | Alta |
| net.smb1 | aceitou negociação SMB1 | observado | Alta |
| net.rdp_no_nla | Área de Trabalho Remota aceita sessão sem NLA | observado | Alta |
| net.tls_legacy | aceita TLS 1.0 ou 1.1 | observado | Média |
| net.cert_expired | certificado TLS vencido | observado | Média |
| net.rdp_open | Área de Trabalho Remota com NLA | observado | Baixa |
| net.cert_self_signed | certificado TLS autoassinado | observado | Informativa |
| net.telnet_port | porta 23 aberta sem confirmar Telnet | a investigar | Média |
| net.database | SQL Server, Oracle, MySQL, PostgreSQL, Redis ou MongoDB aceita conexão | a investigar | Média |
| net.remote_admin | VNC, Winbox, TR-069, ADB, ou RDP sem resposta à negociação | a investigar | Média |
| net.camera | gravador de câmeras Dahua ou XMEye | a investigar | Média |
| net.mqtt_cleartext | MQTT sem TLS (1883) | a investigar | Baixa |
| net.new_admin_port | porta de administração ou banco abriu nos últimos 7 dias | mudança | Média |
| net.new_unknown_device | aparelho novo sem nome e sem tipo identificado | mudança | Informativa |

Os alertas de rede levam IP, porta, regra, título, severidade, base e
recomendação, nunca a lista de serviços do aparelho.

Cada condição é enviada uma vez por canal. Se ela some (o achado foi corrigido ou
o endpoint voltou) e reaparece, um novo alerta sai. Se um canal falha, os alertas
dele ficam para a próxima execução, sem afetar o outro canal. O estado fica em
`state_file`, com permissão 0600. Os alertas levam só identificadores, regra,
título, severidade, a recomendação da regra ("O que fazer") e datas, nunca o
inventário.

O e-mail exige TLS (`starttls` na porta 587 ou `tls` na 465) e nunca cai para
texto claro. A senha fica num arquivo 0600 (`password_file`), não na
configuração. O webhook exige `https`, não segue redirecionamentos e envia este
JSON por POST:

    {"schema_version": "sentinel-alerts.v1", "sent_at": "...",
     "alerts": [{"kind": "finding", "client_id": "...", "endpoint_id": "...",
                 "rule_id": "...", "title": "...", "severity": "Alta",
                 "recommendation": "...", ...}]}

Com `secret_file`, o cabeçalho `X-Sentinel-Signature: sha256=<HMAC-SHA256 do
corpo>` permite ao receptor conferir a origem. `ca_file` serve para um servidor
SMTP ou webhook com CA própria.
Guarde os backups fora do servidor, cifrados, pelo prazo de retenção acordado
com o cliente. O backup contém inventário e identidades dos clientes.

## Apagar todos os dados de um endpoint
O expurgo por retenção sempre guarda o snapshot mais recente. Quando um endpoint
deixa de ser monitorado ou o cliente pede a eliminação, desative o agente
(`registry --apply disable --agent-id UUID`) e use `erase-endpoint`:

    python -m berga_sentinel.backend.admin --database BANCO erase-endpoint --client-id UUID --endpoint-id UUID
    python -m berga_sentinel.backend.admin --database BANCO erase-endpoint --client-id UUID --endpoint-id UUID \
      --apply --confirm UUID_DO_ENDPOINT

Sem `--apply` só mostra quantas linhas sairiam. Com `--apply`, `--confirm` precisa
repetir o UUID do endpoint (ou o do cliente, com `--all-endpoints`, que apaga todos
os endpoints do cliente no fim do contrato). Saem todos os snapshots, inclusive o
mais recente, projeções, observações, análises, tarefas do worker, linhas legadas,
fingerprints dos certificados e o cadastro do agente; o endpoint pode ser
cadastrado de novo depois. Tudo numa transação, com `secure_delete` (as páginas
apagadas são sobrescritas); em seguida o arquivo é reconstruído (`VACUUM`), para
que nenhuma página de índice guarde uma chave apagada. Se o `VACUUM` não puder
rodar (banco ocupado), a saída traz `"compacted": false`: os dados já saíram;
rode `admin compact` mais tarde, de preferência com os serviços parados.

Recusas, sem apagar nada: `endpoint_enabled` (agente ainda ativo; com
`--all-endpoints`, basta um ativo), `unknown_endpoint` (UUID inexistente ou de
outro cliente), `worker_busy` (o worker está processando um snapshot dele; tente
de novo em alguns minutos) e `confirmation_mismatch`.

Antes de apagar, o comando grava uma linha `started` no log de auditoria; se não
conseguir gravar, não apaga. Depois grava `completed`. O log padrão é
`admin-audit.jsonl` ao lado do banco (`--audit-log` muda), 0600, só acréscimo,
com data, usuário do sistema (`SUDO_USER` também), UUIDs e contagens, sem dados de
inventário. Código de saída 2: dados apagados, mas a linha `completed` falhou. Os
backups não são tocados: eles saem pela rotação. No servidor instalado pelo
`install.py` use `launch.py admin erase-endpoint ...` (docs/GUIA_INSTALACAO_SERVIDOR.md).

## Falhas e recuperação
- Fila cheia: não aumentar limites sem avaliar retenção; coletor não deve burlar reserva.
- ACK ausente: payload fica pendente; retry consome tentativa durável/backoff.
- Backend fora do ar por muito tempo: a entrada que esgota as tentativas (5 por padrão)
  para de ser reenviada, mas o primeiro ACK válido depois da queda devolve um novo
  orçamento a todas as entradas pendentes esgotadas (inclusive por queda do processo
  durante o envio). Rejeição permanente (ex.: 403, ACK inválido) continua parada.
- Identidade divergente: parar e recuperar arquivo/vínculo; nunca gerar novo UUID.
- UDS residual: opção --recover-stale-socket requer lock, owner, mesmo inode e
  ECONNREFUSED. Socket ativo/ambíguo não é removido.
- Atualização: parar processos, preservar state e instalar release nova por hashes.
- Rollback: release anterior intacta, mesmo estado. Antes de rollback com mudança
  de schema futura, rever compatibilidade; não há downgrade destrutivo automático.
- Uninstall Ubuntu com services-applied.json exige remoção administrativa prévia;
  nenhum registro global ou base operacional é removido pelo comando padrão.


## Limites do instalador
O EXE é x64, requer .NET Framework 4.6+ e inclui CPython. A assinatura com a
CA própria do Sentinel só é reconhecida onde o TI do cliente instala a raiz;
não há certificado de confiança pública (ver docs/CODE_SIGNING.md).
Não usa Python global nem provisiona certificados. O tar exige Python 3.12/venv
existentes. Builds têm manifestos verificáveis; igualdade bit a bit de builds
repetidos não é garantida. Direitos de redistribuição ainda exigem revisão.
Pare os processos antes de atualização/desativação. Reaplique o registro do
serviço Windows após atualização, para selecionar o host da release corrente.
Desativação Ubuntu não encerra processos já iniciados; encerre-os explicitamente
antes. Não há remoção automática de dados ou serviços permanentes.
