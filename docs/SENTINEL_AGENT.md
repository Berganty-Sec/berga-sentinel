# Berga Sentinel Agent — MVP local

## Revisão da arquitetura existente

O repositório é um pacote Python 3.10+, com dataclasses, biblioteca padrão,
ReportLab para PDF e TOML para configuração. A entrada existente abre Tkinter.
A UI coordena autorização de CIDR, worker da auditoria, cancelamento, relatórios,
histórico e comparação. Não havia servidor, protocolo ou agente instalado.

| Área | Funcionamento atual e consequência para o Agent |
| --- | --- |
| `models` | `ScanObservation/ScanSnapshot` são dados de descoberta; `Device/AuditResult` representam auditorias; `Evidence/Finding` separam observação e conclusão. Não possuem estados de coleta por campo nem contrato de endpoint versionado. Criar contrato separado evita modificar snapshots históricos. |
| `scanner`, `neighbors`, `network_interface`, `service_catalog` | Descoberta IPv4 limitada, ARP/ICMP/TCP, concorrência/timeouts/cancelamento, catálogo de portas e interface com rota padrão. O Agent não usa esses módulos nem sonda a rede. |
| `inventory`, `oui`, `fingerprints` | Consolidam por IP, registram procedência e inferem SO/tipo. O UUID do Agent não deve ser associado automaticamente ao IP, MAC ou hostname inferido. |
| `evidence`, `service_fingerprint`, `checks` | Normalizam observações, fazem fingerprints não autenticados e consultam postura do notebook auditor. O Agent consulta seu próprio endpoint com um contrato mais rico; não reutiliza o formato textual de `checks`. |
| `rules`, `rule_engine` | Registro por tipo de evidência e allowlist. As regras Windows de erro/estado ilegível geram findings informativos de score base 10. Um futuro adaptador deve filtrar falhas de coleta, sem alimentar essas regras com erros do Agent. |
| `risk` | Ajusta score por confiança, criticidade/contexto e limites configurados; mantém justificativas. Nenhum score deve existir no Agent. |
| `pipeline` | Scanner → Inventário → Evidências → Regras → Risco, com cancelamento e horário de conclusão. Continua inalterado. |
| `config` | TOML com rejeição de chaves desconhecidas, defaults e limites validados de scanner/regras/relatórios/logs. Agent possui limites próprios, sem alterar o TOML atual. |
| `history` | JSON de `AuditResult`, gravação temporária/replace, limite 25 MiB/500 registros, validação de paths e reconstrução tolerante a campos futuros. Não serve como parser rigoroso do protocolo Agent. |
| `comparison` | Compara mesmo escopo IPv4, ativos por IP e findings por host/regra. Identidade e histórico de endpoint precisam de política própria em uma próxima etapa. |
| `reporting`, `presentation`, `client_log` | HTML/PDF por três públicos, JSON completo, CSV protegido de fórmulas e resumo de cliente. Campos técnicos do Agent não devem aparecer automaticamente na visão cliente. |
| `logging_config`, `output_layout` | Logs rotativos e pasta `output/<audit-id>`; histórico em `output/history`. Agent exporta arquivo explícito separado e usa logger próprio sem configurar o root nem registrar valores coletados. |
| testes | `unittest`: coletores mockados, configuração, inventário/procedência, regras/risco, limites/cancelamento, pipeline, HTML/PDF/CSV/JSON, histórico, comparação e logging. Teste de rede real exige variáveis de autorização/escopo. |

## Arquitetura e arquivos

```text
src/berga_sentinel/agent/
    __init__.py
    __main__.py               # CLI explícita e execução única
    runtime.py                # isolamento e composição do snapshot
    doctor.py                 # diagnóstico local sem valores de inventário
    validation.py             # política de frescor para importação
    local_storage.py          # publicação completa e exclusiva
    collectors/
        __init__.py
        queries.py            # catálogo fixo de consultas locais read-only
        windows.py            # subprocesso limitado e normalização
    models/__init__.py        # contrato 1.0, tipos e codec JSON rigoroso
    transport/__init__.py     # Protocol outbound + exportação local
    config/__init__.py        # limites locais validados
    logging/__init__.py       # logger isolado, sem payloads/saída de comandos
tests/test_agent.py
docs/SENTINEL_AGENT.md
```

Na primeira etapa, somente `README.md` foi alterado entre os arquivos existentes.
A revisão adicionou `agent_evidence.py` no Core e campos opcionais `endpoint_id`
e `agent_id` em `Device`, sem dependência nova. Veja a [revisão técnica](SENTINEL_AGENT_REVIEW.md).

```text
Agora: consultas locais → AgentSnapshot 1.0 → JSON local → validação/associação
       explícita no Core → Evidence → Rules → Risk → Reports → History
Futuro: transporte autenticado, enrollment, revogação e replay protection
```

Há um adaptador local explícito Snapshot → Evidence no Core. A fronteira é o contrato JSON;
`SnapshotTransport.send(snapshot)` é somente de saída. Não há API receptora,
polling, execução de respostas, comando remoto, remediação, instalação como
serviço ou tarefa agendada. O executor aceita apenas IDs do catálogo fixo.

## Contrato

`AgentIdentity`, `EndpointInventory`, `SecurityPosture`, `InstalledSoftware`,
`ServiceState` e `AgentSnapshot` compõem o contrato. Discos, interfaces e perfis
de firewall também possuem modelos próprios. Exemplo inteiramente fictício de um escalar:

```json
{"value": true, "observed_at": "2030-01-01T00:00:00+00:00", "source": "Get-MpComputerStatus", "status": "ok", "error": null}
```

Estados: `ok` (valor observado), `unknown` (não determinado), `not_available`
(fonte/campo ausente), `collection_failed` (consulta falhou), `not_applicable`
(por exemplo, Windows collector em outro SO). Estados sem sucesso carregam
`value=null`; falhas exigem código de erro. Erros não incluem stdout/stderr,
mensagens da máquina nem dados pessoais. Campos ausentes retornam
`not_available`; tipos inesperados retornam `collection_failed`.

As listas possuem contagem/status/procedência próprios: lista vazia com contagem
zero é sucesso; falha com lista vazia não é interpretada como ausência de
software/controle. Cada propriedade dos itens mantém sua procedência.

O decoder rejeita campos desconhecidos/ausentes, chaves duplicadas, versões
não suportadas, tipos incorretos, bool em campo numérico, números negativos,
UUID inválido, timestamps sem fuso, intervalos inválidos, listas acima de 4096,
texto acima de 2048 caracteres e snapshot acima de 4 MiB. Serviços possuem limite
próprio de 128; softwares, 4096. Duplicatas, discos incoerentes e observações fora
do intervalo são rejeitados. Importação valida idade (24 h) e relógio futuro (5 min).
Contagens precisam
corresponder aos itens. A compatibilidade inicial é estrita: schema `1.0` e
Agent `0.1.0`; futuras versões exigem negociação/matriz explícita e testes.

## Dados coletados

- Identidade: hostname, caption/edição, versão/build, arquitetura e uptime pelo
  CIM; UUID aleatório configurado localmente, independente de serial/MachineGuid.
- Hardware: nomes de CPU, RAM total, discos lógicos fixos com total/livre/usado
  em bytes; interfaces físicas com nome/descrição/habilitação.
- Segurança: perfis/configuração do Firewall e categorias das conexões ativas;
  Defender antivírus, tempo real e versão de assinatura; EnableLUA do UAC.
- Windows Update: estado local de `wuauserv` e última instalação bem-sucedida
  conhecida pela API COM. Não busca atualizações online nem calcula pendências.
- Software: DisplayName/DisplayVersion do registro HKLM em duas visões;
  não usa `Win32_Product`, HKCU, perfis pessoais ou caminhos de instalação.
- Serviços: WinDefend, WdNisSvc, mpssvc, wuauserv, BITS, EventLog e
  SecurityHealthService, com estado/start mode quando disponíveis.

Discos físicos/serial, IP/MAC, contas de usuário, documentos, arquivos pessoais,
histórico de navegador, cookies e credenciais não são coletados. Inventário de
software não cobre aplicativos por usuário, Store/MSIX nem software portátil.
Interfaces virtuais são omitidas. Categorias ativas não constituem inferência de
regras efetivas de firewall. Defender desativado não prova ausência de antivírus.

## Execução local

Em endpoint Windows autorizado, após instalação normal do projeto:

```powershell
python -m berga_sentinel.agent --authorized --identity-file .\sentinel-agent-id.txt --output .\agent-snapshot.json
```

Os diretórios devem existir. O ID é criado uma vez e reutilizado. ID corrompido
é rejeitado sem substituição silenciosa. O output deve ser novo: exportação não
sobrescreve arquivo existente. Identidade e exportação são publicadas completas
por rename exclusivo no Windows e hard link no POSIX. Falha de gravação não publica
arquivo incompleto. O scanner/desktop mantém sua entrada original.
Snapshot parcial é válido e deve ser inspecionado pelos status. Em SO diferente,
consultas Windows ficam `not_applicable`; nenhum PowerShell é iniciado.

Cada consulta usa PowerShell do diretório do Windows, sem shell, perfil, janela
visível ou interpolação de argumentos. Timeout padrão 15 s; metadados de updates
30 s; limites configuráveis em Python, até 60 s. stdout/stderr têm buffers
limitados (1 MiB cada por padrão); excesso encerra o subprocesso. Listas caras
limitam itens; ultrapassar o limite sinaliza falha, sem declarar cobertura completa.
Um collector que lança exceção não impede executar os demais. Não existe loop.
Intervalos distintos devem ser implementados por um scheduler futuro separado
das consultas, depois de medir custos em VMs.

## Segurança e riscos conhecidos

- UUID é identificação, não autenticação. Pode ser copiado e reinstalação/perda
  do arquivo muda a identidade. Não existe proteção contra agentes falsos no MVP.
- Snapshot ID e timestamps permitem um envelope futuro, mas não impedem replay.
  Transporte remoto exige enrollment aprovado, identidade criptográfica vinculada
  ao endpoint, TLS com validação, autenticação forte (por exemplo mTLS), revogação,
  nonce/sequence com estado no servidor e janela temporal. Nada disso está implementado.
- Tokens futuros devem usar armazenamento protegido do Windows (DPAPI/Credential
  Manager ou certificate store conforme o mecanismo escolhido), ACL adequada,
  rotação e nenhuma inclusão em config, payload ou logs. Não há segredo no MVP.
- JSON válido não significa fonte confiável. O Core deverá validar limites antes
  do parsing, autenticar o emissor e associar sua identidade ao endpoint; nunca
  inferir autorização/autenticidade do hostname, IP ou UUID informado.
- Arquivos contêm inventário técnico. No Windows, modo POSIX `0600` não aplica
  DACL privativa: pasta/output/ID dependem das ACLs administradas pelo operador.
  Publicação exclusiva evita overwrite e conteúdo parcial visível, mas não fornece
  criptografia. ACLs, diretório confiável e filesystem compatível são necessários.
- Permissões, cmdlets ausentes, políticas de execução, idiomas/edições Windows
  e APIs COM/CIM podem limitar a coleta. Não há elevação automática.
- Um endpoint comprometido pode falsear suas respostas. Inventário do agente é
  observação declarada; não prova integridade/attestation da máquina.
- Testes unitários são mockados; resultados de doctor devem permanecer locais e fora do Git.
  Ainda é necessária validação em VMs Windows 10/11 com
  usuário padrão, permissões reduzidas, Defender ausente e múltiplas políticas.

## Plano incremental

1. **Esta alteração:** contrato, consultas read-only isoladas, execução local,
   JSON limitado, interface outbound e testes offline.
2. **Revisão implementada:** doctor, validação de frescor, adaptador no Core,
   associação aprovada ao endpoint e diagnósticos fora das regras de risco.
   Falta ampliar validação para VMs Windows 10/11 e comparação por identidade
   permanente; o comparador atual continua baseado em IP.
3. Definir trust model/enrollment, protocolo autenticado e replay protection;
   implementar HTTPS somente depois de testes de validação/compatibilidade.
4. Empacotamento transparente, ACLs/credenciais protegidas, fila local limitada e
   scheduler com intervalos por collector, orçamento de recursos e retenção.

Remediação automática e execução arbitrária de comandos continuam fora do escopo.

## Validação

```powershell
python -m unittest discover -s tests -v
```

`test_agent.py` usa fixtures e mocks: sucesso de todos os collectors, ausência,
permissão negada, API falhando, timeout, saída inválida, falha isolada, plataforma
incompatível, contrato rigoroso, buffers/limites, identidade persistida, exportação
local e autorização da CLI. Não consulta o endpoint nem rede reais.

Resultados de execução na máquina de desenvolvimento não são versionados.
A validação automatizada usa fixtures fictícias e mocks; a matriz de compatibilidade
manual permanece pendente até execução autorizada nos cenários definidos.
Veja [prontidão Windows](AGENT_WINDOWS_READINESS.md) para protocolo de testes,
cobertura por fonte e ciclo de vida da identidade.
