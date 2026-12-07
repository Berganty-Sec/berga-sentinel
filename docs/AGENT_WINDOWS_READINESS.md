# Sentinel Agent — prontidão para múltiplos endpoints Windows

## Conclusão desta avaliação

As fronteiras Agent/contrato/validação/adaptador/transport estão preparadas para
projetar o protocolo futuro. **A implantação em uma frota ainda não está validada**:
faltam as quatro combinações manuais abaixo, política definitiva de armazenamento
da identidade/ACL e prevenção operacional de clonagem. Não foi criada comunicação,
API/HTTPS, registro remoto, heartbeat, serviço, tarefa, comando remoto ou atualização.

## Como interpretar software partial

Partial pode indicar DisplayVersion ausente, nulo ou vazio, mesmo quando a fonte
foi lida corretamente. Por exemplo fictício, uma entrada registrada com nome e
sem DisplayVersion tem name=ok e version=not_available. Isso não é automaticamente
permissão negada ou vulnerabilidade; elevação não cria metadados ausentes.

O doctor diferencia esses casos por contadores de propriedade e de fonte.
Resultados reais, nomes, versões e contagens de inventário não são versionados.
[Microsoft: valores de desinstalação](https://learn.microsoft.com/en-us/windows/win32/msi/uninstall-registry-key).

Não são consultados HKCU, perfis pessoais, Store/MSIX/Appx, software portátil,
diretórios de instalação, Win32_Product ou inventário remoto. Sucesso não certifica
cobertura dessas fontes excluídas.

### Correção de portabilidade e diagnóstico

Usar caminhos WOW6432Node com provider implícito dependia da arquitetura do
processo. A consulta agora abre `Registry64` e `Registry32` explicitamente por
`RegistryKey.OpenBaseKey/OpenSubKey(..., false)`, sem escrita. Em OS 32 bits,
Registry64 é `not_applicable`. Fonte ausente é `not_available`; fonte inacessível,
`collection_failed` sanitizado. As duas consultas independentes continuam tentadas.
Erro de leitura/limite em qualquer fonte impede declarar o inventário de software
completo: o snapshot registra falha desse collector, enquanto os demais continuam.

Nomes/versões preservam a procedência da visão. Produtos iguais em visões distintas
são registros distintos; duplicação na mesma fonte continua rejeitada. Doctor
exporta somente contadores por fonte/propriedade, nunca nomes ou versões.
[Microsoft: visões de registro e recomendação de enumeração em duas passagens](https://learn.microsoft.com/en-us/windows/win32/winprog64/accessing-an-alternate-registry-view).

A enumeração .NET conta subchaves, enquanto o provider antigo contava objetos;
comparações devem usar o mesmo denominador.

## Privilégios: evidência, expectativa e limites

Nenhuma das operações implementadas solicita escrita, start/stop/configuração de
serviço, alteração de política ou privilégio administrativo explícito. Isso não é garantia universal de acesso:
ACL de registro/serviço, namespace/provider WMI, política e disponibilidade do
componente podem restringir consulta mesmo em modo read-only.

O diagnóstico descreve o token efetivo, não a categoria da conta. TokenElevationType
limited indica token administrativo filtrado por UAC; full indica token elevado;
default não tem token vinculado e deve ser interpretado junto ao privilégio efetivo.
Uma execução sem elevação de conta administrativa não substitui teste de conta
padrão dedicada. Nenhum nome, SID ou grupo de conta é exportado.
[Microsoft: tipos de elevação](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ne-winnt-token_elevation_type).

WMI pode omitir propriedades sob UAC, inclusive em classes usadas para RAM,
interfaces e discos. Assim, resultado sem erro não garante todas as instâncias ou
propriedades possíveis. [Microsoft: UAC e dados WMI](https://learn.microsoft.com/en-us/windows/win32/wmisdk/user-account-control-and-wmi).
Para serviços, leitura de estado/configuração usa direitos de consulta, separados
dos direitos de modificação; ACL do objeto pode restringir esses direitos.
[Microsoft: permissões de serviços](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights).
WUA possui interfaces de leitura disponíveis a usuários e operações administrativas
distintas; este Agent somente lê resultados locais, sem instalar/baixar/buscar updates.
[Microsoft: segurança de WUA](https://learn.microsoft.com/en-us/windows/win32/wua_sdk/secured-methods-and-properties-in-the-wua-api).

| Collector | Privilégio necessário para o escopo atual | Possíveis incompletudes / Windows 10 e 11 |
| --- | --- | --- |
| identity | Leitura local CIM; elevação não comprovadamente necessária | Caption/arquitetura são rótulos descritivos; versão/build diferem; provider/ACL/uptime indisponível. |
| cpu | Leitura Win32_Processor | Dependência CIM; somente nomes, consulta limitada; não inventaria recursos completos de CPU. |
| ram | Leitura de TotalPhysicalMemory/namespace | UAC/provider pode filtrar propriedades; não lê módulos físicos/seriais. |
| disks | Leitura Win32_LogicalDisk | UAC/provider, volume inacessível/desmontado; somente DriveType=3; total/livre não são garantidos em todo volume. |
| interfaces | Leitura Win32_NetworkAdapter | Classe antiga, políticas/providers e propriedades nulas; apenas adaptadores físicos; não coleta IP/MAC. |
| firewall | Leitura NetSecurity/perfis | Cmdlet/provider/política podem restringir acesso; agora usa **ActiveStore**, configuração efetiva em vez de somente PersistentStore. Não enumera regras efetivas por conexão. |
| active_profiles | Leitura NetConnectionProfile | Sem conexão ativa pode dar lista vazia; categorias únicas; módulos/ACL/política e domínio variam. |
| defender | Leitura do provider Defender | Sensível a ACL, componente removido, antivírus de terceiros, estado passivo e política; administrador também não garante disponibilidade. |
| uac | KEY_QUERY_VALUE no EnableLUA | ACL de registro alterada; valor ausente/inválido; edição/política/reboot podem afetar efetividade do valor. |
| updates_service | Direito de consulta de estado wuauserv | Serviço ausente/desabilitado ou ACL restritiva; stopped não é prova de vulnerabilidade. |
| updates_last | Leitura COM IAutomaticUpdates.Results | COM/WUA ausente/restrito; máquina sem instalação conhecida retorna ausência; não mede patches pendentes. |
| software | Enumerar subchaves/ler valores HKLM nas duas visões | ACL por fonte/entrada; ausência de DisplayVersion; raiz ausente; 32/64/ARM e aplicativos por usuário/Store fora do escopo. |
| services | Namespace CIM + consulta da allowlist | Serviço não instalado, objetos/estado/StartMode ausentes ou ACL restritiva; proteção de serviço não equivale a proibição de toda leitura. |

**Não há collector classificado como obrigatoriamente elevado em todas as máquinas.**
As consultas mais dependentes de ACL/provider são CIM, Firewall, Defender,
serviços e COM. Caso haja permission_denied, comparar manualmente com execução
elevada autorizada; não elevar automaticamente, mudar ACL/UAC ou presumir que
elevação resolverá componente ausente ou metadado que nunca foi registrado.

## Dependência de localização

- Não há parsing de Format-Table, mensagens de erro, DisplayName de serviço,
  cabeçalhos/linhas de comandos ou datas humanas. Saídas são JSON UTF-8, números,
  booleanos, campos de registro e propriedades estruturadas.
- `.ToString()` de Status/NetworkCategory/GpoBoolean é o nome do enum .NET,
  não texto formatado para o idioma da interface. State/StartMode CIM são valores
  do schema, validados como tal; descrição/Caption/OSArchitecture/nomes de software
  podem ser localizados, mas não decidem severidade nem identidade.
- A data de WUA já é UTC; a conversão anterior podia tratar DateTime sem Kind
  como hora local e deslocar o instante. Foi corrigida com SpecifyKind(Utc) e
  formato `o`/InvariantCulture, sem converter UTC novamente.
  [Microsoft: resultados UTC de Automatic Updates](https://learn.microsoft.com/en-us/windows/win32/wua_sdk/iautomaticupdatesresults-properties).
- O parser normaliza o sufixo UTC `Z` para `+00:00` antes de fromisoformat,
  preservando o timestamp original. Isso evita rejeição de datas COM válidas no
  Python 3.10; regressão simula seu parser, sem declarar execução real nesse runtime.
- Framework/ConstrainedLanguage, política de execução/módulos/providers podem
  impedir consultas. Não há bypass dessas políticas. Testar ao menos pt-BR e en-US
  e uma cultura com calendário diferente; não declarar suporte a idioma não medido.
- Windows PowerShell 5.1 e Python >=3.11 são pré-requisitos manuais. x86 em x64,
  Windows 10 x86 e ARM64 continuam sem validação real; visões explícitas corrigem
  um risco de bitness, mas não certificam todas essas arquiteturas.

## Matriz para testes manuais

Legenda: **O** = esperado ok com fonte disponível/permissão de leitura;
**P** = ok ou partial por propriedades opcionais; **C** = condicionado a
componente/ACL/política, com ausência/falha explicitamente registrada;
**NT** = não testado nessa combinação. Em cada célula: esperado → resultado.
As limitações/privilégios por collector constam na tabela acima e valem em todos
os quatro cenários. Administrador significa processo efetivamente elevado.

| Collector | Windows 10 / padrão | Windows 10 / administrador | Windows 11 / padrão | Windows 11 / administrador |
| --- | --- | --- | --- | --- |
| identity | O → NT | O → NT | O → NT | O → NT |
| cpu | O → NT | O → NT | O → NT | O → NT |
| ram | P → NT | P → NT | P → NT | P → NT |
| disks | P → NT | P → NT | P → NT | P → NT |
| interfaces | P → NT | P → NT | P → NT | P → NT |
| firewall | C → NT | C → NT | C → NT | C → NT |
| active_profiles | C → NT | C → NT | C → NT | C → NT |
| defender | C → NT | C → NT | C → NT | C → NT |
| uac | O → NT | O → NT | O → NT | O → NT |
| updates_service | C → NT | C → NT | C → NT | C → NT |
| updates_last | C → NT | C → NT | C → NT | C → NT |
| software | P → NT | P → NT | P → NT | P → NT |
| services | C → NT | C → NT | C → NT | C → NT |

Preencher resultado com status/contadores/tempo/erro, build/edição/arquitetura,
idioma de teste e token, sem nome da conta/máquina. Em VM autorizada, repetir os
quatro cenários e comparar fontes/campos; incluir Defender ausente/passivo,
GPO Firewall, WUA sem histórico/desabilitado, ACL restritiva, entradas software
sem nome/versão e instalação com idioma alternativo. Não alterar essas condições
automaticamente pelo Agent nem atribuir resultado de mock como resultado de VM.

## Comando seguro para outra máquina

Com Python e pacote presentes por preparação manual, na pasta de diagnóstico:

```powershell
python -m berga_sentinel.agent doctor --output .\sentinel-diagnostics.json
```

Se usando uma cópia do repositório sem instalar pacote, primeiro ajustar apenas
o caminho local do módulo: `$env:PYTHONPATH = (Resolve-Path .\src).Path`.
Não precisa instalar ReportLab para executar o doctor pela árvore de fontes;
este caminho usa apenas biblioteca padrão. Não há instalação automática.

Gera **um JSON sanitizado**, além de mostrar o mesmo relatório no console:
versões/build/arquitetura do SO, token, status/tempos, tamanho e contadores por
fonte/propriedade. Não gera snapshot completo, log de inventário, agent_id,
hostname, usuário/SID, IP/MAC, nomes/versões de aplicativos ou conteúdo pessoal.
Não sobrescreve arquivo existente; a pasta precisa existir/permitir gravação.
Sem `--output`, doctor não cria nenhum arquivo.

Retorno 0: todos os collectors ok. Retorno 1: partial/indisponibilidade/falha,
com relatório para análise. Retorno 2: erro de argumento/exportação. O partial
conhecido de versões ausentes é informativo e não finding. Compartilhar somente
esse JSON; usar nomes de arquivo por cenário, sem hostname/nome da pessoa.

## Ciclo de vida de agent_id

| Situação | Comportamento implementado / avaliação |
| --- | --- |
| Criação | Snapshot normal exige `--identity-file`; load_or_create_identity gera UUID4 uma vez e publica completo/exclusivo. Doctor usa UUID efêmero e não cria identidade. |
| Armazenamento | Arquivo ASCII de 36 bytes no caminho informado, fora do código/versão do pacote. Não existe pasta permanente escolhida automaticamente. Caminho relativo depende do cwd. |
| Reinicialização | Próxima invocação no mesmo caminho lê o mesmo ID. Não há serviço/start automático. Não foi efetuado reboot real nesta avaliação. |
| Atualização do Agent | Preservar o arquivo externo e mesmo caminho mantém ID. Nenhum código vincula UUID à versão. Atualizador/instalador não existem. |
| Reinstalação | Arquivo preservado e mesmo caminho: mesmo ID. Arquivo removido/path mudado: novo ID na próxima coleta. Não há migração/reconciliação automática. |
| Arquivo apagado | Próxima coleta cria novo UUID; vínculo antigo do Core deixa de corresponder. Perda não é distinguível de primeira execução. |
| Arquivo corrompido/symlink | Rejeição; não é substituído silenciosamente. |
| Imagem clonada com arquivo | Os clones reutilizam o **mesmo UUID**. Esse risco foi reproduzido em teste copiando o arquivo. Não há detecção local de clone/autenticidade. |
| IP/MAC/hostname alterado | Não altera a identidade; esses valores não são usados para criá-la nem para unificação automática. |

Para piloto manual, fixar caminho absoluto em diretório de estado separado da
versão do pacote, por exemplo `C:\ProgramData\BergaSentinel\agent-id.txt`, com
ACL preparada pelo responsável. Não é criado/configurado pelo Agent. Leitura
pode ser delegada ao executor; escrita/modificação de ID deve ser restrita.
Para imagem-base, **não incluir arquivo de identidade já inicializado**: gerar
por endpoint após clonar. Nunca reutilizar UUID para recuperar clone nem vincular
por MAC/IP/hostname. Preservar ID durante atualização/reinstalação somente do
mesmo endpoint confirmado. UUID não é segredo e não substitui autenticação.

## Critério de avanço

Para liberar implantação multiendpoint: completar a matriz de quatro cenários,
validar idiomas/bitness/GPO/provider, definir caminho/ACL/ciclo de identidade e
procedimento de imagem-base/perda de ID. Depois definir trust model, enrollment,
autenticação, revogação, replay e compatibilidade de versões antes de transporte.
As interfaces estão desacopladas, mas **não autorizaria comunicação operacional
em frota com a cobertura atual**. Nenhuma dessas partes remotas foi implementada.

## Alterações e verificação desta etapa

- Criados `collectors/software_query.py`, `collectors/software_diagnostics.py`,
  `agent/privileges.py`, `tests/test_agent_readiness.py`, esta matriz.
- Alterados `collectors/queries.py`, `collectors/windows.py`, `agent/runtime.py`,
  `agent/doctor.py`, `agent/__main__.py` e `agent/models/__init__.py` para visões
  explícitas/procedência, contadores rigorosos, tipo de token, exportação doctor,
  ActiveStore, UTC/InvariantCulture e aceitação de Z no Python 3.10.
- Pequenos ajustes de testes anteriores: a consulta software agora retorna um
  envelope estruturado; o probe de token é mockado para eliminar dependência do host.
  README e documentos anteriores apontam para esta avaliação. Dados e artefatos locais ficam fora do versionamento.
- Regressões incluem fonte/campo ausente, ACL por fonte, fonte não aplicável/raiz
  ausente, metadata corrompida, duplicação por visão, limites, saída sanitizada,
  token sem dados de conta, persistência/perda/clonagem de ID, OS descritivo localizado,
  Firewall efetivo e UTC/Python 3.10.
- Os 13 scripts passaram no parser do PowerShell. Uma verificação com exceção
  .NET de permissão encapsulada confirmou código permission_denied sanitizado;
  não houve mudança de ACL nem coleta de informação pessoal para induzir a falha.
- A suíte automatizada cobre o contrato e os fluxos com fixtures fictícias e mocks.
  O teste de rede real depende de autorização explícita e é ignorado na execução
  offline. Windows 10/11, conta padrão dedicada, elevação, idiomas, arquiteturas,
  reboot e reinstalação reais permanecem sujeitos à matriz manual; não se deve
  preencher resultados de VM com informações da máquina de desenvolvimento.

## Política de versionamento

Não versionar snapshots reais, doctor, inventário, identidade, logs, caches ou
contadores/versões/tempos coletados de endpoints. Manter essas saídas em output/,
diagnostics/ ou local-artifacts/; .gitignore cobre também os nomes padrão.
Fixtures em testes devem ser integralmente fictícias e não derivadas de registros
reais. Nomes alternativos de saída também precisam da revisão humana antes de git add.

