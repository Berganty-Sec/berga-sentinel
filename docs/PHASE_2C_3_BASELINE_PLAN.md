# Berga Sentinel 2C.3 — plano da baseline reproduzível

Data: 12/10/2026 (America/Sao_Paulo).

Estado: **Incremento 1 — contrato documental**. A autorização desta rodada permite
criar somente este documento. Os demais incrementos, alterações do Git,
instalações, testes, geração de pacotes e operações de laboratório dependem de
autorização posterior. Este plano não comprova execução atual nem autoriza deploy.

## 1. Objetivo e escopo

Preparar uma baseline identificável e reproduzível da implementação 2C.3 a partir
de um checkout limpo, com fonte canônica, testes, dependências, ferramentas de
empacotamento e documentação suficientes. Nenhum gate obrigatório poderá depender
de arquivos não rastreados, venvs locais, evidências privadas ou outras worktrees.

A baseline nova terá identidade própria e preservará o candidato homologado.
Reproduzir a implementação e os gates não significa reconstruir automaticamente
o ZIP histórico byte a byte. Documentação, finais de linha, Python e biblioteca de
compressão podem mudar os bytes. Reprodutibilidade binária exigirá uma política
explícita de normalização e ferramentas fixadas.

Referência de leitura: branch `main`, commit
`a2e545f3d9f0175d72dda668beddaf100ca43297`, versão declarada `0.1.0`.
Antes da criação deste documento, não havia diferenças locais em arquivos
rastreados e havia 92 arquivos não rastreados. Este inventário registra esse
estado anterior; o novo documento acrescenta uma entrada não rastreada.

Não fazem parte desta etapa: processamento central, dashboard, coleta real,
homologação de rede, instalação de serviço, enrollment de produção, mudanças em
certificados, firewall, bancos operacionais ou implantação comercial.

## 2. Inventário e classificação dos 92 arquivos não rastreados

Os caminhos abaixo são relativos à raiz do projeto. A classificação indica
destino proposto, não autorização para apagar, mover, sobrescrever ou publicar.

| Grupo | Quantidade | Função/importância | Risco e tratamento proposto |
| --- | ---: | --- | --- |
| `lab/mtls/berga_sentinel/` | 63 | Cópia de módulos e dados | Alto: importação/implantação de fonte antiga; preservar localmente e excluir da baseline atual |
| `lab/mtls/mtls_lab/` | 6 | Cópia de módulos mTLS | Alto: ambiguidade de imports; preservar localmente e excluir da baseline atual |
| `tests/test_*.py` deste inventário | 13 | Regressões necessárias à validação | P0/P1: revisar e incluir na baseline de desenvolvimento |
| `tests/run_offline.py` | 1 | Executor com bloqueios de I/O | P0: revisar limites e incluir |
| Scripts/template de laboratório | 6 | Preparação e compatibilidade histórica | Alto impacto se executados; ferramentas manuais separadas |
| Documentos | 3 | Auditorias e roteiro operacional | Revisar cronologia e sanitização antes de publicar |
| **Total** | **92** | | |

### 2.1 Cópia `lab/mtls/berga_sentinel/`: 63 arquivos

> Atualização 2026-12-07: a cópia `lab/mtls/berga_sentinel/` foi removida do
> repositório. Nenhum script, unit systemd ou teste a importava; o laboratório
> usa o pacote instalado (`/opt/berga-mtls-lab/.venv`) ou `src/`. O conteúdo
> histórico continua acessível no histórico git (commit `e4ead31`). A cópia
> `lab/mtls/mtls_lab/` (2.2) não foi alterada.

Todos os caminhos desta lista têm esse prefixo. Cada arquivo é material local
preservado, sem participação nos imports, build ou allowlist da baseline nova.

| Subdiretório | Arquivos | Quantidade |
| --- | --- | ---: |
| Raiz | `__init__.py`, `__main__.py`, `agent_evidence.py`, `app.py`, `checks.py`, `client_log.py`, `comparison.py`, `config.py`, `evidence.py`, `fingerprints.py`, `history.py`, `inventory.py`, `logging_config.py`, `models.py`, `neighbors.py`, `network_interface.py`, `oui.py`, `output_layout.py`, `pipeline.py`, `presentation.py`, `reporting.py`, `risk.py`, `rule_engine.py`, `rules.py`, `scanner.py`, `service_catalog.py`, `service_fingerprint.py`, `ui.py` | 28 |
| `agent/` | `__init__.py`, `__main__.py`, `doctor.py`, `local_storage.py`, `privileges.py`, `runtime.py`, `validation.py` | 7 |
| `agent/collectors/` | `__init__.py`, `queries.py`, `software_diagnostics.py`, `software_query.py`, `windows.py` | 5 |
| `agent/config/` | `__init__.py` | 1 |
| `agent/logging/` | `__init__.py` | 1 |
| `agent/models/` | `__init__.py` | 1 |
| `agent/transport/` | `__init__.py`, `https.py`, `winhttp.py` | 3 |
| `backend/` | `__init__.py`, `api.py`, `authenticated_storage.py`, `authentication.py`, `ingestion.py`, `migrations.py`, `models.py`, `registry.py`, `storage.py` | 9 |
| `data/` | `README.md`, `oui.csv` | 2 |
| `mtls_lab/` | `__init__.py`, `api.py`, `deployment.py`, `pki.py`, `send_fixture.py`, `windows_probe.py` | 6 |
| **Total** | | **63** |

### 2.2 Cópia `lab/mtls/mtls_lab/`: 6 arquivos

`__init__.py`, `api.py`, `deployment.py`, `pki.py`, `send_fixture.py` e
`windows_probe.py`. Mesma política de preservação e exclusão da distribuição nova.

Das 69 cópias, 59 são idênticas por SHA-256 às correspondentes em `src/`.
Dez divergem, com risco alto de executar um contrato antigo:

| Caminho relativo a `lab/mtls/` | Área afetada |
| --- | --- |
| `berga_sentinel/agent/__main__.py` | CLI |
| `berga_sentinel/agent/collectors/queries.py` | Escopo de consultas |
| `berga_sentinel/agent/collectors/windows.py` | Execução/normalização |
| `berga_sentinel/agent/local_storage.py` | Identidade/publicação local |
| `berga_sentinel/agent/runtime.py` | Orquestração |
| `berga_sentinel/agent/transport/https.py` | Entrega/ACK |
| `berga_sentinel/agent/transport/winhttp.py` | Transporte nativo |
| `berga_sentinel/backend/api.py` | Ingestão/autenticação |
| `berga_sentinel/backend/models.py` | Contratos do backend |
| `mtls_lab/windows_probe.py` | Probe mTLS |

Correspondência de hash não torna uma cópia descartável. Não há plano de limpeza
ou sincronização dessas árvores neste documento.

### 2.3 Testes e executor: 14 arquivos

Todos os caminhos têm prefixo `tests/`. Os testes podem criar arquivos, bancos,
certificados fictícios e alterar ACLs exclusivamente em fixtures temporárias;
não serão executados nesta rodada.

| Arquivo | Função | Importância/tratamento |
| --- | --- | --- |
| `run_offline.py` | Runner com bloqueios de coleta/rede | P0; revisar exceção de socketpair interno e isolamento |
| `test_backend_api.py` | Contrato HTTP, limites e persistência | P0; incluir |
| `test_mtls_lab.py` | Certificados, TLS em memória e wrapper simulado | P0; incluir |
| `test_phase2b.py` | Migração, autenticação, revogação, ACK e deployment | P0; incluir |
| `test_phase2c_binding.py` | Vínculo cliente/agente/endpoint | P0; incluir |
| `test_phase2c_explicit_delivery.py` | Coleta seletiva/envio autorizado | P0; incluir |
| `test_phase2c_post_audit_paths.py` | Caminhos Windows e expiração | P0; obrigatório no Windows |
| `test_phase2c_post_audit_queue.py` | Falhas SQLite, integridade e limites | P0; incluir |
| `test_phase2c_post_audit_release.py` | Metadata e integridade de pacote legado | P0; separar contexto histórico |
| `test_phase2c_queue_security.py` | ACLs nativas em fixtures | P0; gates nativos Windows |
| `test_phase2c_queued_delivery.py` | Reserva, coleta, fila e confirmação | P0; incluir |
| `test_phase2c_release.py` | Allowlist/imports/integridade 2C.2 | P0; contém duas falhas históricas |
| `test_virtualbox_lab.py` | Transferência, templates e scripts | P1; validação offline das ferramentas |
| `test_windows_backend_flow.py` | Integração sintética ponta a ponta | P0; incluir |

### 2.4 Ferramentas de laboratório: 6 arquivos

Todos os caminhos têm prefixo `lab/mtls/`. São fonte revisável, não autorização
para execução nem instalador comercial completo.

| Arquivo | Função e importância | Risco/tratamento |
| --- | --- | --- |
| `Create-ClientRequest.ps1` | Cria chave CNG/CSR fictício | Alto; manual; limitação de normalização PEM pendente |
| `Install-ClientCertificate.ps1` | Instala certificado em CurrentUser | Alto; manual; não executar no gate offline |
| `prepare-ubuntu.sh` | Instala dependências do laboratório | Alto; resolução sem pins; revisar reprodutibilidade |
| `install-ubuntu.sh` | Instala arquivos/recarrega definições systemd | Alto; fluxo 2A, não instalação completa 2C.3 |
| `prepare-firewall.sh` | Configura UFW mediante confirmação | Alto; separado de reprodução offline |
| `nginx.conf.template` | Template 2A somente probe | Identificar contrato histórico; não confundir com template autenticado 2B |

### 2.5 Documentos: 3 arquivos

Todos os caminhos têm prefixo `docs/`.

| Arquivo | Função | Tratamento proposto |
| --- | --- | --- |
| `PHASE_2C_3_AUDIT_2026_10_12.md` | Auditoria anterior | Preservar cronologia; revisar dados do ambiente e conclusões históricas |
| `WINDOWS_UBUNTU_INTEGRATION_AUDIT.md` | Integração sintética | Publicação somente após revisão/sanitização |
| `WINDOWS_UBUNTU_REAL_RUNBOOK.md` | Roteiro operacional | Revisar identificadores, pré-requisitos, comandos e status antes de publicar |

Não copiar detalhes operacionais privados desses documentos para relatórios
públicos. A inclusão futura no Git exige revisão de conteúdo, não apenas extensão.

## 3. Fonte canônica e conjuntos da distribuição

Fonte canônica: **`src/berga_sentinel/`**. A descoberta de pacotes em
`pyproject.toml` usa `src`; os exportadores devem usar essa mesma origem.

| Conjunto | Conteúdo |
| --- | --- |
| Runtime | Módulos canônicos, dados OUI e metadata de instalação |
| Baseline verificável | Runtime, todos os testes atuais e seus auxiliares, runner, exportador/validador, constraints e documentação |
| Ferramentas de laboratório | Scripts manuais, templates NGINX/systemd e helpers fictícios separados |

Excluir as duas árvores de cópia de `PYTHONPATH`, descoberta de pacotes e
allowlists. Criar gate de origem dos módulos para verificar execução do checkout
ou staging esperado. A baseline não poderá usar `--dependency-path` apontando
para pastas locais como pré-requisito obrigatório.

## 4. Preservação de artefatos históricos

- Não regravar, substituir ou atualizar o ZIP homologado.
- Não alterar `docs/evidence/phase2c3/source-manifest.json` ou
  `release-info-original.json` para representar a baseline nova.
- Preservar evidências privadas, cópias e worktrees; nenhuma limpeza está prevista.
- Identificar separadamente candidato original, commit de consolidação e nova
  baseline validada. Não atribuir testes retroativamente a um commit.
- Gerar candidatos novos somente em destinos exclusivos, com manifesto e
  registro próprios. Recusar overwrite.

O candidato histórico registra SHA-256
`737890fba17dc723e19f10358bd6ceb9b817ac4c82f53d73793b005eaff4cf9a`.
O hash local foi conferido na auditoria de leitura. A comparação de 106 arquivos
de origem encontrou 98 correspondências exatas, um template diferente somente
por finais de linha e sete documentos atualizados. Nenhum módulo Python divergiu
após considerar finais de linha. Isso vincula fonte, mas não valida execução atual.

## 5. Separação dos contratos 2C.2 e 2C.3

As falhas históricas estão em `test_phase2c_release.py`:

- `test_allowlist_covers_all_current_canonical_python_modules`;
- `test_declared_internal_imports_have_packaged_modules`.

A allowlist 2C.2 omite `agent/retry.py`, importado pela CLI atual. O exportador
2C.3 acrescenta esse módulo. Não ampliar silenciosamente um pacote identificado
como 2C.2 para fazê-lo representar a implementação atual.

Plano de correção:

1. Manter verificação de artefatos históricos.
2. Recusar geração 2C.2 a partir de fonte incompatível antes de publicar arquivo.
3. Testar o contrato legado contra referência explícita/coerente e fixtures
   sintéticas, sem cópias locais implícitas.
4. Exigir cobertura canônica e fechamento de imports na baseline nova 2C.3.
5. Não mascarar falhas como skips ou `expectedFailure`.
6. Tornar independente a allowlist da baseline nova; hoje `export-phase2c3.py`
   reutiliza `PHASE2C2_FILES` de `export-lab.py`.

Arquivos previstos: `lab/mtls/export-lab.py`, `export-phase2c3.py`,
`tests/test_phase2c_release.py`, `test_phase2c_post_audit_release.py` e
`test_phase2c_package.py`. A estratégia exata de referência histórica será
revisada antes de implementação; não há autorização para modificar essas fontes.

## 6. Dependências e ambientes Windows/Ubuntu

O projeto declara Python >=3.10, `reportlab>=4.0` e `tomli>=2.0` no Python <3.11.
O build usa `setuptools>=68`. Extras atuais:

| Extra | Dependências declaradas |
| --- | --- |
| `backend-mtls`, `mtls-lab` | FastAPI >=0.115,<1; cryptography >=50.0.2,<51; Uvicorn >=0.30,<1 |
| `mtls-lab-test` | FastAPI >=0.115,<1; cryptography >=50.0.2,<51; HTTPX >=0.28,<1 |
| `backend` | FastAPI >=0.115,<1 |
| `backend-test` | FastAPI >=0.115,<1; HTTPX >=0.28,<1 |
| `dev` | coverage >=7.6; pip-audit >=2.10.1 |

`dev` não define sozinho todas as dependências da suíte ampla. Planejar extra de
testes completo e constraints por ambiente, incluindo transitivas e ferramentas
de build. Não transferir uma venv Windows para Ubuntu.

| Ambiente | Referência/uso | Gates e limites |
| --- | --- | --- |
| Windows 11 x64, Python 3.14.7, SQLite 3.50.4 | Registro histórico principal | ACLs/caminhos Windows; transporte real não executado na baseline offline |
| Ubuntu 24.04, Python 3.12.3, SQLite 3.45.1 | Registro histórico do backend | Gates portáveis, API ASGI e pacote; sem iniciar NGINX/systemd |
| Python 3.10–3.13 | Compatibilidade declarada e matriz CI atual | Runtime e disponibilidade das versões fixadas ainda NÃO VERIFICADOS nesta rodada |
| Windows PowerShell 5.1, WinHTTP/Schannel/CNG | Fontes e transporte Windows | Mocks/fixtures no gate; validação operacional separada |
| NGINX, systemd, UFW e OpenSSL | Infraestrutura de laboratório Ubuntu | Ferramentas manuais; não executar no CI offline |

O registro homologado cita ReportLab 5.0.1, cryptography 50.0.2, FastAPI 0.142.4,
HTTPX 0.28.1 e Uvicorn 0.54.0. São referências históricas, não uma resolução
completa homologada para cada Python/plataforma. Disponibilidade, compatibilidade
e dependências transitivas permanecem **NÃO VERIFICADAS** nesta rodada.

### ReportLab

O log amplo antigo registra `ModuleNotFoundError: No module named 'reportlab'`
no teste de exportação CSV/JSON/PDF. ReportLab já é dependência obrigatória.
Tratar como ambiente incompleto; não presumir defeito no gerador nem aprovação
do gate. Core/PDF deve executar no ambiente declarado, com preflight de
dependências que falha claramente, sem skip por dependência obrigatória ausente.

### CI

`quality.yml` atualmente usa Windows/Python 3.10–3.13, instala `.[dev]`, executa
descoberta direta de testes e `pip-audit`. Planejar jobs Windows/Ubuntu de
referência, jobs de compatibilidade, constraints, runner offline, staging do
pacote e skips permitidos explicitamente. Auditoria de dependências que consulta
fontes externas será um job separado, fora dos gates offline.

## 7. Gates obrigatórios de validação offline

Nenhum gate foi executado nesta rodada. Sua execução futura depende de autorização.

| Gate | Verificações obrigatórias | Critério de aceite |
| --- | --- | --- |
| Ambiente | Dependências completas, `pip check`, versões Python/SQLite/SO | Sem dependência obrigatória ausente; versões registradas |
| Fonte/imports | Origem canônica e fechamento de imports | Nenhum import de cópia lab, worktree ou dependência local implícita |
| Core/PDF | Pipeline sintético, regras, risco e HTML/PDF/CSV/JSON | Todos os testes obrigatórios aprovados no mesmo ambiente declarado |
| API/autenticação | ASGI em memória, binding, revogação, commit e deduplicação | Negativos sem escrita; ACK somente após commit; replay idempotente |
| Fila/retry | Reserva, integridade, migração, budget, cooldown, crash e recuperação | Sem perda silenciosa, envio precoce ou reset de orçamento |
| Windows nativo local | ACLs e caminhos em fixtures temporárias | Aprovação no Windows de referência; sem alterar recursos operacionais |
| Pacote | Allowlist, manifesto, exclusões, fechamento e overwrite | Conteúdo completo, privado excluído e destino existente preservado |
| Staging | Gates sobre bytes extraídos em diretório novo | Mesmos contratos aprovados sem recorrer ao checkout original |
| Portabilidade | Gates portáveis Ubuntu e jobs de compatibilidade | Sem falhas ou skips inesperados; suporte limitado à evidência produzida |

O runner bloqueia coleta/subprocessos e conexões externas, mas não é um sandbox
universal. A exceção de `socketpair` interno do Windows deve ser revisada e
documentada. Não iniciar servidores nem executar scripts de provisionamento.

Remover da sessão de testes as variáveis que habilitam auditoria de rede real.
TLS em memória, API ASGI e certificados fictícios não comprovam Schannel/NGINX
remotos. Skips específicos de plataforma serão listados e não contarão como
aprovação; dependências faltantes nunca serão skips aceitáveis em gates obrigatórios.

`test_phase2c_homologation.py` procura uma fonte antiga em worktree ignorada.
Classificar esse caso como evidência histórica opcional, fora do gate obrigatório
do checkout limpo. Manter obrigatório o contrato portátil v1 existente. Não copiar
a worktree inteira nem excluir silenciosamente cobertura sem substituição explícita.

## 8. Exclusão de arquivos sensíveis

Excluir do Git público, baseline e relatórios públicos:

- Chaves privadas, PFX/P12 e certificados operacionais.
- Tokens, `proxy-secret`, `proxy-identity.conf`, `.env` e credenciais.
- Cadastros, allowlists efetivas, bindings e identificadores reais de clientes.
- Identidades locais, snapshots e inventários reais.
- SQLite, journals, WAL/SHM, backups e restaurações operacionais.
- Logs brutos, diagnósticos e evidências privadas de homologação.
- Configurações efetivas de NGINX/systemd/firewall com dados do ambiente.
- Venvs, caches, worktrees e diretórios de artefatos locais.

Templates, código de fixtures e documentação sanitizada podem ser distribuídos
após revisão. Arquivos gerados pelos testes permanecem em temporários exclusivos.
Usar allowlist explícita e regressões com decoys privados fictícios; `.gitignore`
não garante ausência de segredos. Não procurar ou imprimir segredos operacionais
como parte da preparação documental. Ausência global de segredos: **NÃO VERIFICADA**.

## 9. Sete incrementos e critérios de aceite

| Incremento | Arquivos/entrega | Validação futura | Critério de aceite |
| --- | --- | --- | --- |
| 1 — contrato documental | Somente `docs/PHASE_2C_3_BASELINE_PLAN.md` | Existência, conteúdo e preservação dos demais arquivos | 92 arquivos classificados; fontes, preservação, exclusões e gates definidos |
| 2 — fonte versionável completa | 13 testes, runner, seis ferramentas e documentos após sanitização | Revisão de conteúdo, imports e dependências entre testes | Nenhum recurso obrigatório depende de arquivo não rastreado; cópias preservadas/excluídas |
| 3 — ambientes | `pyproject.toml`, novos constraints/manifests Windows/Ubuntu | Resolução isolada, preflight, `pip check`, Core/PDF | Dependências completas, versões e suporte efetivo registrados |
| 4 — contratos de exportação | Exportadores e testes de release/pacote | Fechamento de imports, integridade, exclusões e overwrite | 2C.2 incompatível recusado; baseline nova completa; ZIP original intacto |
| 5 — runner/gates | `run_offline.py`, validador e teste de homologação | Bloqueios de I/O, origem de módulos, staging e skips | Gates independentes de worktrees/venvs locais |
| 6 — CI | `.github/workflows/quality.yml` | Jobs Windows/Ubuntu, compatibilidade e pacote extraído | Gates obrigatórios aprovados; falhas não mascaradas |
| 7 — documentação/candidato novo | README, fechamento, documento de pacote e novo registro | Reprodução em checkout limpo e candidato exclusivo | Commit, manifesto, ambientes e resultados correlacionados |

Cada incremento será revisado isoladamente. Registro no Git, instalações,
execuções e geração de pacote exigem autorização posterior. Não há commit,
push, atualização de worktree ou publicação autorizado por este documento.

### Correções documentais previstas no Incremento 7

- Corrigir afirmações de fila/retry apenas planejados.
- Delimitar fábrica offline versus API autenticada.
- Separar homologação histórica, consolidação Git e validação da baseline nova.
- Registrar o commit de consolidação sem atribuir execução retroativa.
- Explicar limite padrão de 256 endereços e máximo configurável de 65.536.
- Separar testes offline e ensaios reais autorizados.
- Explicitar que coleta/sondagem de leitura ainda produz arquivos e tráfego.
- Manter cenários não homologados e ausência de aceite comercial.
- Atualizar o fechamento que ainda descreve um commit proposto, preservando a
  cronologia do aceite e as evidências originais.

## 10. Reprodução futura em checkout limpo

Procedimento planejado; não executado nem autorizado nesta rodada:

1. Obter o commit exato da baseline nova em diretório separado, sem sobrepor
   fonte ativa, worktrees, filas ou artefatos históricos.
2. Criar ambiente isolado adequado ao Windows/Ubuntu escolhido. Não reutilizar
   venv nem pasta de dependências do checkout de desenvolvimento.
3. Instalar dependências pelos constraints; registrar SO, arquitetura, Python,
   SQLite, ferramentas de build e versões diretas/transitivas.
4. Executar preflight e gates offline pelo runner, sem variáveis de autorização
   de rede. Usar apenas fixtures novas em temporários exclusivos.
5. Gerar candidato com nome próprio e destino inexistente; recusar overwrite.
6. Verificar hash, manifesto, allowlist, imports e exclusão de material privado.
7. Extrair em staging novo e executar gates sobre os bytes do candidato, sem
   imports ou arquivos de apoio externos ao conjunto distribuído.
8. Registrar commit, hashes, matriz, resultados, skips permitidos e limitações.
   Compartilhar somente resumo sanitizado.

Conclusão objetiva da Etapa 1:

- Checkout limpo contém todos os recursos obrigatórios.
- Nenhum gate requer arquivo não rastreado, worktree ou dependência local implícita.
- ReportLab e extras necessários estão no ambiente declarado.
- Não há falha nem skip inesperado nos gates obrigatórios.
- O pacote extraído passa pelos contratos definidos.
- Exclusões de dados privados são verificadas com fixtures.
- Candidato homologado original permanece intacto.

## 11. Riscos, limitações e itens não verificados

| Item | Estado/risco |
| --- | --- |
| Execução atual da suíte | NÃO VERIFICADO; resultados antigos não são validação atual |
| Infraestrutura Ubuntu e mTLS atuais | NÃO VERIFICADO; nenhuma conexão remota nesta preparação |
| Coleta real identity/cpu/ram | NÃO VERIFICADO nesta preparação; homologação de mecanismos usou fixtures |
| Python mínimo e outras plataformas/volumes | Compatibilidade real NÃO VERIFICADA; gramática não substitui runtime |
| Cópias divergentes | Risco de import/deploy errado; preservar e excluir dos caminhos ativos |
| Pacote histórico versus baseline nova | Documentos/normalização diferem; não prometer igualdade binária |
| Dependências sem lock completo | Risco de drift; pins históricos não resolvem toda a matriz |
| Exportação 2C.2 da fonte atual | Incompatibilidade conhecida; duas falhas históricas, sem nova execução |
| ReportLab ausente em ambiente antigo | Gate amplo incompleto; aprovação em outro ambiente não o torna verde |
| Runner offline | Bloqueios parciais e exceção interna Windows; revisão necessária |
| Fonte antiga em worktree | Gate opcional não reproduzível no checkout limpo; contrato portátil obrigatório |
| CSR Windows | Normalização PEM histórica pendente; não modificar certificado/chave existente |
| Crash/restart versus energia/reboot | Ensaios não equivalentes; energia/reboot físico não comprovados |
| Perda de ACK | Descarte local documentado; perda TCP física após commit não comprovada |
| Evidências integrais privadas | Não inspecionadas nesta rodada; hashes/resumos não substituem reprodução |
| Prontidão comercial | Fora do aceite: processamento central, dashboard e operação comercial não concluídos |

Não instalar dependências ou iniciar serviços para resolver incertezas nesta
rodada. O único resultado autorizado é este documento. Após sua verificação,
aguardar nova autorização antes de qualquer outro incremento.
