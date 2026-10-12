# Fase 2C.1 — baseline e contrato de integração

Data: 2026-10-09. Entrega autorizada: documentação e novos testes offline separados.
Não implementa coleta/envio operacional, fila, retry, scheduler, serviço, quotas,
retenção automática ou migração. Nenhum parâmetro proposto abaixo está ativado.

Incremento posterior: [Fase 2C.2 — coleta e envio explícitos](PHASE_2C_2.md)
implementa seleção prévia de grupos básicos e comando explícito, com expectativas
opcionais de vínculo no POST. As afirmações desta baseline e os 24 testes abaixo
são históricos da 2C.1; resultados 2C.2 e pendências de homologação ficam separados.

## 1. Estado e evidências

| Categoria | Evidência e limite |
| --- | --- |
| Implementado localmente | Coleta/exportação local; transporte WinHTTP; cadastro, autenticação, ingestão e persistência 2B; ACK e idempotência |
| Testes históricos | Registro anterior de 213 testes, 212 aprovados e um ignorado; não reexecutado como tal nesta entrega |
| Validação relatada | Operador informou probe 2A, POST de fixture fictícia, ACK e uma linha autenticada no Ubuntu; não reproduzidos na 2C.1 |
| Novos testes 2C.1 | Testes separados sobre contratos atuais, com fixtures fictícias e mocks; resultado registrado ao concluir a execução |
| Não verificado aqui | VMs, configuração implantada, bancos reais, certificados Windows, matriz Windows/Ubuntu e segurança de produção |
| Não implementado | Integração da coleta com envio, seleção de campos antes da coleta, fila, retry, quotas por cliente e processamento central |

Fonte Python canônica: `src/berga_sentinel/`. O exportador
`lab/mtls/export-lab.py` usa allowlists explícitas apontando para essa árvore.
Scripts/templates continuam em `lab/mtls/`. A comparação de 67 pares Python
encontrou uma diferença: o probe em `src/` delega ao WinHTTP compartilhado;
`lab/mtls/mtls_lab/windows_probe.py` conserva a versão independente anterior.
Ambas foram preservadas. Não usar a cópia antiga como origem de atualização 2B.
Não é necessário sincronizá-la para estabelecer a fonte canônica.

HEAD e referência local `origin/main` na auditoria: `c35f312`, diferença 0/0.
Implementação 2B adicional não rastreada; não houve fetch/consulta ao GitHub.
Esses fatos não identificam a versão instalada nas VMs.

## 2. Identidade e confiança existentes

- `client_id`: UUID administrativo do cliente, obtido exclusivamente do cadastro.
- `agent_id`: UUID canônico não nulo da instalação, persistente e globalmente único
  no cadastro. É declarado no snapshot, mas não constitui autenticação.
- `endpoint_id`: UUID administrativo globalmente único, vinculado ao agente no
  cadastro; não é deduzido de hostname, IP, MAC ou payload.
- Credencial: fingerprint SHA-256 do certificado completo, vinculada ao agente.
  SHA-1 é somente identificador de lookup no repositório Windows CurrentUser MY.
- Agente e credencial precisam estar ativos; a autorização é reconsultada dentro
  da transação de escrita. Não existe reassociação ou reativação silenciosa.
- `client_id` e `endpoint_id` não são campos do snapshot 1.0. Headers externos
  não podem escolher cliente. ACK devolve endpoint, mas não devolve cliente.
- Duplicata: mesma chave `(client_id,agent_id,snapshot_id)` e conteúdo canônico
  retorna 200. Conteúdo diferente retorna 409 sem sobrescrever o original.
- Registros legados `authenticated=0` nunca são promovidos automaticamente.

Proposta futura: envio exige arquivo de identidade já existente, correspondente
ao cadastro aprovado. Não criar UUID durante envio/retry para contornar falhas.
Clone, perda de identidade, troca de cliente e reinstalação exigem revisão local.
Reutilizar identidade somente para o mesmo endpoint confirmado; não provisionar
certificado nem corrigir cadastro automaticamente.

## 3. Configuração e autorização propostas

Não há configuração operacional de envio integrada à CLI atual. O contrato futuro
requer configuração local restrita por ACL e validada antes de qualquer coleta:

| Parâmetro | Regra proposta |
| --- | --- |
| Destino | HTTPS, DNS aprovado, porta 443, caminho `/v1/snapshots`; sem usuário/senha, query, fragmento ou redirect |
| Identidade | Caminho local de UUID existente; endpoint esperado canônico; cliente esperado apenas como contexto administrativo, nunca autoridade do payload |
| Certificado | Thumbprint SHA-1 exato, CurrentUser MY do executor aprovado; chave CNG não exportável |
| Perfil autorizado | Cliente/endpoint, grupos de campos, finalidade e prazo aprovados pelo operador; autorização explícita por execução |
| Armazenamento | Diretório local exclusivo por instalação/cliente, ACL restrita; sem reutilizar dados do laboratório |
| Limites | Bytes e timeouts validados; políticas futuras dependem de aprovação e implementação separadas |

Uma flag registra a declaração do operador, não comprova permissão organizacional.
Autorização de coleta local não autoriza automaticamente transmissão. Ambos os
escopos devem ser explícitos; o servidor não pode ampliar a coleta por respostas.
Segredo interno NGINX/backend nunca vai ao agente ou ao repositório.

## 4. Snapshot existente e minimização proposta

Contrato atual: `schema_version=1.0`, `agent_version=0.1.0`; ambas as versões são
validadas exatamente. Top-level: `schema_version`, `agent_version`, `snapshot_id`,
`started_at`, `completed_at`, `identity`, `inventory`, `security`,
`software_status`, `software`, `services_status`, `services`. Campos desconhecidos,
ausentes, JSON com chaves duplicadas e versões incompatíveis são rejeitados.

Cada escalar é `CollectedField(value,observed_at,source,status,error)`.
Estados: `ok`, `unknown`, `not_available`, `collection_failed`, `not_applicable`.
Somente `ok` tem valor; `collection_failed` exige código sanitizado permitido.
Observações pertencem ao intervalo do snapshot; timestamps exigem timezone.
Proposta de emissão futura: UTC. O parser existente aceita outros offsets válidos.
Metadados de tempo não comprovam frescor nem autenticidade do conteúdo.

Limites existentes: snapshot 4 MiB; texto 2.048 caracteres; listas até 4.096 itens,
exceto serviços até 128. Contadores/status devem corresponder à lista. Digest é
SHA-256 do JSON canônico UTF-8, chaves ordenadas e separadores compactos, não dos
bytes arbitrários do arquivo recebido. UUID e conteúdo permanecem iguais no retry.

### Perfil básico e extensões: ainda propostas, sem permissão de execução

| Grupo/campos do schema existente | Política proposta e finalidade |
| --- | --- |
| Metadados e `identity.agent_id` | Obrigatórios para contrato, vínculo e idempotência; UUIDs são identificáveis no contexto do cadastro |
| `identity.windows_edition`, `windows_version`, `windows_build`, `architecture` | Básico autorizado: compatibilidade e postura do sistema |
| `inventory.cpu`, `ram_total_bytes` | Básico autorizado: capacidade técnica; CPU descritiva, sem serial |
| `security.firewall_profiles` (nome/enabled), `active_profiles`, Defender (enabled/realtime/signature), UAC, serviço de updates e última instalação | Básico autorizado: postura; perfis fixos, sem nome de rede. Horário de atualização não identifica CVE |
| `services` (name/state/startup_type) | Básico autorizado, somente allowlist atual: WinDefend, WdNisSvc, mpssvc, wuauserv, BITS, EventLog, SecurityHealthService |
| `identity.hostname`, `uptime_seconds` | Extensão com autorização adicional e necessidade demonstrada; hostname pode identificar pessoa/organização |
| `inventory.disks` (name/total/free/used) | Extensão: capacidade por volume, sem label, serial, caminhos ou lista de arquivos |
| `inventory.interfaces` (name/description/enabled) | Extensão: nomes livres podem identificar redes/usuários; revisão de necessidade antes de habilitar |
| `software` (name/version) | Extensão: inventário somente HKLM/Uninstall já suportado; sem HKCU, usuário, licença ou caminho de instalação |

Contadores de listas fazem parte do contrato, sem metadados adicionais de usuário.
Excluir contas, e-mails, SID, credenciais, tokens, chaves, serial de hardware,
IP/MAC, SSID, arquivos pessoais, caminhos, comandos e logs de endpoint. Alguns
desses campos nem existem no schema atual; não introduzi-los como campos extras.
`source` e `error` precisam permanecer sanitizados, sem conteúdo bruto de comandos.

Não coletar campo negado apenas para ocultá-lo posteriormente. Runtime atual executa
todas as consultas conhecidas: aplicar perfil antes da coleta é trabalho posterior.
O contrato 1.0 não possui estado `not_authorized`. Proposta compatível para omissão
deliberada: escalar com `value=null,status=unknown,error=null,source=Local/collection-policy`;
listas vazias com contador no mesmo estado e valor nulo. `unknown` não significa
ausência de risco. Motivo da omissão fica no contexto local de autorização, sem
inventar código de erro ou alterar schema. Essa representação é testável com fixture,
mas sua aplicação a coletores permanece não implementada.

## 5. ACK, erros e mTLS existentes

ACK JSON exato: `created`, `received_at`, `state`, `authenticated`, `agent_id`,
`snapshot_id`, `digest`, `endpoint_id`. Resposta máxima aceita pelo transporte:
4 KiB. `created=true` somente em 201; `created=false` em 200; `authenticated=true`;
state em `pending/processed/failed`; IDs/digest iguais ao envio e endpoint esperado.
Timestamp deve ser válido. Campos extras, ausentes, JSON duplicado ou divergências
impedem confirmação. Transporte retorna `None` apenas após validar tudo, como exige
`SnapshotTransport.send()`. ACK confirma commit, não execução de regras ou coleta.

| Resposta/falha | Comportamento existente / tratamento futuro proposto |
| --- | --- |
| 201 / 200 | Persistido novo / duplicata equivalente; confirmar somente ACK válido |
| 400 | Content-Length inválido; intervenção, sem retry cego |
| 403 | Canal, certificado ou vínculo não autorizado; não trocar identidade ou fazer fallback |
| 409 | Conteúdo conflitante; preservar e investigar, não gerar outro snapshot_id |
| 413 | Tamanho excedido; não dividir/truncar silenciosamente |
| 415 | Content-Type/Content-Encoding não suportado; corrigir contrato |
| 422 | Snapshot inválido; preservar diagnóstico sanitizado |
| 503 | Banco indisponível; candidato a retry limitado |
| 507 | Capacidade esgotada; suspender envio automático e pedir intervenção |
| Gateway: 404/405, 413, 5xx | Rota/método/limite/upstream; gateway pode responder sem ACK; classificar após análise |
| Rate limit | NGINX limita por IP; template atual não configura 429, e rejeição pode ser 503. Suporte futuro a 429/Retry-After precisa implementação própria |
| Timeout/ACK perdido | Resultado incerto: reenviar o mesmo snapshot para obter idempotência |
| TLS/ACK inválido | Não confirmar entrega; falha TLS/ACK adulterado exige intervenção, sem rebaixar segurança |

Transporte atual converte HTTP rejeitado, erro TLS e ACK inválido em `DeliveryError`
genérico e não implementa classificação, recibo retornado ou retry. A tabela de
tratamento futuro não altera isso. Ingestão aceita conteúdo histórico; seleção de
estado atual/frescor exigirá política posterior.

Windows → WinHTTP/Schannel/CNG → NGINX mTLS → socket Unix protegido → backend.
Windows valida nome/cadeia/validade do servidor, exige chave CNG não exportável,
desabilita proxy, redirects, cookies e autenticação HTTP automática; TLS nativo
limitado a 1.2. NGINX exige certificado cliente e cadeia/validade, substitui headers
externos, permite TLS 1.2/1.3 e encaminha certificado para o backend.
Backend exige `scope.client=None`, token privado de 256 bits em header único,
`SUCCESS`, certificado com validade/EKU clientAuth/CA=False e cadastro ativo.
O token não substitui permissões do socket nem protege contra root/host comprometido.
Sem listener TCP do backend, sem API offline implantada, sem PEM/PFX de chave no
agente e sem overrides de validação TLS. Desativação no cadastro bloqueia ingestão;
não implementa CRL/OCSP ou revogação TLS. PKI do laboratório não é PKI de produção.

## 6. Interfaces futuras, sem implementação nesta entrega

| Fronteira | Contrato proposto e reutilização |
| --- | --- |
| Autorização/configuração | Validar escopo local, identidade existente, endpoint e perfil antes de coletar; nenhum import inicia ação |
| Coleta | Reutilizar `collect_snapshot(agent_id,config,collectors,diagnostics)` após permitir seleção de consultas; retorno `AgentSnapshot` |
| Exportação local | Preservar `LocalFileTransport(path,max_bytes).send(snapshot)` e CLI atual, sem sobrescrita |
| Pendência | Interface futura `enqueue(snapshot,context)` retorna referência durável; conteúdo imutável, contexto da instalação separado do payload |
| Entrega | Reutilizar `WinHttpSnapshotTransport(...).send(snapshot)`; requester injetável para testes; chamada explícita, outbound-only |
| Confirmação | Interface futura `confirm(reference)` só após send bem-sucedido; falha/interrupção preserva pendência; sem comandos recebidos do servidor |
| Classificação | Extensão futura de erros tipados para distinguir rejeição permanente, transitória e resultado incerto; manter compatibilidade de `send()->None` |

Não criar um orquestrador que execute o runtime integral e chame isso de minimização.
Não substituir o contrato atual ou ativar transporte na CLI nesta fase.

## 7. Políticas iniciais propostas e justificativa

Aprovado: documentar e testar offline o contrato existente. NÃO aprovados para
ativação: valores e perfis abaixo. Sua implementação exige entrega posterior.

| Política proposta | Valor / ação | Justificativa e limite |
| --- | --- | --- |
| Fila por instalação | 32 snapshots ou 64 MiB de payload, primeiro limite atingido | Até 16 snapshots de 4 MiB; reserva de metadados/journal separada, sem promessa de quota física |
| Fila cheia | Bloquear novas coletas; não apagar pendências | Evita descarte silencioso e exposição crescente |
| Idade da pendência | 7 dias desde enqueue; depois bloquear envio automático | Dados antigos exigem revisão; não excluir automaticamente nem mudar snapshot_id |
| Tentativas | 5 no total por pendência por ciclo explicitamente autorizado, incluindo primeiro envio | Limita pressão; esgotamento preserva dado, próximo ciclo exige ação local |
| Backoff | Bases 5, 10, 20 e 40 s entre as cinco tentativas; jitter uniforme de 0,5–1,5 da base, teto 300 s | Evita sincronismo; Retry-After futuro nunca antecipa envio e, acima do teto, suspende ciclo para revisão |
| Erros permanentes | 403/409/413/415/422, contrato, TLS e ACK inválido: suspender para intervenção | Evita loops e fallback inseguro |
| Erros transitórios | Timeout/ACK perdido/503; 429 somente se configurado e classificado futuramente | Reenviar mesmos bytes/identidade; resposta incerta pode já ter commitado |
| Capacidade 507 | Suspender automático até revisão administrativa | Retry não libera capacidade |
| Pendência confirmada | Remover da fila somente após ACK válido; exportação local independente não é apagada | Janela ACK/delete permite reenvio seguro da mesma chave |
| Retenção central | 30 dias por cliente a partir de received_at, proposta sujeita a finalidade e obrigações | Nenhuma exclusão implementada; purge precisa autorização e backup consistente |
| Quota lógica por cliente | 2.000 snapshots ou 64 MiB de payload; primeiro limite atingido | Reduz monopolização, inclui histórico autenticado do cliente, sem reservar recursos |

Limites globais existentes: 10.000 registros, 256 MiB de payload e 512 MiB de
banco, com timeout de lock de 5 s; contagem de ingestão autenticada soma tabela
legada e autenticada. Cadastro e journal também consomem espaço; limites não são
quotas físicas de diretório. Quotas por cliente ainda não existem e não eliminam
negação de serviço pelo orçamento global. Retenção pode reduzir capacidade, mas
não deve retirar a idempotência de pendências dentro da janela de retry; qualquer
reenvio após purge precisa política explícita posterior.

Isolamento futuro: consultas exigem client_id do contexto autorizado; autorização
e quota rechecadas na mesma transação. Fila/configuração são exclusivas do vínculo
cliente/agente/endpoint; não reaproveitar em outro cadastro. Backups, logs e
diagnósticos seguem restrição de acesso, sem inventário, IDs ou credenciais em logs
compartilhados. Banco compartilhado pressupõe servidor confiável: isolamento
lógico não é proteção contra root nem substitui controles de leitura/relatórios.

## 8. Testes, resultados e critérios de aceite

Novo arquivo separado: `tests/test_phase2c_contract.py`. Fixtures são construídas
em memória com IDs e horários fictícios; transporte usa requester mockado. Não
carregar snapshots, identidades, bancos ou certificados do laboratório.
Testes verificam schema, versões, omissão proposta representável, identidade,
ACK, destinos inseguros, ausência de coleta durante envio e fonte selecionada pelo
exportador. Inspeção estática da allowlist não gera pacote de implantação.
Exportação local é verificada com arquivo fictício temporário, sem sobrescrita.

Execução com Python existente, sem instalar extras, com bytecode desabilitado e
rede/subprocessos bloqueados no runner offline. Testes dependentes de extras
ausentes são reportados como não executados, nunca como aprovados. A suíte histórica
de 213 casos e testes de endpoints não fazem parte da comprovação desta entrega.

### Resultado desta entrega (2026-10-09)

- Primeira execução: `python -B -m unittest discover -s tests -p test_phase2c_contract.py -v`.
  16 testes executados, 15 aprovados e um erro de permissão no diretório temporário
  padrão do sandbox durante exportação local/cleanup. Não foi falha de asserção
  do contrato. Nenhum teste existente ou novo foi alterado para contornar o erro.
- Execução final: Python da `.venv`, `-B`, runner em memória com `tempfile.tempdir`
  apontando para a raiz de visualizações autorizada da sessão. Rede/DNS e Popen
  bloqueados por mocks; suite selecionada explicitamente:
  `test_phase2c_contract`, `test_agent.ModelTests`, `test_agent.LocalTransportAndCliTests`.
  **24 testes executados, 24 aprovados, zero falhas/erros/ignorados**:
  16 novos testes 2C.1 e oito regressões existentes, sem editar estes últimos.
- Regressões existentes usam runners de coletores com fixtures fictícias;
  nenhuma consulta Windows real foi executada. Exportação e identidade temporárias
  foram exercitadas apenas com conteúdo fictício em diretório isolado autorizado.
- `find_spec` na `.venv` confirmou ausência de FastAPI, HTTPX, cryptography e
  Uvicorn. Suítes backend/2B/mTLS dependentes desses extras não foram executadas;
  não houve instalação ou procura de dependências em dados de laboratório.
- O launcher Python emitiu aviso de localização do executável; a execução final
  terminou com exit code 0 e unittest OK. Isso não valida outras versões Python.

Para reproduzir fora do sandbox, a suite selecionada pode ser carregada com
`unittest.defaultTestLoader.loadTestsFromNames` após incluir `tests/` e `src/`
em `sys.path`. Manter bytecode desabilitado, mocks de rede/Popen e um diretório
temporário gravável isolado. Não executar discover de toda a suíte com autorização
de rede configurada. Não há script operacional ou dependência nova nesta entrega.

Critérios:

- [x] Fonte canônica e divergência identificadas; cópias operacionais preservadas.
- [x] Documentos distinguem implementação, histórico, relato e não verificado.
- [x] Identidade/configuração/payload/ACK/erros/mTLS formalizados.
- [x] Minimização e interfaces futuras explícitas, sem execução operacional.
- [x] Valores propostos separados de decisões aprovadas e sem ativação.
- [x] Novos testes offline executados ou limitações registradas honestamente.
- [x] Código 2B e testes existentes preservados; sem commit/push/dependências.

Pendências posteriores: aprovação dos perfis/valores; seleção antes da coleta;
erros tipados, fila e retry; quotas e consultas por cliente; recuperação/backup;
matriz Windows/Ubuntu; implantação real autorizada; ciclo de PKI e proteção em
repouso. Pipeline/regras centrais não são ativados: registros permanecem pending.
