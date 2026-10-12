> Atualização de status — 12/10/2026: homologação técnica aceita pelo
> responsável para o candidato selado e a matriz executada. Os registros anteriores
> de preparação/resultados permanecem históricos; a aprovação não abrange
> implantação comercial nem cenários não realizados. Ver
> [registro de encerramento e identidade do candidato](PHASE_2C_3_CLOSEOUT.md).

# Fase 2C.3 — fila persistente explícita do agente Windows

Implementação local para validação offline. Não representa homologação operacional
Windows → Ubuntu, release publicada, retry, agendamento ou serviço. Fonte canônica:
`src/berga_sentinel/`. Preserva `collect-send`, exportação local e probe 2A.
Contratos anteriores: [2C.1](PHASE_2C_1.md), [2C.2](PHASE_2C_2.md).

## Autorização e entrada explícita

`collect-queue` é opt-in. Exige declarações separadas de coleta e armazenamento;
`--send-once` exige também transmissão. Autorizações reais vêm do responsável
pelo cliente/endpoint e devem abranger grupos, finalidade, destino, prazo e retenção.
O operador verifica evidência externa protegida antes de executar. Configuração,
flags e referências editáveis NÃO comprovam consentimento; mTLS não comprova
consentimento, integridade do Windows ou veracidade do inventário.

Sintaxe ilustrativa com placeholders, NÃO executada em máquina real:

```text
python -m berga_sentinel.agent collect-queue
  --authorized-collection --authorized-storage
  --queue-dir DIRETORIO_LOCAL_PRIVADO_NOVO
  --identity-file IDENTIDADE_EXISTENTE --agent-id UUID_AGENTE
  --client-id UUID_CLIENTE --endpoint-id UUID_ENDPOINT
  --url https://DNS_APROVADO/v1/snapshots --thumbprint SHA1_CONFIGURADO
  --group identity --group cpu
  --authorization-reference REFERENCIA --authorization-responsible RESPONSAVEL
  --purpose FINALIDADE --authorization-until DATA_ISO_COM_TIMEZONE
  [--output EXPORTACAO_LOCAL_NOVA]
  [--send-once --authorized-transmission]
  [--max-items 32 --max-payload-bytes 67108864
   --max-snapshot-bytes 4194304 --lock-timeout 5]
```

As linhas representam um único comando. Não incluir segredos/dados pessoais nos
argumentos ou referências. Sem `--send-once`, não consulta certificados nem
constrói transporte; thumbprint ainda é exigido sintaticamente pelo DeliveryConfig
reutilizado. Não executar a CLI para testar a máquina: ela realiza coleta real.
Testes usam apenas fixtures e runners sintéticos.

Fluxo: validar declarações/configuração/prazo e sintaxe/volume dos caminhos →
recusar redirecionamentos existentes → verificar identidade → verificar volume/ACL →
adquirir bloqueio → abrir/verificar schema/contexto → recuperar operações abandonadas
→ reservar capacidade em transação → coletar uma vez com CollectionPolicy → revalidar
prazo → persistir snapshot em transação com nova verificação de prazo antes do commit
→ revalidar prazo/identidade → exportar opcionalmente →
revalidar prazo/identidade → enviar uma vez se solicitado → validar ACK existente →
confirmar localmente em transação. Não há coleta implícita na recuperação.

A exportação permanece independente, exclusiva e nunca apagada pela fila. Ela
deve usar diretório privado externo à fila, sem colisão com journal ou bloqueio. Falha
de exportação impede o POST, mantendo a pendência. Mudança de identidade ou prazo
após persistência também interrompe sem descartar o snapshot. Falha antes do commit
não permite prometer preservação do snapshot apenas em memória.

## Persistência e interfaces

Diretório dedicado, sem arquivos de laboratório: `queue.sqlite3`, `queue.lock` e
eventual `queue.sqlite3-journal`. Arquivos inesperados impedem a abertura. SQLite
usa `synchronous=FULL`, journal `DELETE`, `temp_store=MEMORY`, transações
`BEGIN IMMEDIATE` e SQL parametrizado. WAL/SHM são deliberadamente recusados nesta
fase; seu espaço não é ignorado ou contado como payload. Não há migração automática.

Schema local versão 1: contexto único, reservas e entries. Cada entry conserva
payload imutável, UUID, digest canônico SHA-256, estado, timestamps e código de erro
sanitizado. Contexto contém somente cliente/agente/endpoint e URL normalizada.
Não persistir thumbprint, token, certificados, chaves, credenciais ou respostas HTTP.
Digest detecta inconsistência, não adulteração coordenada por quem pode modificar
payload E digest. Não há autenticação criptográfica da base local.

| Interface | Contrato |
| --- | --- |
| `SnapshotQueue(directory,context,limits)` | Sessão `with` exclusiva; sem ação no import; objeto não reutilizável |
| `storage_authorization=` (opcional no construtor) | Callback local confiável; collect-queue fornece check_authorization_time para validar antes do commit de enqueue; não comprova consentimento externo |
| `reserve()` | Reserva um item e max_snapshot_bytes antes do coletor |
| `enqueue(reservation,snapshot)` | Valida schema/identidade/tamanho; commit antes de expor referência |
| `release(reservation)` | Libera somente orçamento sem payload, nunca entry |
| `claim(reference,context)` | Valida contexto/payload/digest; pending → in_flight |
| `deliver_once(reference,transport)` | Transporte existente com cliente/endpoint/URL iguais; confirmação interna após ACK |
| `recover()` | Executada uma vez na abertura exclusiva; nova sessão exigida para repetir |
| `inspect(verify_payloads=False)` | Contagens/bytes/estados sanitizados; sem IDs, inventário ou referências |
| `purge_acknowledged(authorized=True)` | Política explícita: excluir logicamente todos os confirmados válidos; nenhum pending/blocked |

Não há comando CLI de drenagem/reenvio, confirmação arbitrária ou purge. As APIs
são componentes locais confiáveis, não fronteira contra um programa Python que
execute código como o mesmo usuário e altere a conexão/base. A Fase 2C.4 definirá
nova autorização de transmissão de pendências e classificação de erros.

## Estados, concorrência e recuperação

| Estado | Transições |
| --- | --- |
| reserved (tabela de reservas) | pending após commit; liberação explícita ou recuperação exclusiva |
| pending | in_flight após validação; blocked se inválido |
| in_flight | acknowledged após ACK e commit local; pending após DeliveryError ou abertura exclusiva posterior |
| acknowledged | Permanece até purge explícito; blocked se integridade inválida |
| blocked | Preservado para intervenção; não reenviado, corrigido ou apagado automaticamente |

O bloqueio OS de byte no Windows (flock no suporte POSIX) abrange reserva, coleta,
exportação e envio. Serializa processos cooperantes da mesma fila; esta fase
privilegia segurança e simplicidade, não paralelismo de coleta. Timeout padrão 5 s,
configurável de 0 a 60 s, finito. Falha retorna QueueBusy antes de coleta/envio.
Polling apenas do bloqueio não é retry de transmissão. Não remover/substituir
`queue.lock` ou abrir a base por outro programa enquanto a operação está ativa.

O sistema libera o bloqueio ao fechar o handle ou terminar o processo. Recuperação
somente após adquiri-lo: não usa prazo de lease, relógio, PID reutilizável ou liberação
forçada. Processos ativos continuam proprietários. Reservas anteriores sem payload
são liberadas; in_flight volta a pending com `delivery_unconfirmed`, conservando bytes
e UUID. Rollback de hot journal pelo SQLite restaura transações interrompidas.
Base vazia/incompleta, schema desconhecido, WAL ou corrupção estrutural exigem
intervenção, sem recriação ou reparo automático.

ACK perdido ou interrupção entre ACK e commit local pode preservar pending já
recebido pelo servidor. Futuro reenvio deve usar o mesmo UUID/conteúdo e cadastro.
O ACK 2B confirma persistência remota, não processamento. Backend/gateway antigos
podem ignorar expectativas: homologação negativa A/B permanece requisito operacional.

## Capacidade, integridade e retenção

Defaults propostos aprovados para configuração inicial desta implementação:
32 itens, 64 MiB de payload e 4 MiB por item. Não são quotas centrais/comerciais.
Contam pending, in_flight, acknowledged, blocked e reservas. Cada reserva contabiliza
o máximo de um snapshot; depois do commit passa ao tamanho efetivo. Essa abordagem
conservadora pode impedir coleta que produziria um snapshot menor, evitando coletar
sem orçamento garantido. Verificação ocorre dentro das transações de reserve/enqueue.

`inspect` distingue bytes lógicos de arquivos físicos. SQLite/journal/metadados e
espaço livre interno demandam margem de disco; não há quota física garantida nem
previsão infalível de disco cheio. Falha de disco/commit preserva transações válidas
ou deixa estado para recuperação; não libera espaço descartando pendências.

Validação por entry antes do envio: contrato completo, UUID, agente, timestamps,
estado, representação serializada e digest. Não envia conteúdo inválido. Bloqueio
preserva payload adulterado e código `payload_integrity_failed`, sem inventário
em erros/logs. `quick_check`/schema na abertura não equivalem a validar todos os
payloads. Inspeção padrão verifica zero payloads; inspeção completa informa quantos
foram validados/bloqueados e só marca verification_complete quando todos são válidos.

Integridade usa o teto **do contrato**, 4 MiB, independentemente da configuração
operacional atual. Reduzir max_snapshot_bytes não bloqueia permanentemente uma entry
válida: claim/deliver_once retornam `QueueLimitError` antes de in_flight/POST, preservando
pending. O limite do transporte também é conferido antes dessa transição. Inspeção
completa e purge explícito de confirmados íntegros usam o contrato, não a quota atual.
Restaurar o limite permite futura ação explícita com o mesmo snapshot, sem nova coleta.

QueueBusy/QueueFull/QueueLimitError são condições recuperáveis mediante nova ação explícita.
QueueSecurityError/QueueIntegrityError exigem intervenção. QueueStorageError exige
diagnóstico de espaço/I/O antes de outra execução; não presume que a escrita falhou
antes do commit nem dispara retry. CLI usa mensagens genéricas sanitizadas.

Falhas SQLite em execute, fetch, iteração de cursor, abertura e fechamento recebem
exceções tipadas e mensagens sanitizadas. Rollback bem-sucedido mantém a sessão
utilizável. Falha de rollback ou erro no COMMIT quando a transação já terminou
invalida a sessão (`queue_session_invalidated`): não permite novas operações,
não recria a base e mantém o bloqueio até o encerramento. A próxima abertura exclusiva
executa a recuperação existente; não presume sucesso nem perda do commit anterior.
Se close também falhar, a sessão conserva conexão/bloqueio até fechamento explícito
bem-sucedido ou término do processo; não permite recuperação concorrente com handles
potencialmente ativos. Nenhum novo envio é executado durante essa limpeza.

Não há expiração por idade, descarte automático ou implementação dos 7 dias/5
tentativas/backoff propostos na 2C.1. Política de purge nesta fase é manual e explícita,
somente para todos os confirmados íntegros; falha transacional preserva pendências.
Excluir uma linha é exclusão lógica: bytes podem permanecer no arquivo, journal,
disco, backups ou memória. Não implementar VACUUM, apagamento irrecuperável ou
restauração de backup antigo que perca registros sem política/autorizações próprias.

## Permissões e proteção em repouso

SQLite NÃO está cifrado. Windows exige volume local fixo NTFS/ReFS, diretório
dedicado com DACL protegida e ACEs de acesso completo herdável somente para SID
do executor, SYSTEM e Administrators. Diretório novo é criado atomicamente com essa
DACL. Existente é verificado, jamais corrigido silenciosamente. Nenhum grupo amplo,
deny ACE, callback/object ACE ou política desconhecida é aceito. A verificação
conservadora não tenta reinterpretar ACLs complexas como seguras.

Verifica proprietário/tipo/link, ACL do diretório/bloqueio/base e TODOS os auxiliares
existentes após adquirir o bloqueio, antes das operações e antes de cada commit.
Journal/arquivos novos herdam a ACL restrita; falha posterior provoca rollback.
Symlinks, reparse points, hard links, caminhos UNC e volumes não suportados falham
de modo seguro. Temporários SQLite ficam em memória. Testes aplicam ACLs amplas
apenas a arquivos fictícios temporários para confirmar rejeição.

No collect-queue, identidade, diretório da fila e exportação passam por pré-validação:
UNC/namespaces de dispositivo, nomes de dispositivos DOS, ADS, unidade relativa
ambígua e grafias inseguras são recusados lexicalmente; unidades de rede/não fixas
são recusadas por GetDriveTypeW antes de consultas aos arquivos. Caminhos locais
relativos legítimos são normalizados. Ancestrais existentes com reparse/symlink e
arquivo final com hard links são recusados antes da leitura de identidade/exportação.
As verificações são repetidas antes dos acessos posteriores. Isso detecta redirects
existentes, mas NÃO elimina troca concorrente entre verificação e abertura.
collect-send e os contratos anteriores permanecem inalterados nesta correção.

POSIX é suporte local com dono executor, diretório 0700 e arquivos 0600; não
homologado em Linux nesta entrega. A operação Windows não depende de icacls,
PowerShell, compiladores ou bibliotecas instaladas.

Não protege contra administrador/SYSTEM, código comprometido no executor,
substituição por quem pode modificar ancestrais do diretório, mudança de ACL por
administrador durante a operação, acesso offline ao disco, memória ou backup.
Preparação administrativa deve proteger ancestrais e backups. Não ampliar permissões
para contornar falha. Implantação comercial exige avaliar BitLocker/proteção de disco,
gestão de recuperação, backups, usuários de serviço e ameaças; não guardar chave
de criptografia junto dos dados nem improvisar cifra.

## Empacotamento e preservação

Autorização complementar ampliou apenas a allowlist --phase2c2 com os três módulos
novos, mantendo controles e testes existentes. Futuras exportações do checkout
incluem a extensão; a release histórica 2C.2, manifesto, checksums e relatórios
permanecem intactos. Nenhuma nova release é produzida; testes usam ZIPs temporários.
Não sincronizar cópias divergentes em lab/mtls ou alterar backend/transporte.

A correção pós-auditoria acrescenta o contrato PHASE_2C_3.md à allowlist e ao manifesto
de futuras exportações. RELEASE_INFO.json mantém o modo/base 2C.2 e identifica
explicitamente `extensions: ["2C.3"]`, schema local 1, funcionalidades collect-send,
fila persistente e collect-queue, além do caminho do contrato. Isso descreve os
arquivos atuais; não atribui a extensão à release histórica nem aprova produção.

## Critérios e evidências

Resultados e alcance são registrados ao finalizar a execução offline, separando
erros de infraestrutura, falhas, aprovados e não executados. Testes sintéticos
cobrem ACL Windows real em temporários, processos concorrentes/terminados,
hot journal, commit/limpeza, capacidade, integridade, identidade, ACK e exportação.
Runner bloqueia rede, subprocessos operacionais e DLLs de coleta/transporte; permite
apenas APIs ACL e spawn dos workers sintéticos de teste. Regressões ASGI usam o
socketpair interno de asyncio, sem endpoint real.

Critérios de aceite offline a comprovar:

- Persistência e recuperação preservam UUID/conteúdo após interrupção/reabertura.
- Reserva e limites transacionais impedem coleta sem capacidade.
- Timeout não rouba bloqueio ou libera operação de processo ativo.
- ACL insegura/não verificável impede operação; auxiliares também verificados.
- Corrupção/contexto/ACK inválidos impedem confirmação/envio indevido.
- Purge explícito não remove pending/blocked nem promete apagamento físico.
- Minimização, exportação, collect-send, probe e empacotamento preservados.
- Fonte anterior/release/dependências preservadas; sem dados reais ou comunicação.

Mesmo com aceite offline, ficam pendentes queda de energia/reboot real, outras
versões Windows/Python/SQLite/volumes, compatibilidade Linux e mTLS real. Nenhuma
conclusão aqui autoriza coleta real, implantação comercial ou publicação.

### Resultado da implementação offline

Ambiente: Windows, Python 3.14.7, SQLite 3.50.4; extras da venv moderna existente
(cryptography 50.0.2). Nenhuma dependência instalada. `pip check` sem requisitos
quebrados; isso não testa componentes binários como Pillow.

| Suíte | Aprovados distintos | Erros | Ignorados |
| --- | ---: | ---: | ---: |
| Novos testes de ACL | 17 | 0 | 0 |
| Novos testes de persistência/processos | 46 | 0 | 0 |
| Novos testes de integração explícita/CLI | 22 | 0 | 0 |
| Regressões anteriores 2A/2B/2C.1/2C.2, backend, agente, A/B e pacote | 247 | 0 | 0 |
| Core adicional, na venv principal existente | 25 | 1 | 0 |
| Adaptadores e descoberta adicionais | 32 | 0 | 0 |
| Teste live sem autorização | 0 | 0 | 1 |
| Total distinto | **389** | **1** | **1** |

Zero falhas de asserção. Não somar reexecuções: a suíte de entrega final substitui
a execução anterior de 20 casos; empacotamento foi repetido sem duplicar os 23.
O erro do Core é `ImportError` ao carregar `PIL._imaging` pela instalação já
existente de ReportLab/Pillow na venv principal. O teste PDF foi executado e teve
erro, não foi marcado como aprovado ou ignorado. Nenhum teste/código anterior foi
modificado para escondê-lo e nenhuma dependência foi reparada. Integração live
continua intencionalmente ignorada, sem executar scanner.

Primeira execução de ACL no sandbox: 13 aprovados e um erro de infraestrutura
`WinError 5` ao criar hard link sintético. Resultado preservado separadamente;
execução autorizada fora do sandbox comprovou o caso sem alterar sua asserção.
Os testes posteriores incluem ACLs reais no Windows, concorrência de processos,
encerramento abrupto e rollback de hot journal em diretórios fictícios temporários.
Não simulam fisicamente perda de energia nem reinicializam o Windows.

Foram comparados 502 arquivos anteriores: somente os cinco arquivos autorizados
mudaram, sem remoções; sete arquivos novos foram acrescentados. Os 13 arquivos
históricos de release/report/checksums permaneceram byte a byte iguais, incluindo
o ZIP SHA-256 `105d0492032466bf00eb1ff19d6292b9d71bff33358fa5fd2a039d39306c1e94`.
Backend, transporte, delivery 2C.2, coletores, pyproject e testes anteriores
permaneceram iguais à baseline inicial desta fase. README/jornada receberam
acréscimos, preservando conteúdo local anterior.

- [x] Persistência, reserva, limites e recuperação por processos comprovadas offline.
- [x] Timeout e manutenção do bloqueio ativo comprovados.
- [x] ACL de diretório/base/journal/temporários verificada; rejeição segura testada.
- [x] Integridade, isolamento, ACK e purge explícito comprovados com fixtures.
- [x] Minimização/exportação/collect-send/probe/empacotamento preservados nos testes.
- [x] Release e fontes anteriores preservadas; sem implantação/coleta real/rede.
- [ ] Suíte geral completamente aprovada: teste PDF pendente de dependência nativa.
- [ ] Homologação operacional, queda de energia/reboot e implantação comercial.

Estado: implementação e critérios específicos da fila validados offline; aceite
geral ainda possui a pendência PDF. Não declarar a fase globalmente concluída
nem homologada operacionalmente. Relatórios/runner locais ignorados ficam em
`local-artifacts/phase2c3/`, sem dados identificáveis do laboratório.

## Correções pós-auditoria e propostas ainda não implementadas

O resultado acima é histórico da primeira implementação. Posteriormente, reparos
ambientais autorizados permitiram **390 testes distintos aprovados, zero falhas,
zero erros e um live ignorado**, incluindo o PDF. Evidência anterior preservada em
local-artifacts/phase2c3-env-fix/. Essa aprovação não substitui a revisão crítica.
A execução pós-auditoria e os testes novos terão relatório separado em
local-artifacts/phase2c3-post-audit/, sem somar reexecuções como testes distintos.

Correções autorizadas: pré-validação local dos caminhos; revalidação de prazo após
coleta e antes do commit; distinção entre integridade e limite operacional; tratamento
uniforme de erros SQLite e invalidação transacional; identificação da extensão no pacote.
Payload, ACK e schema SQLite versão 1 permanecem iguais, sem migração automática.
Uma entry já blocked por código anterior não é desbloqueada automaticamente: sua
integridade e origem exigem intervenção. Não houve alteração de backend/WinHTTP.

### Proposta de prazo global e cancelamento — requer nova autorização

Propor deadline monotônico único por execução: **180 s globais**, com orçamento
máximo de coleta **120 s**, envio/ACK **30 s** e bloqueio no limite configurado
(padrão 5 s), sempre limitado ao tempo global restante. Os valores são propostas
para ensaio, não configuração ativa. Prazo de autorização continua sendo relógio
UTC, separado do deadline monotônico; não estender autorização para concluir coleta.

1. Propagar orçamento/cancelamento por coleta, serialização, exportação, envio e
   confirmação. Nenhum coletor/grupo, request ou snapshot adicional depois do cancelamento.
2. Isolar operações nativas não canceláveis em worker com IPC privado e handles
   herdados explicitamente, nunca chaves. Coleta cancelada não persiste novo payload;
   reservation é liberada somente depois de o worker parar. Inventário no IPC exige
   a mesma proteção de acesso/memória da fila e limite de mensagem do contrato.
3. No envio, o pai mantém snapshot persistido e bloqueio; timeout/ACK incompleto
   conserva entrega não confirmada. Cancelar o handle WinHTTP requer desenho e testes
   próprios, com um único responsável pelo fechamento e sincronização do worker.
   Cancelamento pode ocorrer depois da persistência remota: não inferir ausência de entrega.
4. Cooperativamente cancelar; se houver proposta de terminar worker, aguardar prova
   de término e liberação de todos os recursos antes de liberar lock/recuperar.
   Nunca roubar o bloqueio ativo nem iniciar outra coleta/reenvio automaticamente.
5. I/O síncrono de disco, driver/CNG e encerramento podem exceder o orçamento.
   Não prometer limite físico rígido sem validar o isolamento de toda a operação,
   incluindo SQLite. Uma thread com timeout e worker ainda ativo não é solução segura.

Aceite proposto: relógio monotônico falso; bloqueio demorado; coletor suspenso;
ACK parcial; cancelamento concorrente com sucesso; commit em andamento; fechamento
duplo; worker ainda ativo; PID reutilizado; entrega remota com ACK perdido.
Comprovar ausência de coleta/envio extra, preservação de pendência/UUID e liberação
somente após cessar o acesso aos recursos. A implementação atual apenas limita
aquisição de lock e timeouts existentes do transporte, sem deadline global.

### Proposta de proteção contra troca de caminhos — requer nova autorização

1. Definir raiz privada provisionada por administrador e verificar todos os
   ancestrais: proprietário e direitos efetivos de escrita, DELETE/DELETE_CHILD,
   troca de ACL/proprietário e grupos do token. ACL restrita só no diretório final
   não impede substituição por quem controla um ancestral.
2. Abrir diretórios e arquivos com flags Win32 apropriadas, recusando reparse e
   evitando compartilhamento de exclusão/substituição. Validar tipo, tag, volume,
   FileId e ACL pelo **handle efetivamente aberto**, não apenas pelo nome.
   Manter handles da cadeia durante a operação; falha/interpretação ambígua aborta.
3. Vincular identidade, lock e exportação aos mesmos objetos verificados. Exportação
   deve manter criação exclusiva e temporários privados; conferir objeto publicado.
   Comparar caminho final/volume esperado sem registrar caminhos sensíveis.
4. SQLite abre a base/journal por nome: avaliar suporte VFS seguro ou estratégia
   comprovada de imobilização da cadeia e vinculação às aberturas SQLite/auxiliares.
   Uma comparação de FileId antes/depois isolada não protege uma abertura intermediária.
   Não adicionar VFS/NT APIs ou dependências sem revisão e autorização próprias.

Aceite proposto: troca controlada de ancestral/junction antes/durante a abertura;
substituição do lock; hardlink; troca de ACL; journal trocado; volume redirecionado;
segunda identidade Windows com DELETE_CHILD no ancestral. Validar que nenhum byte
seja lido/escrito no objeto substituto e que nenhum processo recupere fila ativa.
Hoje as verificações são por nome e há risco residual de TOCTOU. Administradores,
executor comprometido, disco offline e ausência de criptografia seguem limitações.

### Resultado pós-auditoria offline

Windows/Python 3.14.7, venv moderna já homologada para testes da fila/backend;
venv principal existente para Core/PDF. Nenhuma dependência foi alterada.

| Seleção final | Aprovados distintos | Falhas | Erros | Ignorados |
| --- | ---: | ---: | ---: | ---: |
| Fila/ACL/CLI anteriores | 85 | 0 | 0 | 0 |
| Novos testes de caminhos e autorização | 14 | 0 | 0 | 0 |
| Novos testes de política e falhas SQLite | 17 | 0 | 0 | 0 |
| Regressões anteriores agente/backend/mTLS/ASGI/A-B/pacote | 247 | 0 | 0 | 0 |
| Novos testes da identificação/contrato no pacote | 3 | 0 | 0 | 0 |
| Core/PDF/adaptadores/descoberta offline | 58 | 0 | 0 | 0 |
| Live sem autorização | 0 | 0 | 0 | 1 |
| **Total** | **424** | **0** | **0** | **1** |

Comparação por identificador confirmou todos os mesmos 390 aprovados anteriores,
mais 34 novos, sem sobreposição na seleção final. O empacotamento também foi
reexecutado depois das últimas alterações, sem contar seus 26 casos novamente.
Os testes antigos não foram editados. Mocks bloqueiam rede/coleta reais; ACLs,
SQLite e processos de teste usam somente temporários sintéticos.

Dos 510 arquivos anteriores acompanhados, somente os seis arquivos autorizados
desta correção mudaram, sem remoções; três testes novos foram adicionados.
92 arquivos históricos e 4.257 arquivos dos três ambientes (excluindo caches)
permaneceram iguais por SHA-256. README/jornada, backend, transporte, collect-send,
pyproject e testes anteriores ficaram intactos. A release histórica 2C.2 preserva
seu ZIP SHA-256 `105d0492032466bf00eb1ff19d6292b9d71bff33358fa5fd2a039d39306c1e94`.

- [x] UNC/unidades remotas/dispositivos/redirects existentes recusados antes de leitura/exportação.
- [x] Prazo revalidado após coleta e antes do commit; expiração reverte novo payload e preserva pendências.
- [x] Limite reduzido não classifica payload válido como corrompido; nenhuma transmissão fora do limite.
- [x] Leituras/fetch/rollback/commit/close com erros SQLite tipados e sanitizados; sessão incerta invalidada.
- [x] Futuras exportações identificam extensão e incluem contrato com hash; legado/release preservados.
- [x] Os 390 testes anteriores e 34 novos aprovados; PDF incluído; nenhum controle anterior removido.
- [ ] Deadline global/cancelamento e proteção de ancestrais vinculada a handles: apenas propostas.
- [ ] Integração real Windows/Ubuntu, energia/reboot físico e prontidão comercial: não validados.

Revalidação de prazo é um gate imediatamente antes do COMMIT; não cancela I/O de
disco já iniciado nem garante um prazo físico rígido para sua conclusão. Configuração
local/relógio não substituem evidência externa de consentimento. Esses limites,
TOCTOU, proteção em repouso, entrega remota não confirmada e suporte a outras
plataformas permanecem explícitos. Aceite desta correção é offline e restrito aos
defeitos corrigidos, sem declaração de prontidão para produção.
