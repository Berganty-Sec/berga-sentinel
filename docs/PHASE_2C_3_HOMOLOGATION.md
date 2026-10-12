> Atualização de status — 12/10/2026: homologação técnica aceita pelo
> responsável para o candidato selado e a matriz executada. Os registros anteriores
> de preparação/resultados permanecem históricos; a aprovação não abrange
> implantação comercial nem cenários não realizados. Ver
> [registro de encerramento e identidade do candidato](PHASE_2C_3_CLOSEOUT.md).

# Preparação de homologação da Fase 2C.3

Estado em 2026-10-10: preparação offline, não aprovação de implantação.
Nenhuma comunicação, coleta, mudança de firewall, instalação ou serviço foi
executado nesta etapa. Os passos de laboratório abaixo exigem autorização futura.
Contratos de retry: [PHASE_2C_3_BACKOFF.md](PHASE_2C_3_BACKOFF.md).
Canal autenticado: [PHASE_2B.md](PHASE_2B.md).

## Evidência offline e compatibilidade

`tests/test_phase2c_homologation.py` acrescenta oito regressões:

| Cenário | Resultado obrigatório |
| --- | --- |
| Migração com pending, acknowledged, blocked e reserva existente | Todos os campos de entries e reserva intactos; somente metadata/schema aditivos |
| Interrupção durante DDL/atualização da versão | Rollback integral para v1; nova ativação funciona |
| COMMIT concluído com erro de retorno | Sessão invalidada; nenhum POST; reabertura encontra v2 completa |
| Leitor v1 diante de v2 | Falha queue_schema_incompatible antes da recuperação; bytes do banco inalterados |
| Código antigo preservado | Abre v1; rejeita v2 sem modificar o banco |
| Backup/restore pré-upgrade | Backup consistente, quick_check=ok e restore lógico idêntico em destino separado |
| Novas pendências/tentativas pós-upgrade | Permanecem em v2; backup anterior não representa o estado atual |
| Interrupção na última tentativa | Payload/UUID/digest e contador preservados; nenhum rearme ao reiniciar |

O teste portátil conserva o gate de schema v1. Uma regressão adicional dentro dos
oito executa a fonte antiga disponível em
`local-artifacts/phase2c3-nightly-worktree/src/berga_sentinel/agent/queue.py`,
com SHA-256 `d1bf5eef36a4d04838c2b58108be602c770f2f7d6d7800c449050c3d47e605f8`.
Esse artefato foi apenas lido, não alterado. Na ausência dele em outro checkout,
essa regressão opcional será ignorada; o gate congelado continua testado.
Isso verifica código antigo com dependências atuais, não uma instalação antiga
completa ou todos os binários já distribuídos. O binário concreto do laboratório
deve ser conferido na matriz abaixo. Hot journal/processo abrupto já têm testes
na suíte da fila; corte de energia e reboot reais continuam pendentes.

Execução offline desta preparação: **35 testes aprovados, sem falhas ou skips**,
incluindo os oito novos e as suítes de backoff, retry manual e integração seletiva.
Não foi necessária correção no código funcional.

## Atualização e rollback seguros

1. Suspender escritores/envios cooperantes e confirmar que não há worker ativo.
   Preservar fonte/ambiente/configuração/PKI atuais e inventário de arquivos. Não
   remover queue.lock nem copiar o SQLite aberto ignorando eventual hot journal.
2. Abrir a fila com lock e código compatível, recuperar SQLite e validar schema,
   contexto e integridade. Registrar versão, estados, UUIDs/digests e contagens
   em evidência privada; não compartilhar payloads nem segredos.
3. Fazer backup consistente pela API SQLite `Connection.backup`, sob o lock da
   fila, em diretório externo privado, sem sobrescrever arquivo existente. Verificar
   quick_check, restore lógico em diretório isolado, hash e ACLs do backup/destino.
   O backup não guarda ACLs, versão do código, política de autorização ou chave CNG:
   registrar/proteger esses componentes separadamente. A rotina de teste demonstra
   o mecanismo, mas não constitui uma CLI administrativa de backup.
4. Instalar futuramente a fonte candidata em staging novo, verificar manifesto/hash
   e que inclui retry.py. Executar os gates offline antes de ativar; não substituir
   releases ou venvs históricas. Validar certificados no mesmo usuário Windows.
5. Ativar retry somente na janela autorizada: a primeira execução migra v1→v2
   transacionalmente e **pode transmitir imediatamente**. Não usar retry-queue
   como comando de migração sem transmissão. Não há CLI migration-only atualmente.
6. Verificar schema v2, política fixada, payloads e estados antes/depois, retomada
   e limites. Código novo abre v1 e v2; código v1 com gate estrito rejeita v2.

Rollback preferencial após ativação: parar transmissões, preservar v2 e corrigir
ou trocar por uma versão que reconheça v2. Não mudar metadata para 1, remover
tabelas de retry, recriar fila ou extrair somente entries para habilitar software
antigo: essas ações perdem orçamento/cooldown e podem liberar novos envios.

Se for indispensável retornar ao software v1, manter a fila v2 original isolada e
sem envios. Restaurar o backup verificado em **novo diretório** só pode retomar
operações se houver prova de que não ocorreu nenhum envio/tentativa, nova entrada,
purga ou alteração relevante desde o backup. A ausência de novos payloads sozinha
não basta: counters, cooldowns, ACKs e tentativas incertas também contam.
Se houver qualquer diferença ou incerteza, bloquear retomada automática do v1 e
exigir reconciliação administrativa antes de autorizar envio. Nenhum downgrade
de schema/rearme/reconciliação automática está implementado. Não restaurar backup
antigo do backend para acompanhar rollback do agente: manter registros autenticados
e idempotência do servidor. Ensaio de restore é sempre separado da fila operacional.

## Pré-condições para laboratório Windows → Ubuntu

| Item | Verificação prévia requerida; estado atual |
| --- | --- |
| Pacote candidato | Usar export-phase2c3.py e o manifesto/hash externo do candidato; exportador histórico omite retry.py e não serve para este fluxo. Ver PHASE_2C_3_PACKAGE.md |
| Sistemas/runtime | Windows sob usuário dono da chave CNG; Ubuntu/Python e dependências efetivas validados; não transferir venv Windows |
| Rede isolada | Confirmar Host-only, hostname/SAN/resolução e porta 443 existentes; IPs históricos 192.168.56.101/102 são referência, não confirmação do estado atual |
| TLS e binding | CA/servidor confiáveis, certificado cliente CurrentUser MY com chave CNG e clientAuth; fingerprint SHA-256 cadastrado, cliente/agente/endpoint corretos e habilitados |
| Backend | NGINX mTLS → UDS privado → create_authenticated_app → SQLite; schema/checksum 2B migrado, token de proxy privado e permissões revisadas |
| Fila/identidade | Diretório novo privado e identidade fictícia vinculada ao cadastro; fixture sem coletores, nenhuma fila real usada |
| Observação | Evidência local protegida de horário/status de requests, estado/attempts/next_at/stopped, retry_control.next_at, ACK e contagem/digest/received_at no backend |
| Falhas controladas | Aprovar desconexão/reconexão temporária da NIC Host-only da VM cliente; não modificar firewall. ack-loss-lab.py descarta uma confirmação validada no cliente; injeção TCP pós-commit no servidor não está implementada |
| Operação | Janela, responsável, duração, critérios de abortar e backup/restore aprovados; nenhuma dessas pré-condições foi verificada remotamente nesta etapa |

Não alterar token/certificados/bindings existentes para improvisar homologação.
Se algo faltar, registrar o bloqueio e preparar a mudança separadamente.

## Roteiro executável futuro, somente com autorização

1. Confirmar as pré-condições e abrir um registro por cenário: código/hash, runtime,
   schema, policy, IDs fictícios protegidos, início/fim e contagens. Usar diretório
   diferente para cada cenário porque a política fica fixada e não há rearme.
2. Preparar offline uma fila v1 com fixture sintética. O comando send_fixture generate
   existente não enfileira, e collect-queue realizaria coleta. Usar exclusivamente
   a API de fixture/fila descrita no apêndice; nunca collect-queue nesta homologação.
3. Com conexão saudável, executar retry-queue com configuração da documentação
   de backoff, binding cadastrado e declarações válidas. Sugestão para ensaio curto:
   `--max-attempts 3 --base-seconds 10 --max-seconds 20 --jitter 0.25
   --min-interval-seconds 1 --poll-seconds 1 --max-cycles 120`.
4. Confirmar migração, um POST aceito com HTTP 201 e ACK de oito campos; fila
   acknowledged e uma linha autenticada para a chave cliente/agente/snapshot.
5. Em nova fila, desconectar a NIC Host-only cliente antes da ativação. Executar o
   mesmo retry, observar uma falha transitória e o prazo, reconectar antes de
   esgotar as três tentativas. Confirmar envio posterior e ACK sem nova coleta.
6. Em outra fila, manter a desconexão até esgotamento. Registrar três tentativas,
   zero ACKs, pending e stopped=1. Reabrir o worker com a mesma política após
   reconexão: zero novos POSTs. Não usar retry manual para contornar esse limite.
7. Em nova fila, interromper o worker durante a espera após a primeira falha.
   Reiniciar imediatamente, ainda desconectado, com a mesma política. Verificar
   tentativa/prazo persistidos e nenhum envio antecipado. Depois reconectar e
   confirmar somente após o prazo. O limite de ciclos do processo recomeça;
   orçamento de tentativas por snapshot não recomeça.
8. Ensaio de perda de ACK para a fila posterior ao commit: usar ack-loss-lab.py,
   revisado separadamente em PHASE_2C_3_PACKAGE.md. Ele descarta uma resposta
   já recebida e validada no cliente; não é uma falha TCP no servidor.
   Desconectar aleatoriamente não comprova commit. Após reiniciar,
   mesmo UUID/payload/digest, HTTP 200 de duplicata, mesmo received_at e uma linha
   autenticada. A execução real do helper segue pendente; a regressão offline
   autenticada já cobre seu contrato. Para falha TCP física após commit, preparar
   mecanismo separado, sem atribuir essa cobertura ao descarte local.
9. Negativos TLS/binding: com credencial de teste não autorizada ou CA incorreta,
   zero novos registros e nenhum ACK/confirmado; sem bypass TLS. Erro TLS pode
   consumir as três tentativas porque WinHTTP o classifica como transitório.
   Para HTTP 403 ou ACK adulterado, parada automática após uma tentativa. ACK
   adulterado requer injetor aprovado; não flexibilizar o validador para ensaiar.
10. Encerrar workers, restaurar somente a conexão de laboratório, preservar
    evidências e reconciliar contagens. Não purgar pendências ou backups. Registrar
    conclusão por critério; êxito offline não substitui resultado real.

## Critérios objetivos de aprovação

| Critério | Aprovação |
| --- | --- |
| Migração | v2 completa ou v1 integral após falha; nenhum schema parcial; bytes/digest/UUID de pendências idênticos |
| Leitor antigo | Erro controlado antes de recovery/POST; nenhum registro/budget modificado |
| mTLS real | Somente credencial/CA/binding válidos aceitos; backend permanece restrito a UDS; nenhuma chave exportada |
| ACK | Exatamente oito campos; HTTP 201 implica created=true; duplicata 200 implica false; authenticated=true e agent_id/snapshot_id/digest/endpoint_id exatos; received_at válido; state entre pending/processed/failed |
| Idempotência | Uma linha por chave cliente/agente/snapshot; duplicata conserva content, digest e received_at |
| Backoff | Nenhum POST anterior ao prazo persistido; após falha, delay em [max(1,0.75*c),c], c=min(20,10*2**(n-1)); próximo envio após prazo observado mais polling/latência |
| Ausência de sobrecarga | No máximo uma tentativa por passagem padrão; cooldown compartilhado entre pendências; intervalo mínimo 1s entre POSTs da fila |
| Reconexão | ACK válido dentro do orçamento disponível; payload/UUID/digest preservados; nenhum fallback de segurança |
| Reinicialização | Contador/cooldown preservados; tentativa incerta consome orçamento; nenhum reset ou nova coleta |
| Esgotamento/parada | Máximo três tentativas automáticas no ensaio; fila permanece pending; reiniciar não rearma; nenhum ACK inválido confirma |
| Restore | Backup imutável e restore isolado com quick_check=ok, contexto e registros idênticos; v2 atual preservada |
| Integridade operacional | Nenhuma fila/dado real tocado, chave/token exposto, purga, alteração de firewall ou downgrade improvisado |

Medir horários com resolução compatível com 1s; o prazo efetivo de elegibilidade
é o maior entre retry_schedule.next_at e retry_control.next_at. Após falha, o
cooldown global parte do horário de término da tentativa. Sob carga, polling/latência podem
atrasar o envio; estabelecer antes do ensaio uma tolerância local medida, por
exemplo 2s adicionais além do polling, para o critério de reconexão. Não tratar
prazo passado como autorização para exceder orçamento ou ignorar indisponibilidade.
Certificado/binding inválido, schema parcial, envio antecipado, confirmação sem
ACK ou qualquer mudança de payload reprova o cenário e interrompe a homologação.

## Apêndice: preparação de fixture, sem envio ou coleta

Trecho para execução futura revisada no Windows; as variáveis de ambiente abaixo
contêm somente caminhos/binding do laboratório, nunca chave ou token de proxy.
Provisionar previamente um arquivo de identidade fictícia pelo procedimento local
existente (`publish_exclusive`), em caminho novo. Preparar diretório pai privado.
Esta etapa não substitui o cadastro do binding/certificado no backend.

```python
import os
from pathlib import Path
from berga_sentinel.agent.local_storage import load_existing_identity
from berga_sentinel.agent.queue import SnapshotQueue, QueueContext
from berga_sentinel.mtls_lab.send_fixture import fictitious_snapshot

agent = load_existing_identity(Path(os.environ['BERGA_LAB_IDENTITY_FILE']))
directory = Path(os.environ['BERGA_LAB_QUEUE_DIR'])
if directory.exists():
    raise ValueError('Use um diretório novo; preserve as filas anteriores')
binding = QueueContext(os.environ['BERGA_LAB_CLIENT_ID'], agent,
                       os.environ['BERGA_LAB_ENDPOINT_ID'], os.environ['BERGA_LAB_URL'])
with SnapshotQueue(directory, binding) as queue:
    queue.enqueue(queue.reserve(), fictitious_snapshot(agent))
    assert queue.inspect()['states'] == {'pending': 1}
print('Fixture fictícia enfileirada; nenhum envio ou coleta')
```

O pacote 2C.3 acrescenta exportação/verificação e helper de descarte local de ACK,
com testes offline. Ainda não há harness único de seed/backup/observação nem
injeção TCP no servidor. Antes do laboratório completo, operacionalizar os passos
acima, conferir o candidato e aprovar janela/infraestrutura. Nenhum desses passos
de rede ou implantação foi executado agora.
