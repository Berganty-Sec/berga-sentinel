> Atualização de status — 12/10/2026: homologação técnica aceita pelo
> responsável para o candidato selado e a matriz executada. Os registros anteriores
> de preparação/resultados permanecem históricos; a aprovação não abrange
> implantação comercial nem cenários não realizados. Ver
> [registro de encerramento e identidade do candidato](PHASE_2C_3_CLOSEOUT.md).

# Fase 2C.3 — reenvio explícito de pendências

O mecanismo automático com backoff, configuração e migração aditiva da fila está
documentado em [PHASE_2C_3_BACKOFF.md](PHASE_2C_3_BACKOFF.md). Este documento conserva
o comportamento da passagem manual preexistente.

Entrega de 2026-10-10, complementar ao contrato histórico PHASE_2C_3.md.
Não implementa ingestão offline de snapshots, serviço, agendamento ou backoff.

## Estado encontrado

A fila persistente, collect-queue, recuperação, ACK estrito e vínculo do transporte
com cliente/endpoint já existiam. Faltava uma passagem explícita sobre pendências
existentes sem nova coleta. Backend, módulos de delivery/fila/transporte, laboratório,
documentos 2B/2C e respectivos testes ainda estavam sem versionamento. Também havia
modificações locais em README, jornada, pyproject, CLI, coletores, runtime e storage.
Os artefatos ignorados incluem releases, relatórios, ambientes Python, PoCs de
handles/namespaces e trabalho noturno em local-artifacts; não foram editados.

## Interface

`SnapshotQueue.retry_pending(transport, authorized=True, before_send=gate, max_items=1)`

- Exige declaração explícita de transmissão e callback confiável. O callback deve
  lançar exceção se prazo, identidade da instalação ou autorização para transmitir
  os dados armazenados não forem válidos. Flags/callback não comprovam consentimento.
- Reutiliza a sessão exclusiva da fila e deliver_once, incluindo vínculo, integridade,
  limite de payload, validação de ACK e confirmação transacional existentes.
- Seleciona somente pending, por enqueued_at e rowid; máximo configurável entre 1
  e o limite de itens da fila. Cada item recebe uma única tentativa nesta chamada.
- Revalida o gate imediatamente antes de cada entrega. Não coleta nem exporta.
- Para na primeira exceção. DeliveryError mantém o item pending com código sanitizado;
  corrupção conserva o item blocked. Nenhuma classificação nova de HTTP é persistida.
- Cada ACK válido é confirmado independentemente; uma falha posterior não desfaz
  confirmações anteriores. Retorna apenas a contagem quando o lote termina sem erro.
  Se houver exceção após progresso parcial, inspect informa os estados atuais.
- UUID e payload permanecem iguais. ACK 200 de duplicata é aceito pelo contrato
  existente; ACK perdido pode exigir outra chamada explícita após diagnóstico.
- Não reenvia acknowledged/blocked, não apaga dados e não migra o schema.

API interna para chamadores confiáveis; nenhuma nova CLI ou autorização operacional.
Ainda ficam para outra entrega a configuração de reenvio pelo operador, classificação
de falhas transitórias/permanentes e política de tentativas/backoff. A passagem mantém
o bloqueio durante o lote; não acrescenta deadline global ou cancelamento de I/O.
A release histórica e o manifesto de empacotamento não foram alterados.

## Validação offline

7 testes novos em test_phase2c_retry.py: declaração/gate/limites, lote limitado,
expiração entre itens, ACK perdido e duplicado com mesmos bytes após reabertura,
HTTP 401/503 e ACK adulterado, vínculo/corrupção sem POST e recuperação de in_flight.
Mocks bloqueiam rede, subprocessos, coletores e requester nativo nos testes novos.
SQLite e ACLs Windows usam exclusivamente temporários fictícios.

101 regressões aprovadas: test_phase2c_queue, test_phase2c_contract,
test_phase2c_post_audit_queue e test_phase2c_queued_delivery.
44 regressões aprovadas no ambiente moderno existente: test_backend_api,
test_backend_ingestion, test_backend_storage e test_phase2c_binding.
Total: **152 testes distintos aprovados**, sem ignorados nas execuções finais.

A primeira execução encontrou bloqueio de ACL no sandbox; execução sintética fora
dele foi aprovada e passou. Uma tentativa de regressão na venv principal encontrou
httpx ausente (1 erro de importação e 4 skips); a mesma seleção passou integralmente
na venv moderna já existente. Nenhuma instalação ou alteração de ambiente.

Alterações desta entrega: método aditivo em queue.py, teste novo e este documento.
Sem coleta real, infraestrutura, Git destrutivo, commit ou push. Integração mTLS real
Windows/backend continua pendente; os resultados comprovam comportamento offline.
