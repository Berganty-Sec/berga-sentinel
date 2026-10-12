> Atualização de status — 12/10/2026: homologação técnica aceita pelo
> responsável para o candidato selado e a matriz executada. Os registros anteriores
> de preparação/resultados permanecem históricos; a aprovação não abrange
> implantação comercial nem cenários não realizados. Ver
> [registro de encerramento e identidade do candidato](PHASE_2C_3_CLOSEOUT.md).

# Fase 2C.3 — retry automático controlado

Preparação de atualização/rollback, testes de migração e roteiro Windows → Ubuntu:
[PHASE_2C_3_HOMOLOGATION.md](PHASE_2C_3_HOMOLOGATION.md).
Pacote de fonte e helper de laboratório: [PHASE_2C_3_PACKAGE.md](PHASE_2C_3_PACKAGE.md).

Complementa `PHASE_2C_3_RETRY.md`, que descreve a passagem manual preexistente.
O novo mecanismo usa `SnapshotQueue.deliver_once`, HTTPS/mTLS e o ACK autenticado
existentes. Nenhum UUID, payload, digest, evidência ou schema do backend é alterado.

## Execução e configuração

Comando de primeiro plano, sem coleta ou serviço instalado:

```powershell
python -B -m berga_sentinel.agent retry-queue `
  --authorized-storage --authorized-transmission `
  --queue-dir <fila-existente> --identity-file <identidade-existente> `
  --agent-id <UUID> --client-id <UUID> --endpoint-id <UUID> `
  --url https://<backend>/v1/snapshots --thumbprint <certificado-CurrentUser> `
  --authorization-reference <referencia> --authorization-responsible <responsavel> `
  --purpose <finalidade> --authorization-until <timestamp-com-fuso> `
  --max-attempts 5 --base-seconds 30 --max-seconds 3600 `
  --jitter 0.25 --min-interval-seconds 1 --max-cycles 120 --poll-seconds 30
```

As declarações locais não comprovam consentimento externo. Prazo, identidade,
caminhos locais e vínculo são revalidados antes de transmitir. A autorização deve
cobrir os snapshots já armazenados. O comando exige fila existente e Windows.

| Opção | Padrão | Comportamento |
| --- | --- | --- |
| max-attempts | 5 | Tentativas automáticas totais por pendência, inclusive a primeira e tentativas interrompidas; 1–100 |
| base-seconds | 30 | Base do backoff; pelo menos o intervalo mínimo |
| max-seconds | 3600 | Teto do backoff; máximo 604800 |
| jitter | 0.25 | Redução aleatória de até 25%; permitido 0–0.5 |
| min-interval-seconds | 1 | Intervalo mínimo entre POSTs da mesma fila |
| max-cycles | 120 | Passagens máximas nesta execução; 1–10000 |
| poll-seconds | 30 | Espera entre passagens, fora do lock; 1–60 |

Após a tentativa `n`, o atraso é
`max(intervalo_minimo, min(teto, base * 2**(n-1)) * (1 - jitter * U))`,
com `U` uniforme entre 0 e 1. A próxima passagem só envia após o prazo persistido;
o polling pode acrescentar até um intervalo de espera. Uma passagem faz no máximo
um POST por padrão e para na primeira falha. O worker termina no limite de ciclos
ou quando não há pendências automaticamente elegíveis. O limite de ciclos não é
um deadline de rede: continua usando os timeouts existentes do WinHTTP.

## Persistência e recuperação

A primeira chamada autorizada de `retry_due` realiza migração aditiva transacional
da fila v1 para v2: acrescenta `retry_schedule` (contador, prazo, parada por UUID)
e `retry_control` (política e cooldown compartilhado); não reconstrói `entries`.
Somente o código novo reconhece v2; não executar binários antigos nessa fila.
Abrir uma fila v1 para operações existentes não a migra automaticamente.

Política fica fixada na primeira ativação. Mudanças posteriores são rejeitadas,
evitando reset acidental de orçamento. Reconfiguração/rearme exige uma futura
operação administrativa explícita; não editar o SQLite para contornar limites.

Contador e cooldown são gravados antes do POST. Um crash entre reserva e envio
consome conservadoramente uma tentativa. Recuperar `in_flight` conserva os bytes,
o orçamento e o prazo. Um relógio que retrocede adia o envio, sem disparar retry
imediato. O lock exclusivo existente serializa trabalhadores cooperantes;
ninguém mantém o lock durante backoff. Falha ao persistir a reserva aborta antes
do POST; falhas posteriores interrompem a execução e preservam a incerteza.

O cooldown compartilhado impede que outra pendência da mesma fila contorne uma
indisponibilidade. Filas distintas possuem limites independentes. Os limites
não são coordenação global de todos os agentes do backend.

## Falhas e ACK

- HTTP 408, 425, 429, 500, 502, 503 e 504: retry limitado pelo backoff.
- Falhas WinHTTP/TLS e `OSError`: retry limitado; sem downgrade ou bypass mTLS.
- Outros HTTP, incluindo 401/403/409/507, ou ACK inválido: parada automática
  imediata para aquela pendência, com payload preservado para diagnóstico.
- Apenas `deliver_once` e seu ACK estrito podem marcar `acknowledged`. ACK perdido
  após commit pode produzir reenvio dos mesmos bytes; backend confirma a duplicata
  idempotente com HTTP 200. Isso não é promessa de transporte exatamente uma vez.
- Esgotamento deixa a entrada `pending`, com `retry_schedule.stopped=1`. Não apaga,
  não recria snapshot e não rearma automaticamente. Uma tentativa interrompida no
  limite também fica inelegível pelo contador, mesmo sem flag de parada.

O retorno contém somente contagens de tentativas e ACKs válidos. Para diagnóstico
local, consultar `retry_schedule`: `attempts`, `next_at` (epoch UTC) e `stopped`.
Não há log de payload, IDs ou autorização. A purga explícita de confirmados também
remove seus metadados de retry. Os métodos manuais `deliver_once`/`retry_pending`
continuam disponíveis e exigem autorização separada; não são o caminho automático
e não obedecem ao orçamento dele. Não usá-los em loop para contornar a política.

API confiável: `run_retry(directory, context, transport, RetryPolicy(...),
authorized=True, before_send=gate)`. Para uma passagem, usar `retry_due(queue, ...)`.
Relógio, amostra aleatória e espera são injetáveis para testes offline.

## Validação e limites

Regressões determinísticas cobrem indisponibilidade, backoff/cap/jitter, ACK
inválido, sucesso e esgotamento, restart, crash, clock rollback, cooldown entre
itens, migração/rollback, autorização, CLI e liberação do lock durante espera.
Regressão com backend autenticado real em SQLite temporário cobre perda de ACK e
duplicata idempotente. Coletores, rede e subprocessos são bloqueados nos testes.

Não inclui serviço Windows, agendador do sistema, suporte a `Retry-After` (o
transporte atual não expõe headers), rearme administrativo ou novo empacotamento.
Validação mTLS com infraestrutura real permanece para uma etapa autorizada.

Validação final: **167 testes distintos aprovados**, incluindo 16 regressões
novas (15 de backoff/CLI e uma de idempotência autenticada com retry automático).
O teste preexistente de hard link foi aprovado isoladamente fora do sandbox,
que impedia criar o link. A suíte de backoff também foi repetida após o ajuste
final do tratamento de erros SQLite. Nenhuma dependência foi instalada.
