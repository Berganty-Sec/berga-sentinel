# Worker foreground — runner.v1

O supervisor usa o mesmo SQLite da ingestão, projeção, análise e dashboard.
Não abre portas nem inicia na importação. Não é um servidor ASGI. Requer Python
e dependências existentes do backend; não instala pacotes ou serviços.

## Preparação e execução (futuras, após autorização operacional)

O banco já deve ter migrações de ingestão autenticada, processing, analysis e
worker. Cadastros de agentes devem estar ativos. O cadastro de operadores é
separado e necessário apenas para o dashboard. Startup não aplica migrações.

```sh
python -m berga_sentinel.backend.runner --database /CAMINHO/APROVADO/backend.sqlite3 prepare
python -m berga_sentinel.backend.runner --database /CAMINHO/APROVADO/backend.sqlite3 prepare --apply
python -m berga_sentinel.backend.runner --database /CAMINHO/APROVADO/backend.sqlite3 run --interval-seconds 5 --cycle-timeout-seconds 30 --shutdown-seconds 10 --scope-limit 4 --batch-limit 16
python -m berga_sentinel.backend.runner --database /CAMINHO/APROVADO/backend.sqlite3 status
```

No checkout, configure `PYTHONPATH=src` antes desses comandos. O comando
`prepare` sem `--apply` apenas descreve a migração. `prepare --apply` acrescenta
somente metadados do runner, em banco existente e com lock exclusivo. Não use
esses comandos em bancos operacionais sem autorização. `run --cycles 2` executa
um ensaio limitado; sem `--cycles`, permanece em foreground até SIGINT/SIGTERM
(Ctrl+C). Logs JSON contêm somente contadores e códigos fixos de erro.

Um subprocesso não daemon executa cada ciclo. Há no máximo um filho por runner
e 128 claims por ciclo. Intervalo e backoff limitam o polling, inclusive com fila
vazia. O supervisor termina/recolhe o filho após timeout; SQL do supervisor tem
busy timeout de no máximo 0,1 segundo. Shutdown permite até `shutdown-seconds`
ao filho, limitado também pelo timeout do ciclo, depois termina/recolhe o filho.
Um processo morto pode deixar lease ativo: o worker retoma após lease/backoff,
respeitando o orçamento persistente de tentativas. Nunca apague tarefas para
forçar retry. Resultados já confirmados são preservados.

O arquivo `<banco>.worker-runner.lock` é persistente, não truncado nem apagado.
Hardlinks do banco são rejeitados. Use sempre o mesmo caminho canônico para todos os
launchers. O diretório e o banco precisam de permissões locais restritas; o
status é administrativo global, não deve ser exposto ao dashboard sem ACL.
O dashboard continua com métricas próprias isoladas por cliente.

Status separa coleta, recebimento, projeção e análise. `active` requer lock;
`responsive` requer heartbeat recente. Isso não certifica saúde de todos os
endpoints. Sem acesso ao banco, status falha: não publica fila vazia fictícia.
Revogação não ativa instalações automaticamente. Divergência de política/schema
interrompe o runner; indisponibilidade durante execução usa backoff. Falha de
startup é explícita. Flags `--task-*` devem coincidir com a política das tarefas
persistidas; mudar política não redefine tentativas. Registros de ciclo que não
puderam ser escritos durante uma queda são contabilizados após recuperação;
se o processo morrer antes, os leases/tentativas continuam duráveis, mas esse
contador de diagnóstico pode perder eventos. Heartbeat não é uma conclusão de risco.

## Evidência reproduzível offline (Windows, dependências existentes)

```powershell
.\.venv\Scripts\python.exe -B tests/run_offline.py --dependency-path .test-tmp/backend-deps --pattern test_backend_end_to_end.py
.\.venv\Scripts\python.exe -B tests/run_offline.py --dependency-path .test-tmp/backend-deps --pattern test_backend_runner.py
.\.venv\Scripts\python.exe -B tests/reproduce_worker_flow.py --dependency-path .test-tmp/backend-deps
```

O E2E não troca componentes por mocks: gera PKI sintética em diretório temporário,
envia pela aplicação autenticada em ASGI, inicia o supervisor antes da chegada,
executa o worker em subprocesso e consulta a API com contexto separado de operador.
ASGI simula as assertions do proxy/UDS; não comprova handshake TLS, NGINX, IdP,
permissões Ubuntu ou implantação real. O template de serviço é somente proposta.

O exportador `lab/mtls/export-phase2c3.py` produz um candidato de fonte revisão 2,
com os módulos operacionais e as fixtures de reprodução. Nenhum ZIP anterior é
sobrescrito. O verificador reconhece separadamente os contratos de revisões 1 e 2.
A allowlist 2C.2 permanece congelada: exportação de fonte incompatível é recusada.
Fixtures legadas de testes são sintéticas e não representam homologação histórica.
O terceiro comando exporta, verifica, extrai em diretório temporário e executa o
mesmo E2E a partir da fonte empacotada, sem usar `src/` do checkout original.
