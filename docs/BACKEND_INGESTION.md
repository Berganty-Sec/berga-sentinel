# Backend central — Fase 1 offline

Esta fase implementa ingestão testável com snapshots fictícios. **Não está pronta
para produção: não há autenticação, TLS, enrollment ou autorização de rede.**
Não existe servidor iniciado automaticamente, app global, CLI de backend ou
dependência de Uvicorn. A fábrica exige `local_test_only=True`; esse argumento é
uma proteção contra uso acidental, não um controle de acesso nem um bloqueio de rede.
Não servir esta aplicação por um servidor ASGI nesta fase.

## Dependências e execução local

Python >= 3.10; SQLite via biblioteca padrão. As dependências opcionais mantêm o
desktop independente de FastAPI:

```powershell
python -m pip install -e ".[backend-test]"
python -m unittest discover -s tests -p "test_backend*.py" -v
```

`backend` instala FastAPI; `backend-test` acrescenta HTTPX. Os testes usam
`httpx.ASGITransport` diretamente em memória, sem DNS ou sockets. O hostname
fictício `http://test` é apenas a base de construção das requisições.
Ver [testes assíncronos do FastAPI](https://fastapi.tiangolo.com/advanced/async-tests/).

Para toda a suíte, manter as variáveis `BERGA_SENTINEL_LIVE_CIDR`,
`BERGA_SENTINEL_EXPECTED_HOSTS` e `BERGA_SENTINEL_AUTHORIZED` ausentes: o teste de
rede real existente deve permanecer ignorado. Nenhuma fixture depende do inventário
da máquina que executa os testes.

## Separação de responsabilidades

1. `backend.api.create_app(path, local_test_only=True)` inicializa explicitamente
   o banco no diretório existente e fornece somente `POST /v1/snapshots`.
2. `backend.ingestion.prepare_snapshot` usa `AgentSnapshot.from_json`: mantém
   validação estrutural e semântica, sem alterar o contrato do agente.
3. `IngestionService` faz a mediação entre conteúdo e `SnapshotRepository`.
4. `SQLiteSnapshotRepository` cuida de transação, unicidade, orçamento e leitura
   interna para futura integração.

Nenhuma dessas camadas importa scanner, regras, pipeline ou adaptador de evidências.
Não há comandos remotos, tarefas em background ou processamento automático.
Os coletores, `LocalFileTransport`, CLI do agente e desktop permanecem intactos.

## Identidade e confiança

`agent_id` é **declarado no payload**, não autenticado. Todos os registros possuem
`authenticated=0`, inclusive os aceitos e duplicados. UUID válido não prova origem.
`AgentPrincipal` reserva uma fronteira para um futuro adaptador de autenticação;
não é derivado de headers ou do UUID e não pode ser enviado pela rota atual.
O serviço rejeita divergência entre principal e UUID; mesmo uma correspondência
falha de modo fechado até implementar persistência e auditoria autenticadas.

Registros desta fase não podem ser promovidos automaticamente a evidência confiável
do Core. Futuras credenciais devem vincular agente e endpoint no cadastro central,
com isolamento por organização, revogação e migração de schema explícita.

## Contrato de ingestão

Exige `application/json`; aceita parâmetros como charset. Não aceita compressão.
O tamanho é verificado pelo Content-Length e durante leitura de chunks. O limite
padrão é o do agente, 4 MiB, e pode ser reduzido na fábrica.

| HTTP | Significado |
| --- | --- |
| 201 | Novo snapshot persistido e commit concluído |
| 200 | Mesmo agente/snapshot e conteúdo canônico equivalente; recebimento original preservado |
| 400 | Content-Length inválido |
| 409 | Mesma chave com conteúdo diferente; registro original intacto |
| 413 | Payload excedeu limite |
| 415 | Content-Type/Content-Encoding não suportado |
| 422 | JSON, contrato ou semântica inválidos |
| 503 | Banco indisponível, bloqueio além do timeout, corrupção ou falha física |
| 507 | Orçamento lógico de registros ou payloads esgotado |

Resposta contém somente `created`, `received_at`, `state` e `authenticated`.
Não devolve conteúdo, UUIDs, exceções SQL ou caminhos. Erros do banco na fábrica
também são encapsulados como `StorageUnavailable`. Não há logging de payloads.
OpenAPI, Swagger e ReDoc estão desabilitados.

## Canonicalização e idempotência

Após validação, o snapshot é serializado em JSON UTF-8 com propriedades ordenadas
e separadores compactos; SHA-256 identifica o conteúdo canônico. Espaçamento e ordem
das propriedades não causam conflito. Ordem de listas e representações textuais de
timestamps permanecem significativas; não há normalização semântica adicional.
Além do digest, compara-se o conteúdo completo para evitar depender somente do hash.

`PRIMARY KEY(agent_id, snapshot_id)` garante unicidade. Mesmo snapshot_id em agentes
diferentes é permitido. Não há alegação de autenticidade ou proteção criptográfica
contra adulteração; um emissor não autenticado pode antecipar uma chave e impedir
o envio legítimo posterior. Não usar a API na rede.

## Persistência e concorrência

Conexão independente por operação, `synchronous=FULL`, journal padrão de rollback
e `BEGIN IMMEDIATE` antes de leitura/verificação/escrita. A checagem de existência,
o orçamento e a inserção ocorrem sob a mesma transação de escrita. Todas as consultas
de dados são parametrizadas; o PRAGMA de páginas usa exclusivamente inteiro derivado
de configuração validada. Não há conexão compartilhada entre threads.

Duplicatas retornam o timestamp original; conflitos e falhas não alteram o registro.
ACK é construído somente após commit. Fechar conexão com transação incompleta faz
rollback. O timeout de bloqueio é limitado; ultrapassá-lo produz 503, sem retry
infinito. Ver [transações SQLite](https://www.sqlite.org/lang_transaction.html).

Tabela `snapshots` armazena conteúdo, digest, bytes, timestamps de coleta/recebimento,
estado (`pending`, `processed`, `failed`), indicador de autenticação e campos nulos
de resultado de processamento. Só `pending` é produzido nesta fase; nenhum worker
ou mecanismo de transição é implementado. `get` é uma fronteira interna, sem rota GET.

Idade do snapshot não é rejeitada: a fundação arquiva histórico. A futura integração
deve aplicar `validate_for_import`/política de frescor antes de alimentar estado
atual e regras. Timestamps de observação são declarações do agente; `received_at`
usa o relógio UTC do backend.

## Limites e proteção local

`StorageLimits` permite configurar:

- 10.000 registros por padrão;
- 256 MiB de payloads canônicos agregados;
- 512 MiB em páginas do banco principal (`max_page_count`);
- 5 segundos de espera por bloqueio, máximo configurável de 60 segundos.

Duplicatas continuam aceitas no orçamento lógico esgotado. O limite físico não é
uma quota de diretório: journal temporário, arquivos auxiliares e espaço do sistema
operacional exigem margem. Banco existente maior que o limite configurado é
rejeitado, sem truncamento; usar configuração consistente e banco dedicado. Não há exclusão/rotação automática,
migração, compactação, backup, quota por agente ou criptografia de dados nesta fase.
O cálculo de uso agregado lê a tabela e visa volume pequeno de laboratório.

Proteger diretório e backups com ACL adequada. Arquivos estão em texto claro/BLOB
JSON e podem conter informação sensível se usados fora dos testes fictícios.
`.gitignore` exclui bancos e journals, mas não substitui controle de acesso nem
impede inclusão forçada. Não armazenar snapshots reais ou credenciais no repositório.

## Testes e próximos passos

Os testes cobrem canonicalização, contrato inválido, JSON malformado, tamanho,
identidade não confiável, reinício, duplicatas concorrentes em conexões independentes,
conflitos, limites lógicos/físicos, banco bloqueado/corrompido e rollback de commit.
Requisições simultâneas usam ASGI in-process e banco real temporário. O teste físico
força uma falha de SQLite sem consumir o disco real. A ingestão é testada com mocks
que proíbem chamadas ao scanner, pipeline e Core.

Próximas fases: schema/migrações versionadas; autenticação individual e vínculo
central; HTTPS/mTLS com validação de certificados; limites por principal e taxa;
fila/retry no agente; política de histórico/frescor; worker idempotente separado
para integração com Core; retenção, backup e observabilidade sanitizada.

## Validação desta implementação

Suíte completa: **158 testes executados, 157 passaram, 1 ignorado, zero erros ou
falhas**. São 31 testes novos do backend. O único ignorado é o teste de rede real.
Execução em Python 3.14, FastAPI 0.142.4 e HTTPX 0.28.1; compatibilidade com o mínimo
Python 3.10 declarado ainda requer uma matriz de CI.

As variáveis de autorização de rede foram removidas do ambiente do processo de
testes. Guardas adicionais proibiram conexões externas por `socket.create_connection`
e subprocessos reais; mocks específicos das suítes continuam funcionando. Nenhum
servidor ASGI foi iniciado. No Windows, o loop asyncio usa um par interno de sockets
para coordenação; isso não publica a rota de ingestão nem executa sondagens.
Temporários ficaram em diretório ignorado, com conteúdo exclusivamente fictício.
