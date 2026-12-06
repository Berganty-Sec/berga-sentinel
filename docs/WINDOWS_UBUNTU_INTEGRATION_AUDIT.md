# Integração Windows → Ubuntu — auditoria de 11/10/2026

Escopo exclusivo: `raiz do checkout de berga-sentinel`. Nenhum servidor,
clone noturno, certificado real, firewall, deploy ou instalação foi alterado.
Nenhuma coleta real, commit, merge ou push foi executado.

## Estado encontrado

O Git já continha nove arquivos rastreados modificados, além de módulos, testes,
documentação e artefatos de laboratório não rastreados. Essas alterações foram
preservadas. Esta entrega adiciona somente este relatório,
`tests/test_windows_backend_flow.py` e `tests/run_offline.py`; não muda contratos
nem reimplementa o fluxo de produção que já estava no diretório de trabalho.

| Componente | Implementação encontrada | Limite atual |
| --- | --- | --- |
| Agente Windows | Coletores PowerShell/CIM, normalização e estados explícitos, limites de saída e timeout | Comportamento real depende das fontes e permissões do Windows |
| Contrato de inventário | `AgentSnapshot`, JSON estrito, UUIDs, timestamps, limites e versão | Origem autenticada não prova veracidade dos dados |
| Coleta autorizada | `CollectionPolicy`, `DeliveryConfig`, `collect_and_send`, CLI `collect-send` | Declaração local editável registra responsabilidade; consentimento externo continua necessário |
| Identidade | UUID persistido, leitura sem recriação no envio; cadastro central cliente/agente/endpoint | Sem enrollment automático |
| Transporte | WinHTTP/Schannel, HTTPS:443, certificado exato em CurrentUser/MY, chave CNG não exportável, validação TLS padrão | Handshake Windows → Ubuntu não executado nesta auditoria |
| mTLS backend | Template NGINX, certificado validado no proxy, socket Unix protegido, token privado, cadastro/revogação | Configuração de laboratório; não comprova instalação nem operação no Ubuntu |
| Ingestão | API autenticada, vínculo esperado, payload validado, ACK após commit | API offline antiga é separada e não deve ser exposta à rede |
| Armazenamento | SQLite, migrações explícitas, transação, digest canônico, idempotência, orçamento e revogação revalidada na escrita | Dados recebidos ficam `pending`; sem worker central de processamento |
| Resiliência | Fila persistente, segurança local, reenvio explícito e retry/backoff limitados | Homologação operacional ainda necessária |
| Core/pipeline | Scanner → inventário → evidências → regras → risco; importação local com vínculo explícito em `agent_evidence.py` | Ingestão central não alimenta automaticamente o pipeline/Core |
| Empacotamento | Exportadores e testes de fases de laboratório | Pacotes antigos precisam ser avaliados contra a fonte atual |

Ausências para uma operação central completa: worker de ingestão → Core,
tratamento operacional de retenção/backup, enrollment de produção e validação
de ponta a ponta no Ubuntu. Os artefatos de laboratório são implementações
testáveis, mas não uma comprovação de prontidão de produção.

## Menor incremento e contratos reutilizados

O fluxo mínimo já existe: selecionar `identity`, `cpu` e `ram`, carregar o UUID
existente, coletar uma vez, enviar para `/v1/snapshots` e validar o ACK autenticado.
Reutilizamos `collect_and_send`, coletores reais com runner fictício,
`WinHttpSnapshotTransport` com requester injetado, `create_authenticated_app`,
`TrustedProxy`, `AgentRegistry`, migrações e `AuthenticatedSnapshotRepository`.

O incremento entregue é uma prova automatizada da ligação completa entre essas
camadas, sem duplicar interfaces. A API executa em memória via HTTPX/ASGI; headers
do proxy são simulados, e certificados/chaves de teste são gerados em diretório
temporário exclusivo. WinHTTP, DNS, conexões externas e subprocessos de coleta são
bloqueados. Não há NGINX, TLS real ou Ubuntu envolvido nesse ensaio.

Os nove casos verificam coleta seletiva e persistência após reabertura, replay
idempotente sem nova coleta, revogação, cliente incorreto, tentativa de imitar o
proxy por TCP, ausência de autorização, timeout após commit, ACK adulterado e
schema inválido. O timeout é injetado: não mede o temporizador nativo. O transporte
existente configura 5 segundos por fase WinHTTP e limite de resposta de 4096 bytes;
os coletores também têm timeout. O erro privado injetado não aparece na exceção
pública do envio. CLI sanitizada e validações adicionais possuem testes existentes.

## Execução reproduzível

Com dependências de teste já disponíveis no ambiente:

```powershell
python tests/run_offline.py --pattern test_windows_backend_flow.py
python tests/run_offline.py
```

Nesta máquina, as dependências já existentes foram carregadas sem instalação:

```powershell
python tests/run_offline.py --dependency-path .test-tmp/backend-deps --pattern test_windows_backend_flow.py
python tests/run_offline.py --dependency-path .test-tmp/backend-deps
```

O executor usa temporários dentro do projeto e remove as três variáveis que
habilitam a auditoria de rede real. No Windows, permite exclusivamente a conexão
interna durante a construção do `socketpair` da biblioteca padrão, usada pelo
asyncio, com espera limitada. Esse mecanismo precisou de execução fora do sandbox;
os demais bloqueios de I/O permaneceram ativos. Processos de teste que ficaram
presos na tentativa inicial dentro do sandbox foram encerrados.

Ambiente validado: Python 3.14, FastAPI 0.142.4, HTTPX 0.28.1 e cryptography 45.0.7.
Essa versão de cryptography não satisfaz o pin atual de release 50.0.2; portanto
os resultados não homologam as dependências fixadas nem a matriz Python 3.10/Ubuntu.

Resultado do ensaio novo: **9/9 passaram**. Suíte ampla: **473 testes, 470 passaram,
2 falharam e 1 foi ignorado**, sem erros. O ignorado é a auditoria de rede real.
As duas falhas estão em `test_phase2c_release`: a allowlist 2C.2 em
`lab/mtls/export-lab.py` omite `agent/retry.py`, que a CLI canônica já importa.
O exportador 2C.3 inclui esse módulo e seus testes passaram. A inconsistência
2C.2 é preexistente e não foi corrigida ampliando esta entrega; não usar esse
pacote antigo como evidência de distribuição completa da fonte atual. A primeira
tentativa de suíte no sandbox foi inconclusiva por restrições de temporários e
sockets; os números acima são da execução com o executor offline corrigido.
Log local completo: `.test-tmp/main-integration/full.log` (ignorado pelo Git).

## Próximo ensaio real, ainda não executado

1. Em laboratório autorizado, confirmar que o Ubuntu já tem a API autenticada,
   banco migrado, cadastro cliente/agente/endpoint e NGINX com mTLS, proxy privado
   e socket Unix protegido. Não expor a fábrica offline nem servir a API por TCP.
2. Verificar DNS/SAN/CA do servidor e certificado do agente no Windows com chave
   CNG não exportável. Usar identidade existente e vínculo exatamente iguais ao
   cadastro. Esta tarefa não provisiona nem modifica esses recursos.
3. Com autorização externa válida de coleta **e** transmissão, executar uma vez
   `python -m berga_sentinel.agent collect-send` com os parâmetros de identidade,
   cliente, endpoint, URL, thumbprint, grupos, referência, responsável, propósito
   e prazo. Preferir `--group identity --group cpu --group ram` no primeiro ensaio.
4. Confirmar ACK validado no agente e exatamente um registro autenticado `pending`
   no banco central com os mesmos agente, snapshot, endpoint e digest. Testar
   revogação/rejeição separadamente com recursos exclusivos de laboratório.
5. Documentar versões Windows/Ubuntu, resultado TLS, códigos HTTP e correlação por
   IDs/digest, sem registrar inventário completo, chaves ou token do proxy.

Mesmo um ACK real confirma persistência, não processamento pelo Core. A integração
real só pode ser afirmada depois desse ensaio; processamento central será outro
incremento com contrato próprio.
