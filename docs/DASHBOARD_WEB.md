# Dashboard web — laboratório e execução

O gateway existente serve `/` e `/assets/*` somente após autenticação OIDC.
Os assets estão no pacote Python; não há servidor frontend separado em produção.
Nenhum token OAuth entra no JavaScript. `/ui/session` publica identidade local,
expiração e CSRF para logout. `/dashboard/v1/clients` lista concessões atuais do
registro existente com paginação assinada. A seleção de cliente não concede acesso.

Sem React/Vite/TypeScript disponíveis localmente, esta versão usa módulos ES e
DOM nativo, sem dependências adicionais. Não existe etapa TypeScript ou lint
configurada. Node verifica sintaxe, produz assets determinísticos e testa os
contratos/lifecycle. Playwright é uma ferramenta de laboratório, não dependência
do produto. Textos de evidência usam nós de texto; CSP não permite scripts inline.

```sh
node frontend/build.mjs
node --test frontend/core.test.mjs
python -B tests/run_offline.py --dependency-path .test-tmp/backend-deps
```

Em Linux isolado com as dependências existentes, o ensaio usa HTTPS/UDS reais,
SQLite/PKI temporários e IdP sintético. Não instala serviços ou modifica produção:

```sh
PYTHONPATH=src python -B tests/gateway_uds_lab.py
# Sessão visual limitada a 600 segundos; portas apenas loopback:
PYTHONPATH=src python -B tests/gateway_uds_lab.py --browser-seconds 600 --gateway-port 9453 --idp-port 9454
```

Abra `https://localhost:9453` dentro do laboratório. No Windows, use um túnel SSH
autorizado para as duas portas loopback da VM; o IdP deve permanecer acessível em
`https://localhost:9454`. Certificados são exclusivos do laboratório. O cliente
HTTP Python valida a CA; o navegador de teste aceita somente a PKI temporária em
seu contexto descartável, sem alterar o trust store ou requisitos de produção.
O IdP sintético exige clicar em “Continue laboratory authentication”.

Para configuração previamente aprovada, use os comandos existentes:

```sh
python -m berga_sentinel.backend.gateway_runtime --config /CAMINHO/APROVADO/gateway.json internal-api
python -m berga_sentinel.backend.gateway_runtime --config /CAMINHO/APROVADO/gateway.json gateway --port 8443
```

Não execute migrações operacionais nesta sprint. O dashboard consulta em intervalos
de 10/30/60 segundos, sem sobreposição, cancelando ao mudar de cliente. Consultas
recentes não tornam coletas antigas atuais. Busca/filtros e distribuição de análise
abrangem apenas a página visível; total de endpoints vem do backend. Histórico é
ordenado por identificadores, sem séries artificiais. O resultado atual pode estar
fora da primeira página de histórico: a interface sinaliza a limitação e permite
consultar mais páginas. Ausência, erro e análise parcial não representam segurança.
IdP externo, certificados reais, implantação Ubuntu e carga operacional precisam
de homologação separada.

## Último contato dos endpoints

A lista de endpoints traz `last_contact_at` e `contact_state` para cada endpoint, e
`metadata.contact_summary` conta os endpoints ativos do cliente inteiro (não só a
página). Contato é o recebimento mais recente de um snapshot autenticado por mTLS
daquele endpoint; não é ping e não prova que a máquina está ligada.

| Estado | Regra |
| --- | --- |
| `on_schedule` (Em dia) | último contato há no máximo 2 × `agent_interval_seconds` |
| `overdue` (Atrasado) | acima disso, até 24 h |
| `silent` (Sem contato) | mais de 24 h |
| `never_received` (Nunca enviou) | nenhum snapshot autenticado recebido |
| `future` (Data futura) | recebimento mais de 5 min à frente do relógio do servidor |

`agent_interval_seconds` (60..86400, padrão 900) fica em `gateway.json` e deve ser
igual ao `interval_seconds` configurado no runner dos agentes daquele ambiente.
Endpoints desativados aparecem como "Registro desativado" e ficam fora do resumo.
