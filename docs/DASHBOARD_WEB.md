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

## Visão geral e evolução da pontuação

A Visão geral segue o padrão dos consoles de segurança (Microsoft Defender,
Tenable): pontuação de conformidade, evolução diária, computadores por
exposição, achados por gravidade, cobertura da coleta, principais
recomendações, computadores mais expostos e mudanças recentes.

- **Pontuação**: verificações aprovadas ÷ verificações avaliadas × 100, somando
  os 11 controles do Windows de cada computador. Controles não verificados
  aparecem à parte e não reduzem a pontuação. Meta exibida: 90.
- **Evolução**: `GET /dashboard/v1/clients/{id}/posture?days=7|30&utc_offset=MIN`
  (`endpoints:read` e `analyses:read`). Para cada computador ativo (até 50) e
  cada dia local da janela, vale a última coleta analisada até o fim daquele
  dia; antes da primeira coleta na janela o computador não entra no dia. Cada
  coleta é lida com `dashboard_report.security_controls`, a mesma leitura dos
  cartões. A resposta traz a série diária, desde quando cada controle em
  atenção está aberto (`open_since`) e as mudanças entre dias (`events`, até
  40). Não há tabela nova: usa as análises mantidas pelo prazo de retenção
  (`retention_days`, padrão 90). O painel lê a evolução só na Visão geral e no
  máximo a cada 5 minutos.
- **Ganho na pontuação** de uma recomendação: pontos que a pontuação sobe se
  o controle for corrigido em todos os computadores afetados.

## Mapa da rede

A aba Rede segue o padrão de mapa de ativos (Lansweeper, CrowdStrike Falcon):

- **Tipos**: um bloco por tipo provável (computadores, roteadores e Wi-Fi,
  impressoras, celulares e tablets, TVs e mídia, outros) com a contagem; clicar
  num bloco filtra o mapa e a tabela.
- **Mapa**: o gateway no centro e os aparelhos agrupados pelo tipo provável ao
  redor. A borda de cada aparelho mostra a situação (achado alto ou crítico,
  achado médio ou baixo, online sem achados, offline); um anel tracejado azul
  marca o que apareceu pela primeira vez nos últimos 7 dias, sem contar os
  aparelhos da primeira varredura da rede. As linhas só agrupam por tipo: a
  varredura não observa cabos nem a topologia física. Busca e filtros rápidos
  (com achados, novos em 7 dias, offline) apagam os aparelhos que não batem,
  sem mudar a posição dos outros.
- **Painel lateral**: o aparelho selecionado (por padrão o de achado mais
  grave, ou o gateway), com IP, MAC, fabricante, tipo e sistema prováveis,
  achados e portas abertas; "Abrir ficha completa" abre a ficha já existente.
- **Mudanças na rede** e **Serviços expostos**: as mudanças mais recentes do
  histórico de ativos e quantos aparelhos têm portas abertas por grupo (SMB,
  web, RPC, impressão, acesso remoto, bancos de dados, outras).

Tudo é calculado no navegador a partir da mesma leitura
`GET /dashboard/v1/clients/{id}/network`; não há rota nova. No celular o mapa
rola para o lado.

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

## Relatório em PDF por cliente

O botão **Relatório PDF** (topo de todas as telas) abre um pequeno formulário com o
nome da empresa para a capa (opcional, até 80 caracteres, guardado só na memória da
aba) e baixa o arquivo `relatorio-seguranca-<empresa>-<AAAAMMDD>.pdf`.

- Rota interna e do gateway: `GET /dashboard/v1/clients/{client_id}/report`, com os
  parâmetros opcionais `company` e `utc_offset` (minutos a leste de UTC, -840..840;
  o painel envia o fuso do navegador). Nenhum outro parâmetro é aceito.
- Exige `endpoints:read`, `inventory:read` e `analyses:read` do cliente; sem uma
  delas a resposta é `404 not_available`, igual às outras rotas. Os dados vêm das
  mesmas consultas do painel (`DashboardReader`), nunca de snapshots brutos.
- Conteúdo: capa com indicadores, resumo executivo e recomendações por controle,
  matriz dos 9 controles por computador, seção por computador (Windows, hardware,
  discos, controles com detalhes, achados das regras, lacunas de coleta), a última
  varredura de rede com presença e as limitações do método.
- Limites: até 300 computadores, 1000 observações por computador e 2048 dispositivos
  de rede; PDF de até 16 MiB. O gateway aceita `application/pdf` só nesta rota, com
  nome de arquivo conferido, corpo começando por `%PDF-` e prazo de 25 s.
- A interpretação dos controles está em `backend/dashboard_report.py` e espelha
  `securityControls()` de `frontend/core.js`. Ao mudar os cartões, regenere
  `TZ=UTC node tests/fixtures/security_controls_parity.mjs` e ajuste o Python: os
  testes dos dois lados leem o mesmo arquivo.

