# Fase 2B — ingestão autenticada Windows → Ubuntu

## Escopo e estado

Implementação local, com testes offline. NÃO executa implantação, coleta, scans,
comandos em VMs, alteração de certificados/firewall ou testes de rede automaticamente.
O sucesso real da Fase 2A foi informado pelo operador; não foi repetido pelo Codex.
O operador também relatou probe `mtls_lab_ok` após ativação 2B, ACK de fixture
fictícia e uma linha em `authenticated_snapshots` no Ubuntu. Esses relatos estão
registrados em [DEVELOPMENT_JOURNEY.md](DEVELOPMENT_JOURNEY.md#2-technical-timeline)
e substituem o estado documental anterior de POST pendente. Não foram reproduzidos
na auditoria ou na entrega 2C.1; banco, endpoints e configuração implantada não
foram inspecionados. Não comprovam coleta real integrada ou operação em produção.

Os 213 testes descritos adiante são uma execução histórica: 212 aprovados e um
ignorado. Testes novos da 2C.1 têm resultado separado; não renovam esse resultado
histórico nem validam a implantação real. Ver [contrato 2C.1](PHASE_2C_1.md).

## Baseline canônica consolidada em 2026-10-09

`src/berga_sentinel/` é a fonte canônica da implementação local 2B: é selecionada
explicitamente por `lab/mtls/export-lab.py` em `FILES` e `PHASE2B_FILES`.
O transporte fica em `agent/transport/{https,winhttp}.py`, autenticação/persistência
em `backend/` e o probe em `mtls_lab/windows_probe.py`. Templates e scripts de
implantação canônicos continuam em `lab/mtls/`, conforme a allowlist do exportador.

A comparação somente leitura encontrou 67 pares de fontes Python correspondentes
entre `src/` e as cópias em `lab/mtls/`, com uma divergência:
`lab/mtls/mtls_lab/windows_probe.py` conserva o WinHTTP independente anterior;
`src/berga_sentinel/mtls_lab/windows_probe.py` delega ao WinHTTP compartilhado usado
também pelo POST 2B. A cópia anterior foi preservada, sem sincronização ou remoção.
Não misturar essas árvores na instalação; o exportador usa a versão de `src/`.

Na auditoria, HEAD e a referência local `origin/main` eram `c35f312`, sem commits
locais adicionais, mas o backend/laboratório/transporte 2B estavam não rastreados.
Não houve consulta remota: isso não atesta a versão atual do GitHub nem a versão
instalada nas VMs. A consolidação documental não cria commit nem publica essa fonte.

Uma única aplicação FastAPI reutiliza backend/SQLite da Fase 1 e publica o probe
2A junto à ingestão autenticada. A fábrica 2A original continua disponível para
reversão. Coletores, CLI de coleta, AgentSnapshot e LocalFileTransport não mudam.

## Fronteira de confiança

Windows → WinHTTP/Schannel/CNG → NGINX mTLS → UDS protegido → backend → SQLite.
NGINX exige cadeia/validade de cliente e substitui TODOS os headers externos por
headers selecionados. A autorização usa fingerprint SHA-256 do certificado completo;
SHA-1 serve exclusivamente para lookup no CurrentUser MY do Windows.

O backend exige simultaneamente:

1. Ausência de peer TCP no scope ASGI (Uvicorn UDS apresenta `client=None`).
2. Token privado de proxy de 256 bits, comparação constante no tempo e header único.
3. `SUCCESS` e certificado encaminhados por NGINX, sem headers duplicados.
4. Certificado com validade/EKU clientAuth/CA=False e fingerprint cadastrado.
5. Agente e credencial ativos, vínculo exato entre cliente, endpoint e agent_id.

External headers não criam identidade: NGINX descarta/substitui headers, e backend
recusa TCP mesmo com token correto. Não usar `forwarded-allow-ips=*`, middleware que
reescreva `scope.client`, listener TCP ou fábrica offline na implantação. Token não
é credencial de agente, não deve chegar a Windows nem aparecer no código/logs.

Root, backend e NGINX são componentes confiáveis. Processo que comprometa esses
componentes, memória do worker ou token/socket pode forjar a asserção interna.
Isto não é isolamento contra administrador/host comprometido. Não é atestação TPM.
O serviço AF_UNIX e permissões/token em arquivos distintos fazem parte da segurança;
testes ASGI com `client=None` são apenas simulação interna dessa fronteira.

## Banco e migração

Migração versionada 1/checksum SHA-256 acrescenta `agents`, `credentials` e
`authenticated_snapshots`. A tabela `snapshots` legada é mantida exatamente como
estava, inclusive `authenticated=0`, sem reconstrução ou promoção de confiança.
Essa abordagem aditiva evita riscos desnecessários na alteração do CHECK da Fase 1.

Unicidade nova: `(client_id,agent_id,snapshot_id)`. Agent_id é globalmente único no
cadastro e endpoint_id é único; certificado não pode ser reassociado silenciosamente.
Cliente/endpoint vêm exclusivamente do cadastro, não de hostname, IP ou payload.
UUIDs são referências administrativas; mTLS comprova posse da chave cadastrada.

Registros autenticados guardam credencial SHA-256, endpoint, conteúdo/digest, bytes,
timestamps de coleta/recebimento, estado pending e campos de processamento futuro.
Mesma chave/conteúdo retorna 200; conflito retorna 409 sem sobrescrever. Reenvio
legado equivalente cria registro autenticado separado, preservando o original.

Operação usa infraestrutura existente: conexão por operação, foreign_keys=ON,
synchronous=FULL, BEGIN IMMEDIATE, SQL parametrizado e limites lógicos/físicos.
Autorizações são novamente consultadas dentro da transação: desativação e envio
são serializados. Envio commitado antes de desativação é válido; depois é bloqueado.
Orçamento de snapshots soma tabelas legada/autenticada. Cadastros consomem limite
físico, mas ainda não têm quotas individuais. Journal requer margem de disco.

ACK só após commit, com agente/snapshot/endpoint/digest e timestamp. O transporte
confere todos esses vínculos e status 200/201. Não há retry automático, fila ou
execução de instrução de servidor; ACK perdido exige reenviar O MESMO arquivo.
Timestamps de coleta não demonstram frescor/autenticidade de conteúdo. Não há Core
ou Rules acionados: dados antigos podem ser guardados para histórico.

## Dependências

Extra `backend-mtls`: FastAPI, cryptography >=43,<46 e Uvicorn. SQLite é biblioteca
padrão; Windows usa Crypt32/NCrypt/WinHTTP/Schannel, sem pywin32 ou PEM de chave.
Transporte nativo limita TLS a 1.2 para compatibilidade, valida cadeia/nome/validade,
desativa proxies, redirects, cookies e autenticação HTTP automática. Não exporta chave.
Python 3.10+ é o alvo; matriz Ubuntu/Python 3.12 e Windows/3.10+ precisa ser validada
nas VMs. Ambiente de desenvolvimento usa dependências temporárias já existentes.

## Pacote revisável

No host, somente exportação de fonte (nenhuma chave/configuração privada):

```powershell
python .\lab\mtls\export-lab.py --phase2b --output .\lab-artifacts\berga-code-2b.zip
Get-FileHash -Algorithm SHA256 .\lab-artifacts\berga-code-2b.zip
```

Use nome novo; comparar hash e manifesto. Pacote 2A padrão permanece; agora inclui
o helper WinHTTP/contrato necessários ao probe refatorado, sem coletores/runtime.
Pacote 2B inclui módulos backend/fixture/transporte e templates próprios, sem bancos,
certificados, segredo do proxy ou configurações reais. Não extrair sobre serviço ativo.

## Implantação controlada Ubuntu (NÃO executada)

Obter autorização antes de cada operação de serviço/provisionamento. Laboratório
informado: Ubuntu 192.168.56.101, Windows 192.168.56.102, nome sentinel.lab.test.
IPs são configuração do operador, não identidade. Manter Host-only, sem forwarding.
Não há necessidade de ampliar firewall. Revise os passos pelo console Ubuntu.

1. Preservar versão instalada/configuração 2A e allowlist atual, fora do repositório.
   Parar explicitamente apenas o serviço de prova antes de copiar banco/atualizar
   código; fazer backup consistente do banco se já existir. Não copiar SQLite aberto
   sem método consistente. Não copiar CA/private keys para host.
2. Instalar o pacote revisado em staging root-owned, conferir manifesto e atualizar
   a mesma instalação `/opt/berga-mtls-lab`. Manter cópia reversível da versão 2A.
   Instalar/reinstalar `.[backend-mtls]` na mesma venv com autorização; não criar
   processo ou servidor paralelo. Não executar instalador 2A por cima de arquivos
   divergentes; ele corretamente recusará essa mudança.
3. Preparar diretório privado e grupo de leitura exclusivo do backend:

```bash
getent group berga-backend >/dev/null || sudo groupadd --system berga-backend
sudo install -d -o berga-lab -g berga-backend -m 0700 /var/lib/berga-sentinel
```

O banco e journals pertencem ao usuário backend e não a www-data. Diretório root
de configurações permanece protegido; socket conserva grupo do NGINX para conexão.

4. Criar token local novo SOMENTE no Ubuntu, após autorização. Use `sudoedit` para
   guardar uma saída de `openssl rand -hex 32` em `/etc/berga-mtls-lab/proxy-secret`,
   sem armazená-la no histórico de shell. Permissões: root:berga-backend 0640.
   Criar `/etc/berga-mtls-lab/proxy-identity.conf`, root:root 0600, contendo:

```nginx
proxy_set_header X-Berga-Proxy-Token "TOKEN_LOCAL_DE_64_HEXADECIMAIS";
```

O placeholder NÃO é token válido. Os dois arquivos devem conter o mesmo segredo;
o primeiro é lido pelo backend, o segundo pelo master NGINX. Não versionar, mostrar
em `nginx -T` compartilhado, enviar a Windows ou gerar no host. A fábrica falha
com token inválido, arquivo não root-owned, symlink ou permissões inseguras.

5. Aplicar migração explicitamente (admin CLI tem prévia e confirmação):

```bash
sudo -u berga-lab /opt/berga-mtls-lab/.venv/bin/python -m berga_sentinel.backend.registry \
  --database /var/lib/berga-sentinel/lab.sqlite3 migrate
# Após revisar backup e prévia:
sudo -u berga-lab /opt/berga-mtls-lab/.venv/bin/python -m berga_sentinel.backend.registry \
  --database /var/lib/berga-sentinel/lab.sqlite3 --apply migrate
```

Digitar `APPLY REGISTRY`. Inicializa baseline apenas para banco novo, migra
transacionalmente e não inicia serviço. Banco legado existente deve estar no caminho
planejado, com permissão exclusiva. Não usar banco de outro aplicativo.

6. Criar três UUIDs administrativos por instalação (cliente/endpoint/agente) usando
   `uuid.uuid4()` em comando local; registrar vínculo aprovado com CERTIFICADO PÚBLICO
   já instalado na VM. Não exportar CNG/PFX para o cadastro. Exemplo com placeholders
   que o operador substitui localmente, fora do repositório:

```bash
sudo -u berga-lab /opt/berga-mtls-lab/.venv/bin/python -m berga_sentinel.backend.registry \
  --database /var/lib/berga-sentinel/lab.sqlite3 --apply register \
  --certificate /CAMINHO_PUBLICO/client-a-issued.pem \
  --client-id UUID_CLIENTE_A --endpoint-id UUID_ENDPOINT_A --agent-id UUID_AGENTE_A
```

Repetir para B com certificado e IDs distintos. CLI não confia em CSR/nome livre,
não emite certificados, não reativa registros desativados e recusa reassociação.
A validade/EKU é conferida no cadastro; a cadeia de confiança é responsabilidade
do mTLS NGINX e da revisão administrativa. Allowlist 2A permanece intacta.
O caminho de certificado público precisa ser legível por berga-lab (por exemplo,
uma cópia pública 0644 em /etc/berga-mtls-lab), não dentro de /root. Nunca ampliar
permissão de diretório privado/CA para contornar falha de leitura.

7. Renderizar `nginx-phase2b.conf.template` com server-ip 192.168.56.101, LAN do
   laboratório e server-name sentinel.lab.test em ARQUIVO NOVO de staging. Revisar
   diff com configuração implantada. Novo location POST tem 4 MiB; GET 2A mantém
   semântica e endpoint. NGINX não encaminha headers externos arbitrários.
8. Após autorização, substituir a configuração existente do MESMO server NGINX e
   instalar `phase2b.service.conf` como drop-in de `berga-mtls-lab.service` em
   `/etc/systemd/system/berga-mtls-lab.service.d/phase2b.conf`.
   Não instalar segundo server com o mesmo bind. Verificar `nginx -t`, depois
   executar reload NGINX PRIMEIRO (a fábrica 2A ignora o header interno adicional),
   confirmar probe 2A e então daemon-reload/restart do serviço existente manualmente.
   Usar janela autorizada para a curta interrupção do restart; não ativar backend
   2B enquanto o gateway ainda não encaminhar o token.
9. Inspecionar `ss -ltnp`, `ss -lxnp` e UFW: backend só UDS, 443 apenas Host-only,
   nenhum 8000/8080. Conferir proprietário/modo do socket, token e banco.
   Rodar primeiro o probe 2A conhecido; não prosseguir se não retornar o mesmo JSON.

## VM Windows e POST fictício (exige autorização de rede)

Não alterar certificado, confiança Schannel ou chave já validados. Atualizar somente
código do pacote em venv/local staging revisado. Usar MESMO usuário CurrentUser
que possui a chave CNG. Manter hostname sentinel.lab.test resolvendo para Ubuntu.

Gerar fixture sem rede/coletores:

```powershell
.\.venv\Scripts\python.exe -m berga_sentinel.mtls_lab.send_fixture generate `
  --agent-id UUID_AGENTE_A --output .\lab-artifacts\fixture-a.json
```

O gerador inclui apenas identidade configurada e campos not_applicable, sem dados
da máquina. Envio desta ferramenta recusa valores de inventário/fontes não fictícias.
Essa checagem é proteção contra acidente, não atestação de conteúdo.

Somente após autorização explícita para conexão:

```powershell
.\.venv\Scripts\python.exe -m berga_sentinel.mtls_lab.send_fixture send --authorized-lab-run `
  --fixture .\lab-artifacts\fixture-a.json --url https://sentinel.lab.test/v1/snapshots `
  --thumbprint THUMBPRINT_SHA1_LOCAL --endpoint-id UUID_ENDPOINT_A
```

Esperado: mensagem de ACK autenticado confirmado. Repetir com O MESMO arquivo:
backend responde 200 em vez de 201, sem outra linha. Inspectar banco no console
Ubuntu apenas para confirmar contagem/estado; não exportar conteúdo/identificadores
para Git. Fazer equivalente com B. O `send(snapshot)` genérico está disponível ao
agente, mas CLI de coleta local continua inalterada e não ativa envio automático.

## Desativação administrativa

Sem endpoint administrativo de rede. Operador executa CLI local com --apply e
confirmação. Exemplo para agente:

```bash
sudo -u berga-lab /opt/berga-mtls-lab/.venv/bin/python -m berga_sentinel.backend.registry \
  --database /var/lib/berga-sentinel/lab.sqlite3 --apply disable --agent-id UUID_AGENTE_A
```

Para certificado, usar `disable --fingerprint SHA256_DE_64_HEXADECIMAIS`.
Efeito imediato nas próximas transações, sem restart ou cache. Não destrói histórico.
Não implementa CRL/OCSP/revogação TLS: NGINX e o probe 2A podem continuar reconhecendo
certificado válido. A desativação é autorização de INGESTÃO; o probe continua apenas
diagnóstico 2A. Não existe reativação automática; recuperação exige revisão administrativa.

## Plano de testes e aprovação

Validação incremental local: etapa de migração/cadastro, 9 testes aprovados; etapa
de API/autenticação, 15 aprovados; transporte + regressões 2A, 40 aprovados.
Suíte final: **213 testes executados, 212 aprovados, 1 ignorado, zero erros/falhas**.
São 27 testes novos 2B. O ignorado é a integração de scan real, mantida desabilitada.
Conexões externas e subprocessos reais ficaram bloqueados durante a suíte;
certificados/UUIDs/bancos eram fictícios e temporários. WinHTTP POST foi simulado,
e a negociação TLS da suíte 2A ocorreu em memória. Python 3.14/FastAPI 0.142.4,
HTTPX 0.28.1 e cryptography 45.0.7; nenhuma dependência nova instalada nesta fase.
Nginx/systemd/POST Schannel real não foram executados e requerem validação nas VMs.

- Regressões 2A, dois clientes TLS, chave exportável recusada e handles liberados.
- Headers externos, TCP mesmo com token correto, headers duplicados/certificado
  malformado, certificado desconhecido/EKU incorreto e agente/certificado desativados.
- A tentando enviar por B: 403 e nenhuma escrita.
- JSON inválido/tamanho excessivo, identidade/digest/endpoint de ACK divergentes.
- Duplicatas e concorrência, conflitos, restart e falhas/rollback de banco.
- Migração repetida, checksum desconhecido, falha DDL/commit preservando TODAS as
  colunas/valores legados; legado nunca ganha confiança por reimportação.
- TLS em memória e APIs WinHTTP simuladas; nenhum teste offline comprova implantação
  real de UDS/token/NGINX ou Schannel POST. Esses são critérios manuais posteriores.

## Reversão

Parar serviço somente com autorização. Restaurar versão 2A do código/configuração,
remover SOMENTE drop-in 2B após revisão e restaurar ExecStart 2A. Validar NGINX e
reiniciar manualmente o mesmo serviço. Não apagar certificados nem alterar firewall.
Migração é aditiva: legado permanece consultável. Não remover tabelas novas por
script de downgrade; preservar cópia consistente do banco migrado antes de restaurar
backup, evitando perda silenciosa de registros 2B. Revalidar probe 2A.

## Automação futura, não implementada

Pode-se futuramente automatizar pacote/manifesto, instalação idempotente, verificação
de permissões, backup/migração com health checks, provisionamento do token interno
e validação de bind/UDS após aprovação. CSR local, emissão, cadastro, renovação e
revogação requerem desenho de enrollment/autorização/PKI próprio. Não automatizados:
confiança de CA, emissão/renovação de certificados, troca de chaves, serviços/firewall
ou envio/coleta periódicos. Não reutilizar certificados/CA do laboratório em produção.

Limitações: token estático do proxy requer rotação coordenada; não há auditoria
administrativa append-only, quotas por cliente, fila/retry, criptografia SQLite,
revogação PKI, backup automático ou proteção contra host/root comprometido.
