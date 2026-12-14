# Guia de instalação do servidor Berga Sentinel

Este guia é para a equipe de TI do cliente que vai hospedar o servidor do
Sentinel. Ele instala, num Ubuntu 24.04, o backend que recebe os dados dos
agentes Windows, o painel web e o login dos operadores.

Os passos repetem a instalação feita e comprovada em 9 de dezembro de 2026 numa
VM Ubuntu 24.04.5: agente Windows real enviando por mTLS com a CA de produção,
login no painel pelo Keycloak e atualização com rollback disponível. O que ainda
não foi comprovado em instalação real está marcado com **(não homologado)**.

## Instalação rápida (um comando)

O assistente `deploy/instalar-servidor.sh` faz os passos 1 a 11 deste guia e o
bloqueio de senha do realm `master` (passo 14). Ele pergunta só o domínio e o
e-mail do administrador do painel; o IP vem da rota padrão. No Ubuntu Server
24.04, na pasta do pacote:

    sha256sum -c SHA256SUMS.txt
    tar -xzf BergaSentinel-Ubuntu-*-amd64.tar.gz
    sudo bash berga-sentinel/deploy/instalar-servidor.sh

A primeira execução instala tudo e para no certificado: ela mostra o comando
que a máquina offline da CA roda para assinar `/root/berga-sentinel-servidor.csr`
com os três nomes. Com `server.pem` e `ca.pem` de volta:

    sudo bash berga-sentinel/deploy/instalar-servidor.sh --certificado server.pem --ca ca.pem

No fim aparecem o endereço do painel, onde está a senha temporária do
administrador (o login é o e-mail; no primeiro acesso ele troca a senha e liga
o app autenticador), o UUID do cliente e a linha de comando pronta do
`BergaSentinel-Agent.msi` para os computadores (`docs/GUIA_INSTALACAO_AGENTE.md`).
O assistente pode ser rodado de novo a qualquer momento: o que já existe fica
como está. Para automatizar, use `--dominio`, `--email`, `--ip` e `--sim` (não
pergunta nada).

Comprovado no CI (`tests/server_install_lab.py`) num Ubuntu 24.04 limpo: as
duas etapas, os seis serviços e os dois timers ativos, recusa de agente sem
certificado, cadastro de um agente pela pasta de pedidos, envio de snapshot por
mTLS, login do administrador pelo e-mail com troca de senha e TOTP, o computador
aparecendo para ele, `/admin` do Keycloak fechado e uma terceira execução sem
mudanças. O resto deste guia descreve os mesmos passos à mão.

## O que vai ser instalado

| Peça | Onde | Exposta na rede? |
|---|---|---|
| NGINX | porta 443 do servidor | sim, três nomes (abaixo) |
| Ingestão dos agentes | socket Unix `/run/berga-ingest/ingestion.sock` | não, só pelo NGINX com mTLS |
| Gateway do painel | `127.0.0.1:8443` | não, só pelo NGINX |
| API interna e worker | socket Unix e processo local | não |
| Keycloak (login OIDC) | `127.0.0.1:8080` | não, só pelo NGINX; `/admin` bloqueado |
| Banco SQLite | `/var/lib/berga/sentinel/state/backend.sqlite3` | não |

O NGINX escolhe o serviço pelo nome (SNI):

- `agentes.SEU-DOMINIO`: só agentes com certificado da CA do Sentinel (mTLS).
- `painel.SEU-DOMINIO`: painel dos operadores.
- `id.SEU-DOMINIO`: login (Keycloak).

## Antes de começar

- Ubuntu Server 24.04 LTS amd64, com `/usr/bin/python3` 3.12. Pelo menos 2 vCPU,
  4 GB de RAM e 20 GB de disco. Recomendado: 4 vCPU, 8 GB de RAM e 40 a 60 GB de
  SSD, o que estimamos atender umas 50 máquinas (estimativa do laboratório, não
  teste de carga). O Keycloak é quem mais usa memória; a VM do laboratório usa
  pouco mais de 3 GB no total. O disco cresce com o número de máquinas, a
  retenção (90 dias por padrão) e os backups locais. Use um servidor só para o
  Sentinel, sempre ligado e, de preferência, com nobreak.
- IP fixo e os três nomes apontando para ele no DNS interno. Os agentes precisam
  alcançar a porta 443; nenhuma outra porta precisa ficar aberta para a rede,
  além do SSH da administração.
- Acesso à internet durante a instalação (pacotes do Ubuntu e Keycloak). Depois
  disso o servidor não precisa de internet, exceto para alertas por e-mail ou
  webhook.
- O pacote `BergaSentinel-Ubuntu-<versão>-amd64.tar.gz` e o `SHA256SUMS.txt`
  entregues pela Berga.
- A CA do mTLS: quem guarda a chave raiz (a Berga ou o seu TI) assina os
  certificados numa máquina offline, como em `docs/MTLS_PRODUCTION_CA.md`. A
  chave raiz nunca vai para o servidor.

Em todos os comandos, troque os valores do bloco abaixo e rode-o antes de cada
etapa, no mesmo terminal:

    DOMINIO=empresa.local            # sufixo dos três nomes
    IP=192.0.2.10                    # IP do servidor onde o NGINX escuta
    AGENTES=agentes.$DOMINIO
    PAINEL=painel.$DOMINIO
    IDP=id.$DOMINIO
    OPERADOR=nome.sobrenome          # primeiro usuário do painel no Keycloak
    ROOT=/var/lib/berga/sentinel
    ST=$ROOT/state

Os comandos administrativos do Sentinel rodam sempre como o usuário `berga`,
pelo `launch.py`, que escolhe a versão instalada atual:

    sudo -u berga /usr/bin/python3 $ROOT/launch.py admin  <comando> ...
    sudo -u berga /usr/bin/python3 $ROOT/launch.py registry <comando> ...

## 1. Pacotes e usuários

    sudo apt-get update
    sudo apt-get install -y openjdk-21-jre-headless python3-venv nginx curl
    sudo useradd --system --home-dir /var/lib/berga --create-home --shell /usr/sbin/nologin berga
    sudo chmod 0700 /var/lib/berga
    sudo useradd --system --home-dir /opt/keycloak --no-create-home --shell /usr/sbin/nologin keycloak
    sudo install -d -m 0700 /etc/berga-sentinel /etc/berga-sentinel/tls

## 2. Sentinel

Confira o pacote e instale como `berga`. O instalador cria um ambiente Python
privado com as dependências travadas por hash e um banco novo.

    sha256sum -c SHA256SUMS.txt
    sudo install -d -o berga -g berga -m 0700 /var/lib/berga/payload
    sudo tar -xzf BergaSentinel-Ubuntu-*-amd64.tar.gz -C /var/lib/berga/payload
    sudo chown -R berga:berga /var/lib/berga/payload
    sudo -u berga /usr/bin/python3 /var/lib/berga/payload/berga-sentinel/install.py install --target $ROOT

A pasta do socket da ingestão pertence ao `berga` e ao grupo do NGINX
(`www-data`), e é recriada a cada boot:

    printf 'd /run/berga-ingest 2750 berga www-data -\n' | sudo tee /etc/tmpfiles.d/berga-ingest.conf
    sudo systemd-tmpfiles --create /etc/tmpfiles.d/berga-ingest.conf
    sudo -u berga /usr/bin/python3 $ROOT/launch.py status

## 3. Keycloak

Baixe a versão homologada e confira o hash:

    KC_VERSION=26.8.2
    KC_SHA256=dd124787283918bc597628887168333465ee2a811a389e0003569e52be7e487f
    curl -fsSL -o /tmp/kc.tar.gz https://github.com/keycloak/keycloak/releases/download/$KC_VERSION/keycloak-$KC_VERSION.tar.gz
    echo "$KC_SHA256  /tmp/kc.tar.gz" | sha256sum -c -
    sudo mkdir /opt/keycloak
    sudo tar -xzf /tmp/kc.tar.gz -C /opt/keycloak --strip-components=1
    sudo chown -R root:root /opt/keycloak
    sudo install -d -o keycloak -g keycloak -m 0700 /opt/keycloak/data

Crie a senha do administrador inicial num arquivo só do root, sem que ela
apareça na tela:

    sudo sh -c 'umask 077; pw=$(head -c 24 /dev/urandom | base64 | tr -d "/+=" | head -c 32);
      printf "KC_BOOTSTRAP_ADMIN_USERNAME=bootstrap-admin\nKC_BOOTSTRAP_ADMIN_PASSWORD=%s\nJAVA_OPTS_KC_HEAP=-Xms256m -Xmx768m\n" "$pw" > /etc/berga-sentinel/keycloak.env'

Crie o serviço `/etc/systemd/system/keycloak.service` (troque `IDP` pelo nome
real):

    [Unit]
    Description=Keycloak (OIDC do Berga Sentinel)
    After=network.target

    [Service]
    Type=exec
    User=keycloak
    Group=keycloak
    EnvironmentFile=/etc/berga-sentinel/keycloak.env
    ExecStart=/opt/keycloak/bin/kc.sh start --optimized --http-enabled=true --http-host=127.0.0.1 --http-port=8080 --hostname=https://IDP --proxy-headers=xforwarded --cache=local
    TimeoutStartSec=600
    Restart=on-failure
    NoNewPrivileges=true
    PrivateTmp=true
    ProtectSystem=strict
    ProtectHome=true
    ReadWritePaths=/opt/keycloak/data

    [Install]
    WantedBy=multi-user.target

Depois:

    sudo /opt/keycloak/bin/kc.sh build --db=dev-file --cache=local --health-enabled=true
    sudo systemctl daemon-reload
    sudo systemctl enable --now keycloak

**Banco do Keycloak.** A instalação homologada usa o banco em arquivo
(`dev-file`), que fica em `/opt/keycloak/data` e entra no backup do passo 10.
A documentação do Keycloak recomenda um banco como PostgreSQL em produção. Para
mais de uma dezena de operadores, use `--db=postgres` com as opções `--db-url`,
`--db-username` e `--db-password` **(não homologado)**.

### Realm, cliente do painel e primeiro operador

Rode como root, com o bloco de variáveis carregado. Nenhuma senha aparece na
tela: a senha temporária do operador fica em
`/etc/berga-sentinel/operador-senha-inicial.txt`.

    sudo -E sh -s <<'EOF'
    set -eu; umask 077
    KC=/opt/keycloak/bin/kcadm.sh; CFG=$(mktemp -d)/kcadm.config
    ADM=$(sed -n 's/^KC_BOOTSTRAP_ADMIN_USERNAME=//p' /etc/berga-sentinel/keycloak.env)
    PW=$(sed -n 's/^KC_BOOTSTRAP_ADMIN_PASSWORD=//p' /etc/berga-sentinel/keycloak.env)
    $KC config credentials --config $CFG --server http://127.0.0.1:8080 --realm master \
      --user "$ADM" --password "$PW" >/dev/null
    k() { $KC "$@" --config $CFG; }
    k create realms -s realm=sentinel -s enabled=true -s sslRequired=external -s registrationAllowed=false \
      -s resetPasswordAllowed=false -s bruteForceProtected=true -s 'passwordPolicy=length(12) and notUsername'
    k create clients -r sentinel -s clientId=sentinel-painel -s protocol=openid-connect -s enabled=true \
      -s publicClient=false -s clientAuthenticatorType=client-secret -s standardFlowEnabled=true \
      -s implicitFlowEnabled=false -s directAccessGrantsEnabled=false -s serviceAccountsEnabled=false \
      -s "redirectUris=[\"https://$PAINEL/auth/callback\"]" -s 'webOrigins=[]' \
      -s 'attributes={"pkce.code.challenge.method":"S256","id.token.signed.response.alg":"RS256","post.logout.redirect.uris":"-"}'
    CID=$(k get clients -r sentinel -q clientId=sentinel-painel --fields id --format csv --noquotes)
    install -d -o berga -g berga -m 0700 $ST
    k get clients/$CID/client-secret -r sentinel --fields value --format csv --noquotes > $ST/oidc-client.private
    chown berga:berga $ST/oidc-client.private; chmod 0600 $ST/oidc-client.private
    k create users -r sentinel -s username=$OPERADOR -s enabled=true -s emailVerified=true \
      -s 'requiredActions=["UPDATE_PASSWORD","CONFIGURE_TOTP"]'
    UID_OP=$(k get users -r sentinel -q username=$OPERADOR -q exact=true --fields id --format csv --noquotes)
    TEMP=$(head -c 18 /dev/urandom | base64 | tr -d '/+=' | head -c 20)
    k set-password -r sentinel --userid $UID_OP --new-password "$TEMP" --temporary
    printf 'Usuário: %s\nSenha temporária: %s\n' "$OPERADOR" "$TEMP" > /etc/berga-sentinel/operador-senha-inicial.txt
    printf '%s\n' "$UID_OP" > /etc/berga-sentinel/operador-subject.txt
    rm -rf "$(dirname $CFG)"
    echo "REALM OK"
    EOF

Esse bloco é para a primeira instalação: rodado de novo, ele para no
`create realms`, porque o realm já existe.

No primeiro login o operador troca a senha e configura um app autenticador
(TOTP). Entregue a senha temporária pessoalmente e apague o arquivo depois.

## 4. Certificado do servidor

A chave do servidor nasce no servidor e nunca sai dele. Gere o pedido:

    sudo openssl req -new -newkey rsa:3072 -nodes -keyout /etc/berga-sentinel/tls/server.key.pem \
      -out /root/server.csr -subj "/CN=$AGENTES"
    sudo chmod 0600 /etc/berga-sentinel/tls/server.key.pem

Leve só `server.csr` para a máquina offline da CA e assine os três nomes:

    python -m berga_sentinel.backend.production_ca sign-server --ca-dir E:\sentinel-mtls-ca `
      --csr server.csr --server-name agentes.SEU-DOMINIO --server-name painel.SEU-DOMINIO `
      --server-name id.SEU-DOMINIO --output server.pem

Traga de volta `server.pem` e `ca.pem` (públicos) para uma pasta do servidor, por
exemplo `~/saida`, e instale:

    openssl verify -CAfile ~/saida/ca.pem ~/saida/server.pem
    [ "$(openssl x509 -in ~/saida/server.pem -noout -pubkey | sha256sum)" = \
      "$(sudo openssl pkey -in /etc/berga-sentinel/tls/server.key.pem -pubout | sha256sum)" ] && echo "chave confere"
    sudo install -o root -g root -m 0644 ~/saida/ca.pem /etc/berga-sentinel/tls/ca.pem
    sudo install -o root -g root -m 0644 ~/saida/server.pem /etc/berga-sentinel/tls/server.pem
    sudo install -o berga -g berga -m 0644 ~/saida/server.pem $ST/gateway.pem
    sudo install -o berga -g berga -m 0600 /etc/berga-sentinel/tls/server.key.pem $ST/gateway.key.pem
    sudo install -o berga -g berga -m 0644 ~/saida/ca.pem $ST/oidc-ca.pem

Confira o fingerprint de `ca.pem` com o que foi anotado na criação da raiz:
`openssl x509 -in /etc/berga-sentinel/tls/ca.pem -noout -fingerprint -sha256`.

Os navegadores dos operadores e o próprio servidor confiam no painel e no login
porque confiam nessa CA. Instale `ca.pem` como autoridade raiz confiável nos
computadores e celulares dos operadores.

## 5. Segredos e configuração

Quatro segredos aleatórios, só do `berga`:

    for f in operator-gateway session-key cursor-key ingestion-proxy; do
      [ -f $ST/$f.private ] || { od -An -tx1 -N32 /dev/urandom | tr -d ' \n' | sudo -u berga sh -c "umask 077; cat > $ST/$f.private; echo >> $ST/$f.private"; }
    done
    sudo sh -c "umask 077; printf 'proxy_set_header X-Berga-Proxy-Token \"%s\";\n' \"\$(tr -d '\n' < $ST/ingestion-proxy.private)\" > /etc/berga-sentinel/proxy-identity.conf"

`$ST/gateway.json` (dono `berga`, 0600):

    {
      "environment": "production",
      "issuer": "https://IDP/realms/sentinel",
      "client_id": "sentinel-painel",
      "redirect_uri": "https://PAINEL/auth/callback",
      "database": "/var/lib/berga/sentinel/state/backend.sqlite3",
      "api_socket": "/var/lib/berga/sentinel/run/dashboard.sock",
      "client_secret_file": "/var/lib/berga/sentinel/state/oidc-client.private",
      "gateway_secret_file": "/var/lib/berga/sentinel/state/operator-gateway.private",
      "session_key_file": "/var/lib/berga/sentinel/state/session-key.private",
      "cursor_key_file": "/var/lib/berga/sentinel/state/cursor-key.private",
      "tls_certificate_file": "/var/lib/berga/sentinel/state/gateway.pem",
      "tls_key_file": "/var/lib/berga/sentinel/state/gateway.key.pem",
      "oidc_ca_file": "/var/lib/berga/sentinel/state/oidc-ca.pem",
      "session_seconds": 43200,
      "idle_seconds": 600,
      "flow_seconds": 300,
      "jwks_cache_seconds": 300,
      "jwks_refresh_seconds": 15,
      "request_timeout_seconds": 5,
      "max_response_bytes": 262144,
      "agent_interval_seconds": 900
    }

`$ST/ingestion.json` (dono `berga`, 0600):

    {"database": "/var/lib/berga/sentinel/state/backend.sqlite3", "api_socket": "/run/berga-ingest/ingestion.sock",
     "proxy_secret_file": "/var/lib/berga/sentinel/state/ingestion-proxy.private", "socket_group": "www-data"}

    sudo chown berga:berga $ST/gateway.json $ST/ingestion.json
    sudo chmod 0600 $ST/gateway.json $ST/ingestion.json

O gateway busca o Keycloak pelo nome público, através do NGINX local. Se o DNS
do servidor não resolver os nomes, adicione-os ao `/etc/hosts`:

    echo "$IP $AGENTES $PAINEL $IDP" | sudo tee -a /etc/hosts

## 6. NGINX

    sudo sed -e "s/__SERVER_IP__/$IP/g" -e "s/__AGENT_NAME__/$AGENTES/g" \
      -e "s/__PANEL_NAME__/$PAINEL/g" -e "s/__IDP_NAME__/$IDP/g" \
      $ROOT/releases/$(python3 -c "import json;print(json.load(open('$ROOT/current.json'))['release'])")/deploy/nginx-sentinel.conf.template \
      | sudo tee /etc/nginx/conf.d/berga-sentinel.conf >/dev/null
    sudo rm -f /etc/nginx/sites-enabled/default
    sudo nginx -t && sudo systemctl reload nginx

Se o modelo não estiver na release instalada, use o `deploy/nginx-sentinel.conf.template`
entregue junto com o pacote. O NGINX não grava log de acesso (nada de inventário
ou certificado em log) e só aceita na porta dos agentes certificados assinados
diretamente pela CA do Sentinel. Na porta dos agentes há duas rotas: os
snapshots (`/v1/snapshots`) e as varreduras do auditor de rede
(`/v1/network-scans`, limite de 1 MiB), as duas com o mesmo certificado.

No nome do IdP o NGINX publica só o realm `sentinel` e os arquivos estáticos da
tela de login (`/resources/`). O realm `master` (administradores do Keycloak),
o console `/admin` e qualquer outro caminho respondem 404 de fora; a
administração do Keycloak é feita no próprio servidor, pelo `kcadm.sh` em
`http://127.0.0.1:8080`, como nos passos acima. Se o seu realm tiver outro nome,
troque `/realms/sentinel/` no modelo. Nenhum dos três nomes mostra a versão do
NGINX (`server_tokens off`).

## 7. Serviços do Sentinel

    cd /tmp
    R=$(python3 -c "import json;print(json.load(open('$ROOT/current.json'))['release'])")
    sudo -u berga $ROOT/releases/$R/venv/bin/python -B -m berga_sentinel.backend.gateway_runtime --config $ST/gateway.json prepare
    sudo -u berga $ROOT/releases/$R/venv/bin/python -B -m berga_sentinel.backend.ingestion_runtime --config $ST/ingestion.json --check-config
    sudo python3 $ROOT/releases/$R/configure-server-services.py --root $ROOT --apply --enable
    sudo install -d -m 0755 /etc/systemd/system/berga-sentinel-ingestion.service.d
    printf '[Service]\nReadWritePaths=/run/berga-ingest\n' | sudo tee /etc/systemd/system/berga-sentinel-ingestion.service.d/socket.conf
    sudo systemctl daemon-reload
    sudo systemctl restart berga-sentinel-internal-api berga-sentinel-ingestion berga-sentinel-worker
    sleep 3; sudo systemctl restart berga-sentinel-gateway
    systemctl --no-pager status berga-sentinel-internal-api berga-sentinel-ingestion berga-sentinel-worker berga-sentinel-gateway keycloak nginx | grep -E "●|Active:"
    ls -l /run/berga-ingest

Os seis serviços devem aparecer `active (running)` e o socket
`ingestion.sock` com grupo `www-data`.

## 8. Operador do painel

Ligue o usuário do Keycloak a um operador do Sentinel e dê a ele acesso aos
dados de um cliente (`CLIENTE` é o UUID do cliente usado no cadastro dos
agentes):

    OP=$(python3 -c 'import uuid;print(uuid.uuid4())'); echo $OP | sudo tee /etc/berga-sentinel/operador-id.txt
    printf 'APPLY OPERATOR\n' | sudo -u berga /usr/bin/python3 $ROOT/launch.py admin register-operator \
      --operator-id $OP --issuer https://$IDP/realms/sentinel \
      --subject "$(sudo cat /etc/berga-sentinel/operador-subject.txt)" --apply
    sudo -u berga /usr/bin/python3 $ROOT/launch.py admin grant-read --operator-id $OP --client-id CLIENTE \
      --permissions analyses:read endpoints:read inventory:read --apply
    sudo -u berga /usr/bin/python3 $ROOT/launch.py admin list-operators

Use em `--permissions` só o que o operador precisa; as opções são
`endpoints:read`, `inventory:read`, `analyses:read` e `worker:read`. Para mais operadores, crie o usuário no Keycloak (pelo
`kcadm.sh` no próprio servidor, porque `/admin` não é publicado) e repita.

## 9. Cadastrar os agentes

Para cada computador:

1. No Windows do endpoint, gere a chave CNG não exportável e o pedido de
   certificado. O modelo é `lab/mtls/Create-ClientRequest.ps1`; o nome que vai no
   pedido é ignorado na assinatura.
2. Monte o manifesto com o UUID do cliente, um UUID novo para o endpoint e o
   `agent_id` do agente (arquivo `state/agent-id.txt` da instalação do agente):

        [{"client_id": "UUID", "endpoint_id": "UUID", "agent_id": "UUID", "csr_file": "endpoint-01.csr"}]

3. Na máquina offline da CA:

        python -m berga_sentinel.backend.production_ca sign-agents --ca-dir E:\sentinel-mtls-ca `
          --manifest manifest.json --output assinados --days 365

4. No servidor, registre cada certificado público:

        printf 'APPLY REGISTRY\n' | sudo -u berga /usr/bin/python3 $ROOT/launch.py registry --apply register \
          --certificate /caminho/assinados/AGENT_ID.pem --client-id CLIENTE --endpoint-id ENDPOINT --agent-id AGENT_ID

5. No endpoint, ligue o certificado à chave (`certreq -user -accept AGENT_ID.pem`),
   instale `ca.pem` como raiz confiável e configure o agente com a URL
   `https://agentes.SEU-DOMINIO/v1/snapshots`, os UUIDs e o `thumbprint` de
   `enrollment.json` (modelo em `deploy/agent.json.example` e instalação em
   `docs/INSTALLATION_OPERATIONS.md`).

## 10. Conferência final

- Sem certificado de agente, a porta dos agentes recusa:
  `curl -sk https://$AGENTES/v1/snapshots -o /dev/null -w '%{http_code}\n'` deve
  falhar no handshake ou devolver 400.
- No endpoint, uma coleta manual chega ao servidor e aparece no painel em até
  um minuto.
- `https://PAINEL` abre o login do Keycloak; depois do login com TOTP o painel
  mostra o endpoint.
- `https://IDP/admin/` devolve 404.

## 11. Backup e manutenção

Ative os dois timers. Eles usam o `launch.py`, então continuam valendo depois
de atualização ou rollback.

    D=$ROOT/releases/$(python3 -c "import json;print(json.load(open('$ROOT/current.json'))['release'])")/deploy
    for u in maintenance backup; do
      sudo install -m 0644 $D/$u.service.example /etc/systemd/system/berga-sentinel-$u.service
      sudo install -m 0644 $D/$u.timer.example /etc/systemd/system/berga-sentinel-$u.timer
    done

A manutenção (expurgo pelo prazo de retenção e alertas) lê
`$ST/maintenance.json`. Parta de `deploy/maintenance.json.example`, deixe só os
canais que vai usar, e grave as senhas do SMTP e do webhook em arquivos do
`berga` com permissão 0600 (veja `docs/INSTALLATION_OPERATIONS.md`, seção
"Retenção de dados e alertas"). Teste antes de ligar:

    sudo -u berga /usr/bin/python3 $ROOT/launch.py admin maintenance --config $ST/maintenance.json
    sudo systemctl daemon-reload
    sudo systemctl enable --now berga-sentinel-maintenance.timer berga-sentinel-backup.timer
    sudo systemctl start berga-sentinel-backup.service && ls -l $ROOT/backups

O backup diário fica em `$ROOT/backups` (0700, arquivos 0600) por 30 dias. Ele
contém inventário e identidades: copie-o para fora do servidor **cifrado** (por
exemplo `gpg --symmetric` ou um destino com cifragem própria) e apague as cópias
externas no mesmo prazo. Guarde também `/etc/berga-sentinel` e
`/opt/keycloak/data` (com o Keycloak parado) **(não homologado: cópia externa e
restauração do Keycloak)**.

Restaurar o banco: pare os serviços do Sentinel, renomeie o banco atual e
siga a seção "Backup, verificação e restauração do banco" de
`docs/INSTALLATION_OPERATIONS.md`.

## 12. Atualização e rollback

    sudo systemctl stop berga-sentinel-gateway berga-sentinel-ingestion berga-sentinel-internal-api berga-sentinel-worker
    sudo systemctl start berga-sentinel-backup.service
    sha256sum -c SHA256SUMS.txt
    sudo rm -rf /var/lib/berga/payload/berga-sentinel
    sudo tar -xzf BergaSentinel-Ubuntu-*-amd64.tar.gz -C /var/lib/berga/payload && sudo chown -R berga:berga /var/lib/berga/payload
    sudo -u berga /usr/bin/python3 /var/lib/berga/payload/berga-sentinel/install.py update --target $ROOT
    sudo systemctl start berga-sentinel-internal-api berga-sentinel-ingestion berga-sentinel-worker
    sleep 3; sudo systemctl start berga-sentinel-gateway

A versão anterior fica guardada. Se algo der errado, pare os serviços e volte:

    sudo -u berga /usr/bin/python3 /var/lib/berga/payload/berga-sentinel/install.py rollback --target $ROOT

O rollback não desfaz mudanças de banco. Se as notas da versão disserem que o
banco mudou, restaure o backup feito antes da atualização.

Ao atualizar de uma versão sem a aba Rede, o `install.py update` cria a tabela
de varreduras de rede (só acrescenta; nada existente muda) e o NGINX precisa
ganhar a rota nova: gere de novo `/etc/nginx/conf.d/berga-sentinel.conf` como na
seção 6 e rode `sudo nginx -t && sudo systemctl reload nginx`. Sem isso o envio
do auditor recebe 404 e o resto continua funcionando.
Ao atualizar de uma versão sem o histórico de dispositivos da rede, o
`install.py update` cria as tabelas `network_assets` e `network_events` (só
acrescenta) e reconstrói o histórico a partir das varreduras já guardadas; a
rota do NGINX não muda. A primeira varredura guardada é a linha de base e não
gera eventos de "aparelho novo".
O script `deploy/atualizar-para-rede.sh` faz essa atualização inteira (backup
do banco e do NGINX, `install.py update`, rota nova copiada do bloco de
`/v1/snapshots`, `nginx -t` com volta automática) e desfaz com `--desfazer`.
Sem Windows para gerar o pacote, `python packaging/build-ubuntu-kit.py --out
PASTA` gera só o pacote do Ubuntu e o `SHA256SUMS.txt`.

## 13. Desativar um computador e apagar os dados dele

Quando um computador deixa de ser monitorado, ou o cliente pede a eliminação:

1. Desative o agente. O backend recusa a credencial na hora:

        printf 'APPLY REGISTRY\n' | sudo -u berga /usr/bin/python3 $ROOT/launch.py registry --apply disable --agent-id AGENT_ID

2. Veja o que vai ser apagado (não muda nada):

        sudo -u berga /usr/bin/python3 $ROOT/launch.py admin erase-endpoint --client-id CLIENTE --endpoint-id ENDPOINT

3. Apague, repetindo o UUID do endpoint como confirmação:

        sudo -u berga /usr/bin/python3 $ROOT/launch.py admin erase-endpoint --client-id CLIENTE \
          --endpoint-id ENDPOINT --apply --confirm ENDPOINT

Saem todos os snapshots do endpoint, inclusive o mais recente, as projeções, as
análises, as tarefas do worker, os fingerprints dos certificados e o cadastro do
agente. O SQLite sobrescreve as páginas apagadas e reconstrói o arquivo, sem
restos dos dados. Se a saída trouxer `"compacted": false`, o banco estava ocupado:
os dados já saíram, mas rode `launch.py admin compact` mais tarde para compactar. Fim de
contrato: use `--all-endpoints` no lugar de `--endpoint-id` e confirme com o UUID
do cliente; todos os agentes do cliente precisam estar desativados antes. Depois
revogue os operadores desse cliente com `admin revoke-read`.

Cada eliminação grava duas linhas em `$ST/admin-audit.jsonl` (início e fim), com
data, usuário do sistema, UUIDs e quantidade de linhas apagadas, sem nenhum dado
de inventário. Guarde esse arquivo: ele comprova a eliminação. Os backups
anteriores ainda têm os dados e somem pela rotação de 30 dias (passo 11),
inclusive as cópias externas.

## 14. Endurecimento do servidor

Faça estes passos depois que o painel e os agentes estiverem funcionando.

**SSH só com chave.** Antes, confirme numa segunda janela que você entra com a
sua chave SSH (`ssh -i SUA_CHAVE usuario@servidor`). Sem isso você fica de fora.

    printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin no\nMaxAuthTries 3\n' \
      | sudo tee /etc/ssh/sshd_config.d/90-berga.conf
    sudo sshd -t && sudo systemctl reload ssh
    sudo sshd -T | grep -E '^(passwordauthentication|permitrootlogin|maxauthtries) '

A última linha deve mostrar `passwordauthentication no`, `permitrootlogin no` e
`maxauthtries 3`.

**Bloqueio de senha no realm `master`.** O realm dos operadores já nasce com
proteção contra força bruta; o `master` (o administrador do Keycloak) não. Mesmo
fechado pelo NGINX, ligue a proteção nele também:

    sudo -E sh -s <<'EOF'
    set -eu; umask 077
    KC=/opt/keycloak/bin/kcadm.sh; CFG=$(mktemp -d)/kcadm.config
    ADM=$(sed -n 's/^KC_BOOTSTRAP_ADMIN_USERNAME=//p' /etc/berga-sentinel/keycloak.env)
    PW=$(sed -n 's/^KC_BOOTSTRAP_ADMIN_PASSWORD=//p' /etc/berga-sentinel/keycloak.env)
    $KC config credentials --config $CFG --server http://127.0.0.1:8080 --realm master \
      --user "$ADM" --password "$PW" >/dev/null
    $KC update realms/master --config $CFG -s bruteForceProtected=true -s failureFactor=5 \
      -s permanentLockout=false -s waitIncrementSeconds=60 -s maxFailureWaitSeconds=900
    rm -rf "$(dirname $CFG)"
    EOF

**Senha inicial do operador.** Depois de entregar a senha temporária, apague o
arquivo: `sudo rm -f /etc/berga-sentinel/operador-senha-inicial.txt`.

**Servidor sem desktop.** Instale o Ubuntu Server, sem interface gráfica. Num
Ubuntu com desktop, desligue o que o Sentinel não usa:
`sudo systemctl disable --now avahi-daemon cups cups-browsed` **(não homologado)**.

## Queda de energia e reinício

O instalador deixa todos os serviços habilitados no boot: Keycloak, NGINX, os
quatro serviços do Sentinel e os timers de backup e manutenção. Depois de uma
queda de energia o servidor volta sozinho, sem ninguém logar. O laboratório
`tests/server_install_lab.py` confere `systemctl is-enabled` de cada um e
para tudo e sobe de novo pelos alvos de boot (`multi-user.target` e
`timers.target`).

Se o servidor for uma máquina virtual, ligue também a inicialização automática
da VM no hipervisor (Hyper-V: "Ação de início automático: sempre iniciar";
VMware ESXi: "Autostart"; Proxmox: "Start at boot"; VirtualBox num Windows:
uma tarefa agendada no logon com `VBoxManage startvm <nome> --type headless`).
Sem isso a VM fica desligada até alguém ligá-la, e os agentes guardam as
coletas na fila local até o servidor voltar.

Os agentes enviam tudo o que acumularam assim que o servidor responde, uma
coleta por segundo. A fila guarda até 32 coletas (umas 8 horas com a tarefa a
cada 15 minutos); numa queda mais longa, as coletas desse intervalo não são
feitas até a fila esvaziar.

## Problemas comuns

| Sintoma | Causa provável |
|---|---|
| Agente recebe 502 | serviço de ingestão parado ou socket sem o grupo `www-data` (passo 2 e drop-in do passo 7) |
| Agente recebe 403 | agente desativado, fingerprint não registrado ou `client_id`/`endpoint_id` diferentes do cadastro |
| Handshake falha no agente | `ca.pem` não instalada como raiz no endpoint, ou certificado do agente vencido |
| Login volta com erro | relógio do servidor fora de hora, nome do IdP sem resolver no servidor (`/etc/hosts`) ou `redirect_uri` diferente no Keycloak |
| Painel vazio depois do login | faltou `grant-read` para o cliente do operador |
| Keycloak demora a subir | normal na primeira vez (até alguns minutos); veja `journalctl -u keycloak` |

## O que este guia ainda não cobre

- Banco PostgreSQL para o Keycloak, alta disponibilidade e mais de um servidor.
- Certificado do painel emitido pela CA corporativa do cliente em vez da CA do
  Sentinel.
- Firewall do host: recomendamos liberar só 443 e o SSH da administração
  (`ufw allow 443/tcp`, `ufw allow from REDE_ADMIN to any port 22`) **(não
  homologado)**.
