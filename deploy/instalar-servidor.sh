#!/bin/bash
# Berga Sentinel: instalação do servidor com um comando (Ubuntu Server 24.04).
#
# Na pasta onde o pacote foi extraído:
#   sudo bash berga-sentinel/deploy/instalar-servidor.sh
#
# O assistente pergunta só o domínio e o e-mail do administrador e faz o resto:
# pacotes, Sentinel, Keycloak (realm, cliente do painel e primeiro operador),
# segredos, NGINX com mTLS, serviços, operador do painel, backup diário e
# manutenção. Pode ser rodado de novo a qualquer momento: o que já está pronto
# fica como está.
#
# O certificado do servidor é assinado pela CA do Sentinel, cuja chave fica
# offline. Na primeira vez o assistente gera o pedido (CSR), mostra o comando
# de assinatura e para. Depois de assinar, rode de novo com:
#   sudo bash berga-sentinel/deploy/instalar-servidor.sh --certificado server.pem --ca ca.pem
#
# Opções (sem elas, o assistente pergunta):
#   --dominio empresa.local   sufixo dos nomes agentes./painel./id.
#   --email admin@empresa.com primeiro administrador do painel (login no Keycloak)
#   --ip 192.0.2.10           IP onde o NGINX escuta (padrão: IP da rota padrão)
#   --certificado ARQ --ca ARQ  certificado do servidor e CA pública (segunda etapa)
#   --sim                     não perguntar nada (usa as opções e o que já foi salvo)
set -euo pipefail
umask 022

ROOT=/var/lib/berga/sentinel
ST=$ROOT/state
ETC=/etc/berga-sentinel
TLS=$ETC/tls
SAVED=$ETC/instalacao.conf
KIT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
KC_VERSION=26.8.2
KC_SHA256=dd124787283918bc597628887168333465ee2a811a389e0003569e52be7e487f
DOMINIO= EMAIL= IP= CERT= CA= SIM=0

say() { printf '\n== %s\n' "$*"; }
fail() { printf '\nERRO: %s\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --dominio) DOMINIO=${2:-}; shift 2 ;;
    --email) EMAIL=${2:-}; shift 2 ;;
    --ip) IP=${2:-}; shift 2 ;;
    --certificado) CERT=${2:-}; shift 2 ;;
    --ca) CA=${2:-}; shift 2 ;;
    --sim) SIM=1; shift ;;
    -h|--help) sed -n '2,25p' "$0"; exit 0 ;;
    *) fail "opção desconhecida: $1 (veja --help)" ;;
  esac
done

[ "$(id -u)" = 0 ] || fail "rode com sudo."
[ -f "$KIT/install.py" ] && [ -f "$KIT/manifest.json" ] || fail "rode o script de dentro do pacote extraído (pasta berga-sentinel)."
. /etc/os-release
[ "${ID:-}" = ubuntu ] && [ "${VERSION_ID:-}" = 24.04 ] || echo "Aviso: homologado só no Ubuntu Server 24.04 (este é ${PRETTY_NAME:-desconhecido})."
/usr/bin/python3 -c 'import sys; sys.exit(sys.version_info[:2] != (3, 12))' || fail "o pacote precisa do /usr/bin/python3 3.12 do Ubuntu 24.04."

# Respostas de uma execução anterior valem como padrão.
if [ -f "$SAVED" ]; then
  OLD_DOMINIO=$(sed -n 's/^DOMINIO=//p' "$SAVED"); OLD_EMAIL=$(sed -n 's/^EMAIL=//p' "$SAVED"); OLD_IP=$(sed -n 's/^IP=//p' "$SAVED")
  DOMINIO=${DOMINIO:-$OLD_DOMINIO}; EMAIL=${EMAIL:-$OLD_EMAIL}; IP=${IP:-$OLD_IP}
  [ "$DOMINIO" = "$OLD_DOMINIO" ] || fail "o domínio já instalado é $OLD_DOMINIO; trocar de domínio não é suportado pelo assistente."
fi
DETECTED=$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n1 || true)
ask() {  # ask VAR "pergunta" padrão
  local value=${!1}
  if [ "$SIM" = 0 ] && [ -z "$value" ]; then read -r -p "$2 [${3}]: " value; fi
  value=${value:-$3}; printf -v "$1" '%s' "$value"
}
ask DOMINIO "Domínio do servidor (os nomes serão agentes., painel. e id. + domínio)" ""
ask EMAIL "E-mail do administrador do painel" ""
ask IP "IP do servidor onde o painel e os agentes vão conectar" "$DETECTED"
DOMINIO=${DOMINIO,,}; EMAIL=${EMAIL,,}
[[ $DOMINIO =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$ ]] || fail "domínio inválido: '$DOMINIO' (exemplo: empresa.local)."
[[ $EMAIL =~ ^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$ ]] || fail "e-mail inválido: '$EMAIL'."
[[ $IP =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || fail "IP inválido: '$IP'."
AGENTES=agentes.$DOMINIO PAINEL=painel.$DOMINIO IDP=id.$DOMINIO

install -d -m 0700 $ETC $TLS
printf 'DOMINIO=%s\nEMAIL=%s\nIP=%s\n' "$DOMINIO" "$EMAIL" "$IP" > "$SAVED"
chmod 0600 "$SAVED"
echo "Servidor: $AGENTES (agentes), $PAINEL (painel), $IDP (login) em $IP; administrador $EMAIL"

say "1/9 Pacotes do Ubuntu e usuários"
NEED=
for p in openjdk-21-jre-headless python3-venv nginx curl openssl; do dpkg -s "$p" >/dev/null 2>&1 || NEED="$NEED $p"; done
if [ -n "$NEED" ]; then
  apt-get update -q
  DEBIAN_FRONTEND=noninteractive apt-get install -y -q $NEED
fi
id berga >/dev/null 2>&1 || useradd --system --home-dir /var/lib/berga --create-home --shell /usr/sbin/nologin berga
chmod 0700 /var/lib/berga
id keycloak >/dev/null 2>&1 || useradd --system --home-dir /opt/keycloak --no-create-home --shell /usr/sbin/nologin keycloak

say "2/9 Sentinel"
if [ -f $ROOT/current.json ]; then
  echo "Já instalado ($(python3 -c "import json;print(json.load(open('$ROOT/current.json'))['release'])")); para atualizar use install.py update (guia, seção 12)."
else
  install -d -o berga -g berga -m 0700 /var/lib/berga/payload
  rm -rf /var/lib/berga/payload/berga-sentinel
  cp -a "$KIT" /var/lib/berga/payload/berga-sentinel
  chown -R berga:berga /var/lib/berga/payload
  (cd /tmp && sudo -u berga /usr/bin/python3 /var/lib/berga/payload/berga-sentinel/install.py install --target $ROOT)
fi
REL=$ROOT/releases/$(python3 -c "import json;print(json.load(open('$ROOT/current.json'))['release'])")
printf 'd /run/berga-ingest 2750 berga www-data -\n' > /etc/tmpfiles.d/berga-ingest.conf
systemd-tmpfiles --create /etc/tmpfiles.d/berga-ingest.conf

say "3/9 Keycloak $KC_VERSION"
if [ ! -x /opt/keycloak/bin/kc.sh ]; then
  TMP=$(mktemp -d)
  curl -fsSL -o "$TMP/kc.tar.gz" "https://github.com/keycloak/keycloak/releases/download/$KC_VERSION/keycloak-$KC_VERSION.tar.gz"
  echo "$KC_SHA256  $TMP/kc.tar.gz" | sha256sum -c - >/dev/null || fail "hash do Keycloak não confere."
  install -d -o root -g root -m 0755 /opt/keycloak
  tar -xzf "$TMP/kc.tar.gz" -C /opt/keycloak --strip-components=1
  chown -R root:root /opt/keycloak
  rm -rf "$TMP"
fi
install -d -o keycloak -g keycloak -m 0700 /opt/keycloak/data
if [ ! -f $ETC/keycloak.env ]; then
  (umask 077; pw=$(head -c 48 /dev/urandom | base64 | tr -d '/+=\n' | head -c 32)
   printf 'KC_BOOTSTRAP_ADMIN_USERNAME=bootstrap-admin\nKC_BOOTSTRAP_ADMIN_PASSWORD=%s\nJAVA_OPTS_KC_HEAP=-Xms256m -Xmx768m\n' "$pw" > $ETC/keycloak.env)
fi
UNIT=$(cat <<EOF
[Unit]
Description=Keycloak (OIDC do Berga Sentinel)
After=network.target

[Service]
Type=exec
User=keycloak
Group=keycloak
EnvironmentFile=$ETC/keycloak.env
ExecStart=/opt/keycloak/bin/kc.sh start --optimized --http-enabled=true --http-host=127.0.0.1 --http-port=8080 --hostname=https://$IDP --proxy-headers=xforwarded --cache=local
TimeoutStartSec=600
Restart=on-failure
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/opt/keycloak/data

[Install]
WantedBy=multi-user.target
EOF
)
KC_CHANGED=0
if [ ! -f /etc/systemd/system/keycloak.service ] || [ "$(cat /etc/systemd/system/keycloak.service)" != "$UNIT" ]; then
  printf '%s\n' "$UNIT" > /etc/systemd/system/keycloak.service
  systemctl daemon-reload; KC_CHANGED=1
fi
if [ ! -f /opt/keycloak/data/.berga-build-$KC_VERSION ]; then
  echo "Preparando o Keycloak (leva um ou dois minutos na primeira vez)..."
  /opt/keycloak/bin/kc.sh build --db=dev-file --cache=local --health-enabled=true >/dev/null
  touch /opt/keycloak/data/.berga-build-$KC_VERSION
fi
systemctl enable --now keycloak >/dev/null 2>&1
[ "$KC_CHANGED" = 0 ] || systemctl restart keycloak
echo -n "Esperando o Keycloak ficar pronto"
for i in $(seq 1 120); do
  curl -fs -o /dev/null http://127.0.0.1:9000/health/ready && break
  [ "$i" = 120 ] && { echo; journalctl -u keycloak --no-pager -n 30; fail "o Keycloak não ficou pronto em 10 minutos."; }
  echo -n .; sleep 5
done
echo " ok"

# Realm, cliente do painel e primeiro administrador. Nenhuma senha aparece na tela.
(
  set -eu; umask 077
  KC=/opt/keycloak/bin/kcadm.sh; D=$(mktemp -d); CFG=$D/kcadm.config
  trap 'rm -rf "$D"' EXIT
  ADM=$(sed -n 's/^KC_BOOTSTRAP_ADMIN_USERNAME=//p' $ETC/keycloak.env)
  PW=$(sed -n 's/^KC_BOOTSTRAP_ADMIN_PASSWORD=//p' $ETC/keycloak.env)
  $KC config credentials --config $CFG --server http://127.0.0.1:8080 --realm master --user "$ADM" --password "$PW" >/dev/null
  k() { $KC "$@" --config $CFG; }
  if ! k get realms/sentinel --fields realm >/dev/null 2>&1; then
    k create realms -s realm=sentinel -s enabled=true -s sslRequired=external -s registrationAllowed=false \
      -s resetPasswordAllowed=false -s bruteForceProtected=true -s 'passwordPolicy=length(12) and notUsername'
    echo "Realm sentinel criado."
  fi
  k update realms/master -s bruteForceProtected=true -s failureFactor=5 -s permanentLockout=false \
    -s waitIncrementSeconds=60 -s maxFailureWaitSeconds=900
  CID=$(k get clients -r sentinel -q clientId=sentinel-painel --fields id --format csv --noquotes)
  if [ -z "$CID" ]; then
    k create clients -r sentinel -s clientId=sentinel-painel -s protocol=openid-connect -s enabled=true \
      -s publicClient=false -s clientAuthenticatorType=client-secret -s standardFlowEnabled=true \
      -s implicitFlowEnabled=false -s directAccessGrantsEnabled=false -s serviceAccountsEnabled=false \
      -s "redirectUris=[\"https://$PAINEL/auth/callback\"]" -s 'webOrigins=[]' \
      -s 'attributes={"pkce.code.challenge.method":"S256","id.token.signed.response.alg":"RS256","post.logout.redirect.uris":"-"}'
    CID=$(k get clients -r sentinel -q clientId=sentinel-painel --fields id --format csv --noquotes)
    echo "Cliente do painel criado."
  fi
  install -d -o berga -g berga -m 0700 $ST
  if [ ! -s $ST/oidc-client.private ]; then
    k get clients/$CID/client-secret -r sentinel --fields value --format csv --noquotes > $ST/oidc-client.private
    chown berga:berga $ST/oidc-client.private; chmod 0600 $ST/oidc-client.private
  fi
  UID_OP=$(k get users -r sentinel -q username="$EMAIL" -q exact=true --fields id --format csv --noquotes)
  if [ -z "$UID_OP" ]; then
    k create users -r sentinel -s username="$EMAIL" -s email="$EMAIL" -s firstName=Administrador -s lastName=Sentinel -s enabled=true -s emailVerified=true \
      -s 'requiredActions=["UPDATE_PASSWORD","CONFIGURE_TOTP"]'
    UID_OP=$(k get users -r sentinel -q username="$EMAIL" -q exact=true --fields id --format csv --noquotes)
    TEMP=$(head -c 30 /dev/urandom | base64 | tr -d '/+=\n' | head -c 20)
    k set-password -r sentinel --userid "$UID_OP" --new-password "$TEMP" --temporary
    printf 'Usuário: %s\nSenha temporária: %s\n' "$EMAIL" "$TEMP" > $ETC/operador-senha-inicial.txt
    echo "Administrador $EMAIL criado no Keycloak."
  fi
  printf '%s\n' "$UID_OP" > $ETC/operador-subject.txt
)

say "4/9 Certificado do servidor"
if [ ! -f $TLS/server.key.pem ]; then
  openssl req -new -newkey rsa:3072 -nodes -keyout $TLS/server.key.pem -out $TLS/server.csr -subj "/CN=$AGENTES" 2>/dev/null
  chmod 0600 $TLS/server.key.pem
fi
if [ -n "$CERT" ] || [ -n "$CA" ]; then
  [ -f "$CERT" ] && [ -f "$CA" ] || fail "--certificado e --ca precisam apontar para os arquivos server.pem e ca.pem."
  openssl verify -CAfile "$CA" "$CERT" >/dev/null || fail "o certificado não foi assinado por essa CA."
  [ "$(openssl x509 -in "$CERT" -noout -pubkey | sha256sum)" = "$(openssl pkey -in $TLS/server.key.pem -pubout | sha256sum)" ] \
    || fail "o certificado não é do pedido gerado neste servidor ($TLS/server.csr)."
  for n in $AGENTES $PAINEL $IDP; do
    openssl x509 -in "$CERT" -noout -checkhost "$n" | grep -q 'does match' || fail "o certificado não cobre o nome $n."
  done
  install -o root -g root -m 0644 "$CA" $TLS/ca.pem
  install -o root -g root -m 0644 "$CERT" $TLS/server.pem
fi
if [ ! -f $TLS/server.pem ]; then
  install -m 0644 $TLS/server.csr /root/berga-sentinel-servidor.csr
  cat <<EOF

O pedido de certificado do servidor está em /root/berga-sentinel-servidor.csr
(pode ser copiado sem risco: não tem a chave). Na máquina offline da CA do
Sentinel, assine os três nomes:

  python -m berga_sentinel.backend.production_ca sign-server --ca-dir PASTA_DA_CA \\
    --csr berga-sentinel-servidor.csr --server-name $AGENTES \\
    --server-name $PAINEL --server-name $IDP --output server.pem

Traga server.pem e ca.pem (públicos) para este servidor e rode de novo:

  sudo bash $0 --certificado server.pem --ca ca.pem

Até lá o Keycloak e o Sentinel ficam instalados, mas sem painel nem agentes.
EOF
  exit 0
fi
install -o berga -g berga -m 0644 $TLS/server.pem $ST/gateway.pem
install -o berga -g berga -m 0600 $TLS/server.key.pem $ST/gateway.key.pem
install -o berga -g berga -m 0644 $TLS/ca.pem $ST/oidc-ca.pem
echo "Certificado instalado (vale até $(openssl x509 -in $TLS/server.pem -noout -enddate | cut -d= -f2))."

say "5/9 Segredos e configuração"
for f in operator-gateway session-key cursor-key ingestion-proxy; do
  [ -s $ST/$f.private ] || { od -An -tx1 -N32 /dev/urandom | tr -d ' \n' | sudo -u berga sh -c "umask 077; cat > $ST/$f.private; echo >> $ST/$f.private"; }
done
(umask 077; printf 'proxy_set_header X-Berga-Proxy-Token "%s";\n' "$(tr -d '\n' < $ST/ingestion-proxy.private)" > $ETC/proxy-identity.conf)
if [ ! -f $ST/gateway.json ]; then
  cat > $ST/gateway.json <<EOF
{
  "environment": "production",
  "issuer": "https://$IDP/realms/sentinel",
  "client_id": "sentinel-painel",
  "redirect_uri": "https://$PAINEL/auth/callback",
  "database": "$ST/backend.sqlite3",
  "api_socket": "$ROOT/run/dashboard.sock",
  "client_secret_file": "$ST/oidc-client.private",
  "gateway_secret_file": "$ST/operator-gateway.private",
  "session_key_file": "$ST/session-key.private",
  "cursor_key_file": "$ST/cursor-key.private",
  "tls_certificate_file": "$ST/gateway.pem",
  "tls_key_file": "$ST/gateway.key.pem",
  "oidc_ca_file": "$ST/oidc-ca.pem",
  "session_seconds": 43200,
  "idle_seconds": 600,
  "flow_seconds": 300,
  "jwks_cache_seconds": 300,
  "jwks_refresh_seconds": 15,
  "request_timeout_seconds": 5,
  "max_response_bytes": 262144,
  "agent_interval_seconds": 900
}
EOF
fi
[ -f $ST/ingestion.json ] || printf '{"database": "%s/backend.sqlite3", "api_socket": "/run/berga-ingest/ingestion.sock", "proxy_secret_file": "%s/ingestion-proxy.private", "socket_group": "www-data"}\n' "$ST" "$ST" > $ST/ingestion.json
if [ ! -f $ST/maintenance.json ]; then
  cat > $ST/maintenance.json <<EOF
{
  "retention_days": 90,
  "contact_policy": {"expected_interval_seconds": 900, "overdue_after_intervals": 2, "silent_after_seconds": 86400},
  "alert_contact_states": ["silent"],
  "alert_severities": ["Crítica", "Alta"],
  "state_file": "$ST/alerts-state.json"
}
EOF
fi
chown berga:berga $ST/gateway.json $ST/ingestion.json $ST/maintenance.json
chmod 0600 $ST/gateway.json $ST/ingestion.json $ST/maintenance.json
for n in $AGENTES $PAINEL $IDP; do
  getent hosts "$n" >/dev/null || { echo "$IP $n" >> /etc/hosts; echo "$n adicionado ao /etc/hosts deste servidor."; }
done

say "6/9 NGINX"
sed -e "s/__SERVER_IP__/$IP/g" -e "s/__AGENT_NAME__/$AGENTES/g" -e "s/__PANEL_NAME__/$PAINEL/g" -e "s/__IDP_NAME__/$IDP/g" \
  "$REL/deploy/nginx-sentinel.conf.template" > /etc/nginx/conf.d/berga-sentinel.conf.novo
mv /etc/nginx/conf.d/berga-sentinel.conf.novo /etc/nginx/conf.d/berga-sentinel.conf
rm -f /etc/nginx/sites-enabled/default
nginx -t 2>/dev/null || { nginx -t; fail "configuração do NGINX recusada."; }
systemctl enable nginx >/dev/null 2>&1
systemctl reload-or-restart nginx

say "7/9 Serviços do Sentinel"
cd /tmp
sudo -u berga "$REL/venv/bin/python" -B -m berga_sentinel.backend.gateway_runtime --config $ST/gateway.json prepare --apply
sudo -u berga "$REL/venv/bin/python" -B -m berga_sentinel.backend.ingestion_runtime --config $ST/ingestion.json --check-config >/dev/null
python3 "$REL/configure-server-services.py" --root $ROOT --apply --enable >/dev/null || fail "os serviços do Sentinel não puderam ser configurados."
install -d -m 0755 /etc/systemd/system/berga-sentinel-ingestion.service.d
printf '[Service]\nReadWritePaths=/run/berga-ingest\n' > /etc/systemd/system/berga-sentinel-ingestion.service.d/socket.conf
systemctl daemon-reload
systemctl restart berga-sentinel-internal-api berga-sentinel-ingestion berga-sentinel-worker
sleep 3; systemctl restart berga-sentinel-gateway
sleep 3
for s in berga-sentinel-internal-api berga-sentinel-ingestion berga-sentinel-worker berga-sentinel-gateway keycloak nginx; do
  systemctl is-active --quiet $s || { journalctl -u $s --no-pager -n 20; fail "o serviço $s não está rodando."; }
done
echo "Seis serviços rodando."

say "8/9 Administrador do painel e cliente"
[ -s $ETC/cliente-id.txt ] || python3 -c 'import uuid;print(uuid.uuid4())' > $ETC/cliente-id.txt
CLIENTE=$(cat $ETC/cliente-id.txt)
SUBJECT=$(cat $ETC/operador-subject.txt)
[ -n "$SUBJECT" ] || fail "o usuário $EMAIL não foi encontrado no Keycloak."
[ -s $ETC/operador-id.txt ] || python3 -c 'import uuid;print(uuid.uuid4())' > $ETC/operador-id.txt
OP=$(cat $ETC/operador-id.txt)
admin() { local r; r=$(cd /tmp && sudo -u berga /usr/bin/python3 $ROOT/launch.py admin "$@" 2>&1) || fail "admin $1: $r"; }
# Both are idempotent: the same operator and grants are kept as they are.
admin register-operator --operator-id "$OP" --issuer "https://$IDP/realms/sentinel" --subject "$SUBJECT" --apply
admin grant-read --operator-id "$OP" --client-id "$CLIENTE" --permissions analyses:read endpoints:read inventory:read --new-client --apply
echo "Operador do painel ligado a $EMAIL, com leitura do cliente $CLIENTE."

say "9/9 Backup diário e manutenção"
for u in maintenance backup; do
  install -m 0644 "$REL/deploy/$u.service.example" /etc/systemd/system/berga-sentinel-$u.service
  install -m 0644 "$REL/deploy/$u.timer.example" /etc/systemd/system/berga-sentinel-$u.timer
done
systemctl daemon-reload
systemctl enable --now berga-sentinel-maintenance.timer berga-sentinel-backup.timer >/dev/null 2>&1
ls $ROOT/backups/backend-*.sqlite3 >/dev/null 2>&1 || systemctl start berga-sentinel-backup.service

CA_SHA=$(openssl x509 -in $TLS/ca.pem -noout -fingerprint -sha256 | cut -d= -f2 | tr -d : | tr 'A-F' 'a-f')
cat <<EOF

================================================================
Servidor Berga Sentinel pronto.

Painel:   https://$PAINEL   (login com $EMAIL)
Senha temporária do primeiro login: sudo cat $ETC/operador-senha-inicial.txt
  (no primeiro login o administrador troca a senha e liga o app autenticador;
   depois apague o arquivo)

Os computadores dos administradores precisam confiar na CA do Sentinel
($TLS/ca.pem) e resolver os três nomes para $IP no DNS interno.

Agentes Windows (pacote BergaSentinel-Agent.msi), por exemplo pelo Intune ou
numa linha de comando de administrador:

  msiexec /i BergaSentinel-Agent.msi /qn SERVIDOR=$AGENTES CLIENTE=$CLIENTE CA_SHA256=$CA_SHA PASTA=\\\\SERVIDOR\\sentinel RESPONSAVEL="$EMAIL" VALIDADE=$(date -u -d '+1 year' +%Y-%m-%d)

Cliente (organização) usado pelos agentes: $CLIENTE  ($ETC/cliente-id.txt)
Backup diário: $ROOT/backups (copie para fora do servidor, cifrado)
================================================================
EOF
