#!/bin/sh
# Atualiza um servidor Berga Sentinel para a versão com a aba Rede e acrescenta a rota
# /v1/network-scans ao NGINX atual (o resto do NGINX não muda).
# Uso (no servidor, na pasta deste script, do .tar.gz e do SHA256SUMS.txt;
# o pacote vem de packaging/build-ubuntu-kit.py ou de build-distributions.py):
#   sudo sh atualizar-para-rede.sh
# Desfazer: sudo sh atualizar-para-rede.sh --desfazer
set -eu
cd "$(dirname "$0")"
ROOT=/var/lib/berga/sentinel
CONF=/etc/nginx/conf.d/berga-sentinel.conf
SAVED=/etc/berga-sentinel/nginx-antes-rede.conf
SERVICES="berga-sentinel-gateway berga-sentinel-ingestion berga-sentinel-internal-api berga-sentinel-worker"
[ "$(id -u)" = 0 ] || { echo "Rode com sudo."; exit 1; }

start() {
  systemctl start berga-sentinel-internal-api berga-sentinel-ingestion berga-sentinel-worker
  sleep 3; systemctl start berga-sentinel-gateway
}

if [ "${1:-}" = "--desfazer" ]; then
  systemctl stop $SERVICES
  sudo -u berga /usr/bin/python3 /var/lib/berga/payload/berga-sentinel/install.py rollback --target $ROOT
  [ -f "$SAVED" ] && cp "$SAVED" "$CONF"
  nginx -t && systemctl reload nginx
  start
  echo "Voltou para a versão e o NGINX anteriores (a tabela network_scans fica, vazia ou não, e não atrapalha)."
  exit 0
fi

echo "== 1. Conferir o pacote"
sha256sum -c SHA256SUMS.txt
OLD=$(python3 -c "import json;print(json.load(open('$ROOT/current.json'))['release'])")
echo "Versão atual: $OLD"

echo "== 2. Parar serviços e fazer backup do banco e do NGINX"
systemctl stop $SERVICES
install -d -o berga -g berga -m 0700 $ROOT/backups
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
sudo -u berga $ROOT/releases/$OLD/venv/bin/python -B -m berga_sentinel.backend.admin \
  --database $ROOT/state/backend.sqlite3 backup --output $ROOT/backups/backend-antes-rede-$STAMP.sqlite3
[ -f "$SAVED" ] || cp "$CONF" "$SAVED"

echo "== 3. Instalar a nova versão (a anterior fica guardada; cria a tabela de varreduras)"
rm -rf /var/lib/berga/payload/berga-sentinel
tar -xzf BergaSentinel-Ubuntu-0.2.0rc1-amd64.tar.gz -C /var/lib/berga/payload
chown -R berga:berga /var/lib/berga/payload
sudo -u berga /usr/bin/python3 /var/lib/berga/payload/berga-sentinel/install.py update --target $ROOT
NEW=$(python3 -c "import json;print(json.load(open('$ROOT/current.json'))['release'])")
echo "Versão nova: $NEW"
start

echo "== 4. NGINX: acrescentar /v1/network-scans copiando o bloco de /v1/snapshots"
TMP=$(mktemp)
python3 - "$CONF" "$TMP" <<'PY'
import sys
src, dst = sys.argv[1:]
text = open(src, encoding="utf-8").read()
if "location = /v1/network-scans {" in text:
    print("Rota já existe; nada a fazer.")
else:
    start = text.index("    location = /v1/snapshots {")
    end = text.index("\n    }\n", start) + 7
    block = text[start:end]
    assert block.count("client_max_body_size 4m;") == 1
    new = block.replace("location = /v1/snapshots {", "location = /v1/network-scans {").replace(
        "client_max_body_size 4m;", "client_max_body_size 1m;")
    text = text[:end] + "\n    # Varreduras do auditor de rede (network_scan.v1).\n" + new + text[end:]
    print("Rota acrescentada.")
open(dst, "w", encoding="utf-8").write(text)
PY
install -m 0644 "$TMP" "$CONF"; rm -f "$TMP"
if ! nginx -t; then cp "$SAVED" "$CONF"; echo "NGINX novo recusado; o anterior foi restaurado."; exit 1; fi
systemctl reload nginx

echo "== 5. Conferência"
sleep 3
systemctl is-active $SERVICES keycloak nginx | paste -sd' '
sudo -u berga $ROOT/releases/$NEW/venv/bin/python -B -c "
import sqlite3;db=sqlite3.connect('file:$ROOT/state/backend.sqlite3?mode=ro',uri=True)
print('network_migrations:',db.execute('select version from network_migrations').fetchall(),'varreduras:',db.execute('select count(*) from network_scans').fetchone()[0])"
grep -c "location = /v1/network-scans" "$CONF" | sed 's/^/rotas network-scans no NGINX: /'
echo "Pronto. Backup do banco: $ROOT/backups/backend-antes-rede-$STAMP.sqlite3"
echo "Desfazer: sudo sh $0 --desfazer"
