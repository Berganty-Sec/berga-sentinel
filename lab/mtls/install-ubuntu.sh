#!/usr/bin/env bash
# Preview by default. Exact repetition is a no-op; divergent files are not overwritten.
set -euo pipefail
if [[ $# -lt 3 || $# -gt 4 || (${4:-} != "" && ${4:-} != "--apply") ]]; then
    echo 'Usage: bash install-ubuntu.sh REPO_ROOT PKI_DIRECTORY RENDERED_NGINX_CONF [--apply]' >&2
    exit 1
fi
repo=$(realpath "$1")
pki=$(realpath "$2")
config=$(realpath "$3")
[[ -f "$repo/lab/mtls/berga-mtls-lab.service" ]]
[[ -x /opt/berga-mtls-lab/.venv/bin/python ]]
[[ -f "$pki/ca.pem" && -f "$pki/server.pem" && -f "$pki/server.key.pem" && -f "$pki/allowed-clients.json" ]]
if grep -q '__SERVER_\|__LAN_CIDR__' "$config"; then
    echo 'Render and review configuration before installation.' >&2
    exit 1
fi
sources=("$pki/server.key.pem" "$pki/server.pem" "$pki/ca.pem" "$pki/allowed-clients.json" "$config" "$repo/lab/mtls/berga-mtls-lab.service")
targets=(/etc/berga-mtls-lab/server.key.pem /etc/berga-mtls-lab/server.pem /etc/berga-mtls-lab/ca.pem /etc/berga-mtls-lab/allowed-clients.json /etc/nginx/conf.d/berga-mtls-lab.conf /etc/systemd/system/berga-mtls-lab.service)
missing=0
for index in "${!targets[@]}"; do
    target=${targets[$index]}
    if [[ -L "$target" ]]; then
        echo 'Destination symlink rejected.' >&2; exit 1
    elif [[ -e "$target" ]]; then
        cmp -s "${sources[$index]}" "$target" || { echo "Existing file differs: $target; review manually." >&2; exit 1; }
    else
        missing=$((missing+1))
    fi
done
if [[ $missing == 0 ]]; then
    echo 'All lab files already match. No changes or service actions.'
    exit 0
fi
echo 'Plan: create dedicated lab user if absent and install missing reviewed files; daemon-reload only, no service start/restart/enable.'
if [[ ${4:-} != '--apply' ]]; then
    echo 'Preview only. Use --apply and confirm at the VM console.'; exit 0
fi
[[ $EUID == 0 ]] || { echo 'Apply requires root.' >&2; exit 1; }
read -r -p 'Type INSTALL LAB to install files and reload systemd definitions: ' confirmation </dev/tty
[[ "$confirmation" == 'INSTALL LAB' ]] || { echo 'Cancelled; no changes.' >&2; exit 1; }
getent group www-data >/dev/null
if ! id berga-lab >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin berga-lab
fi
install -d -o root -g www-data -m 0750 /etc/berga-mtls-lab
for index in "${!targets[@]}"; do
    [[ -e "${targets[$index]}" ]] && continue
    mode=0644; group=root
    [[ $index == 0 ]] && mode=0600
    if [[ $index == 3 ]]; then mode=0640; group=www-data; fi
    install -o root -g "$group" -m "$mode" "${sources[$index]}" "${targets[$index]}"
done
nginx -t
systemctl daemon-reload
echo 'Lab files installed. Services were not started/enabled. Review firewall and start manually.'
