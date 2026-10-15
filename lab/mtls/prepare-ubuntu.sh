#!/usr/bin/env bash
# Ubuntu VM only, manual execution. No firewall, NGINX, SSH or service actions.
set -euo pipefail
if [[ $# -lt 1 || $# -gt 2 || (${2:-} != "" && ${2:-} != "--apply") ]]; then
    echo 'Usage: bash prepare-ubuntu.sh REPO_ROOT [--apply]' >&2; exit 1
fi
repo=$(realpath "$1")
[[ "$repo" == /opt/berga-mtls-lab && -f "$repo/pyproject.toml" ]] || {
    echo 'Use a reviewed root-owned copy at /opt/berga-mtls-lab.' >&2; exit 1;
}
. /etc/os-release
[[ "$ID" == ubuntu && "$VERSION_ID" == 24.04 ]] || { echo 'Ubuntu 24.04 required.' >&2; exit 1; }
echo 'Plan: apt install Python/venv/UFW/OpenSSL; create venv if absent; install project lab extra. No service/firewall actions.'
if [[ ${2:-} != --apply ]]; then echo 'Preview only.'; exit 0; fi
[[ $EUID == 0 ]] || { echo 'Apply requires root.' >&2; exit 1; }
read -r -p 'Type PREPARE UBUNTU to install VM dependencies: ' confirmation </dev/tty
[[ "$confirmation" == 'PREPARE UBUNTU' ]] || { echo 'Cancelled; no changes.' >&2; exit 1; }
apt-get update
apt-get install python3 python3-venv ufw openssl
[[ -d "$repo/.venv" ]] || python3 -m venv "$repo/.venv"
"$repo/.venv/bin/python" -m pip install "$repo[mtls-lab]"
echo 'Dependencies prepared. Firewall and service deployment remain separate manual steps.'
