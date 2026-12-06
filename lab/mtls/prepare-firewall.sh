#!/usr/bin/env bash
# Preview by default; explicit console confirmation before first mutation.
set -euo pipefail
export LC_ALL=C
if [[ $# -lt 3 || $# -gt 4 || (${4:-} != "" && ${4:-} != "--apply") ]]; then
    echo 'Usage: bash prepare-firewall.sh HOSTONLY_INTERFACE LAN_CIDR ADMIN_CIDR [--apply]' >&2
    exit 1
fi
interface=$1
lan=$2
admin=$3
python3 - "$interface" "$lan" "$admin" <<'PY'
import ipaddress, re, sys
if not re.fullmatch(r'[a-zA-Z0-9_.-]{1,32}', sys.argv[1]):
    raise SystemExit('Invalid interface')
private = [ipaddress.ip_network(n) for n in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')]
for value in sys.argv[2:]:
    net = ipaddress.IPv4Network(value, strict=True)
    if not any(net.subnet_of(parent) for parent in private):
        raise SystemExit('Only explicit RFC1918 IPv4 networks permitted')
if not ipaddress.IPv4Network(sys.argv[3]).subnet_of(ipaddress.IPv4Network(sys.argv[2])):
    raise SystemExit('SSH administrator must be inside the host-only network')
PY
echo "Plan: deny incoming; allow outgoing; SSH from $admin and HTTPS from $lan only on $interface."
if [[ ${4:-} != '--apply' ]]; then
    echo 'Preview only. No firewall changes. Use --apply and confirm at the VM console.'
    exit 0
fi
[[ $EUID == 0 ]] || { echo 'Apply requires root.' >&2; exit 1; }
command -v ufw >/dev/null
ip link show dev "$interface" >/dev/null
ip -j -4 addr show dev "$interface" | python3 -c '
import ipaddress,json,sys
net=ipaddress.IPv4Network(sys.argv[1]); entries=json.load(sys.stdin)
if not any(ipaddress.IPv4Address(a["local"]) in net for e in entries for a in e["addr_info"]):
    raise SystemExit("Selected interface has no address in the authorized host-only network")
' "$lan"
plan=$(printf '%s\n%s\n%s\n' "$interface" "$lan" "$admin")
state_dir=/etc/berga-mtls-lab
firewall_state() { { ufw show added; ufw status verbose; } | sha256sum | cut -d' ' -f1; }
if [[ -f "$state_dir/firewall-plan" ]]; then
    if [[ $(cat "$state_dir/firewall-plan") == "$plan" &&
          -f "$state_dir/firewall-state.sha256" &&
          $(cat "$state_dir/firewall-state.sha256") == "$(firewall_state)" ]]; then
        echo 'Managed firewall already matches. No changes.'
        exit 0
    fi
    echo 'Firewall parameters/state changed. Review manually; no automatic reset or repair.' >&2
    exit 1
fi
if ufw show added | grep -q '^ufw '; then
    echo 'Existing firewall rules detected. Review manually; this script never resets them.' >&2
    exit 1
fi
read -r -p 'Type APPLY FIREWALL to change UFW on this dedicated VM: ' confirmation </dev/tty
[[ "$confirmation" == 'APPLY FIREWALL' ]] || { echo 'Cancelled; no changes.' >&2; exit 1; }
ufw default deny incoming
ufw default allow outgoing
ufw allow in on "$interface" from "$admin" to any port 22 proto tcp
ufw allow in on "$interface" from "$lan" to any port 443 proto tcp
ufw --force enable
ufw status verbose
install -d -o root -g root -m 0750 "$state_dir"
umask 077
printf '%s\n' "$plan" > "$state_dir/firewall-plan"
firewall_state > "$state_dir/firewall-state.sha256"
