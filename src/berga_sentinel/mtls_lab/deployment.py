"""Render a local-only NGINX config with validated operator-supplied addresses."""
import argparse
import ipaddress
from pathlib import Path

from .pki import dns_name, private_ipv4


def render_nginx(template: str, server_ip: str, lan_cidr: str, server_name: str):
    address = private_ipv4(server_ip)
    network = ipaddress.IPv4Network(lan_cidr, strict=True)
    private_ipv4(str(network.network_address))
    private_ipv4(str(network.broadcast_address))
    if address not in network or address in (network.network_address, network.broadcast_address):
        raise ValueError('Server must be a usable address in the authorized LAN')
    return template.replace('__SERVER_IP__', str(address)).replace('__LAN_CIDR__', str(network)).replace(
        '__SERVER_NAME__', dns_name(server_name))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--template', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--server-ip', required=True)
    parser.add_argument('--lan-cidr', required=True)
    parser.add_argument('--server-name', default='sentinel.lab.test')
    args = parser.parse_args()
    content = render_nginx(args.template.read_text(), args.server_ip, args.lan_cidr, args.server_name)
    if args.output.is_symlink():
        parser.error('Output symlink rejected')
    if args.output.exists():
        if args.output.read_text(encoding='utf-8') == content:
            print('Configuration already matches; no changes.')
            return
        parser.error('Existing configuration differs; review manually, no overwrite')
    with args.output.open('x', encoding='utf-8') as stream:
        stream.write(content)


if __name__ == '__main__':
    main()
