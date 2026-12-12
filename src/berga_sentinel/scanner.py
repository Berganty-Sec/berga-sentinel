"""Descoberta conservadora e sondagem TCP, limitadas ao escopo aprovado."""

import asyncio
import ipaddress
import logging
import platform
import re
import socket
import threading
from datetime import datetime, timezone

from .config import DEFAULT_CONFIG, SentinelConfig
from .models import ScanObservation, ScanSnapshot
from .neighbors import probe_arp_network, read_neighbor_table
from .network_interface import NetworkInterface, detect_active_interface
from .service_catalog import COMMON_PORTS

LOG = logging.getLogger(__name__)
MAX_ADDRESSES = 256
ARP_ROUNDS = 3  # rodadas iniciais de ARP ativo; só reconsulta quem não respondeu
MAX_CONCURRENT_TCP = 192
MAX_CONCURRENT_PER_HOST = 6
MAX_CONCURRENT_PINGS = 32
CONNECT_TIMEOUT = DEFAULT_CONFIG.scan.connect_timeout_seconds
DNS_TIMEOUT = DEFAULT_CONFIG.scan.dns_timeout_seconds
def validate_scope(value: str, max_addresses: int = MAX_ADDRESSES) -> ipaddress.IPv4Network:
    """Aceita somente CIDR IPv4 explícito de até 256 endereços."""
    try:
        network = ipaddress.ip_network(value.strip(), strict=True)
    except ValueError as exc:
        raise ValueError("Informe a rede IPv4 na notação CIDR usando o endereço base, por exemplo 198.51.100.0/24; host bits não serão normalizados automaticamente.") from exc
    if not isinstance(network, ipaddress.IPv4Network):
        raise ValueError("A primeira versão aceita somente redes IPv4.")
    if network.num_addresses > max_addresses:
        raise ValueError(f"O escopo máximo configurado é de {max_addresses} endereços IPv4.")
    return network

async def _ping(ip: str, ping_limit: asyncio.Semaphore,
                timeout: float = DEFAULT_CONFIG.scan.icmp_timeout_seconds) -> tuple[bool, str, int | None, bool]:
    """Executa ping curto; sua saída fornece uma pista fraca de sistema operacional."""
    timeout_ms = max(1, int(timeout * 1000))
    timeout_seconds = max(1, int(timeout + 0.999))
    command = (["ping", "-n", "1", "-w", str(timeout_ms), ip] if platform.system().lower() == "windows"
               else ["ping", "-c", "1", "-W", str(timeout_seconds), ip])
    process = None
    try:
        LOG.debug("Executando descoberta ICMP: %s", command)
        async with ping_limit:
            process = await asyncio.create_subprocess_exec(*command, stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE)
            stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=timeout + 1.0)
        output = (stdout + b" " + stderr).decode(errors="replace")
        match = re.search(r"\bttl\s*[=:]\s*(\d+)", output, re.IGNORECASE)
        ttl = int(match.group(1)) if match else None
        # Heurística de TTL inicial comum; roteadores podem reduzir o valor em trânsito.
        os_hint = "Não identificado"
        if ttl is not None:
            os_hint = ("Provável Windows" if ttl > 64 and ttl <= 128 else
                       "Provável Linux/Unix" if ttl <= 64 else "Possível equipamento de rede/Unix")
            LOG.info("Resposta ICMP de %s; TTL observado=%d; pista SO=%s", ip, ttl, os_hint)
        return process.returncode == 0, os_hint, ttl, False
    except (OSError, asyncio.TimeoutError) as exc:
        if process is not None and process.returncode is None:
            process.kill()
            await process.wait()
        LOG.debug("ICMP sem resposta de %s: %s", ip, exc)
        return False, "Não identificado", None, isinstance(exc, asyncio.TimeoutError)
    except asyncio.CancelledError:
        if process is not None and process.returncode is None:
            process.kill()
            await process.wait()
        raise

async def _connect_port(ip: str, port: int, global_limit: asyncio.Semaphore,
                        host_limit: asyncio.Semaphore,
                        timeout: float = CONNECT_TIMEOUT) -> tuple[bool, bool, bool]:
    async with host_limit:
        async with global_limit:
            LOG.debug("Executando sonda TCP de conexão: destino=%s porta=%d", ip, port)
            writer = None
            try:
                _, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=timeout)
                LOG.debug("Conexão TCP estabelecida em %s:%d", ip, port)
                return True, True, False
            except (ConnectionRefusedError, ConnectionResetError):
                # RST/recusa é resposta TCP válida: a porta está fechada, mas
                # demonstra que há uma pilha TCP alcançável nesse endereço.
                LOG.debug("Resposta TCP de porta fechada em %s:%d", ip, port)
                return False, True, False
            except asyncio.TimeoutError:
                LOG.debug("Timeout TCP em %s:%d", ip, port)
                return False, False, True
            except OSError:
                return False, False, False
            finally:
                if writer is not None:
                    writer.close()
                    try:
                        await asyncio.wait_for(writer.wait_closed(), timeout=0.2)
                    except (OSError, asyncio.TimeoutError):
                        pass

async def _resolve_hostname(ip: str, timeout: float = DNS_TIMEOUT) -> str:
    try:
        return (await asyncio.wait_for(asyncio.to_thread(socket.gethostbyaddr, ip), timeout=timeout))[0]
    except (OSError, socket.herror, asyncio.TimeoutError):
        return "Não identificado"


# Nomes anunciados na rede local: só perguntas unicast ao próprio aparelho, sem
# login, sem varredura de portas extra e só dentro de redes privadas RFC 1918.
LOCAL_NAME_NETWORKS = tuple(ipaddress.ip_network(net) for net in
                            ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
NETBIOS_PORT = 137
MDNS_PORT = 5353
_NAME_TEXT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._'()-]{0,62}$")


def _local_name_allowed(ip: str) -> bool:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return address.version == 4 and any(address in net for net in LOCAL_NAME_NETWORKS)


def _clean_local_name(name: str) -> str | None:
    name = name.strip().strip(".")
    if name.lower().endswith(".local"):
        name = name[:-6]
    return name if _NAME_TEXT.match(name) else None


def netbios_status_query(transaction_id: int) -> bytes:
    """Pergunta NBSTAT (RFC 1002 4.2.17) pelo nome curinga '*'."""
    encoded = b"".join(bytes((0x41 + (c >> 4), 0x41 + (c & 0x0F))) for c in b"*" + b"\0" * 15)
    return (transaction_id.to_bytes(2, "big") + b"\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
            + b"\x20" + encoded + b"\x00" + b"\x00\x21\x00\x01")


def parse_netbios_status(data: bytes, transaction_id: int) -> str | None:
    """Devolve o nome de estação (sufixo 0x00, não grupo) de uma resposta NBSTAT."""
    try:
        if len(data) < 57 or int.from_bytes(data[:2], "big") != transaction_id or not data[2] & 0x80:
            return None
        offset = 12 + 34  # cabeçalho + nome codificado (32 bytes + tamanho + zero)
        if int.from_bytes(data[offset:offset + 2], "big") != 0x21:
            return None
        offset += 10  # tipo, classe, TTL e RDLENGTH
        count = data[offset]
        offset += 1
        for _ in range(count):
            entry = data[offset:offset + 18]
            if len(entry) < 18:
                return None
            offset += 18
            suffix, flags = entry[15], int.from_bytes(entry[16:18], "big")
            if suffix == 0x00 and not flags & 0x8000:
                return _clean_local_name(entry[:15].decode("ascii", "replace"))
    except (IndexError, ValueError):
        return None
    return None


def _dns_name(labels: str) -> bytes:
    return b"".join(len(part).to_bytes(1, "big") + part.encode("ascii")
                    for part in labels.split(".") if part) + b"\x00"


def mdns_reverse_query(ip: str, transaction_id: int) -> bytes:
    """Pergunta PTR reversa unicast (RFC 6762 6.7) com o bit QU."""
    reverse = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
    return (transaction_id.to_bytes(2, "big") + b"\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
            + _dns_name(reverse) + b"\x00\x0c\x80\x01")


def _read_dns_name(data: bytes, offset: int, depth: int = 0) -> tuple[str, int]:
    labels = []
    while True:
        if depth > 10 or offset >= len(data):
            raise ValueError("nome DNS inválido")
        length = data[offset]
        if length & 0xC0 == 0xC0:
            pointer = int.from_bytes(data[offset:offset + 2], "big") & 0x3FFF
            name, _ = _read_dns_name(data, pointer, depth + 1)
            labels.append(name)
            return ".".join(label for label in labels if label), offset + 2
        offset += 1
        if length == 0:
            return ".".join(labels), offset
        labels.append(data[offset:offset + length].decode("ascii", "replace"))
        offset += length


def parse_mdns_reverse(data: bytes, ip: str) -> str | None:
    """Lê o primeiro PTR da resposta que aponta para o endereço perguntado."""
    try:
        if len(data) < 12 or not data[2] & 0x80:
            return None
        questions, answers = int.from_bytes(data[4:6], "big"), int.from_bytes(data[6:8], "big")
        offset = 12
        for _ in range(questions):
            _, offset = _read_dns_name(data, offset)
            offset += 4
        expected = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
        for _ in range(answers):
            owner, offset = _read_dns_name(data, offset)
            record_type = int.from_bytes(data[offset:offset + 2], "big")
            length = int.from_bytes(data[offset + 8:offset + 10], "big")
            offset += 10
            if record_type == 0x0C and owner.lower() == expected:
                target, _ = _read_dns_name(data, offset)
                return _clean_local_name(target)
            offset += length
    except (IndexError, ValueError):
        return None
    return None


def _udp_question(ip: str, port: int, packet: bytes, timeout: float) -> bytes:
    """Envia uma pergunta UDP unicast e aceita só a resposta vinda do próprio aparelho."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(packet, (ip, port))
        deadline = timeout
        while deadline > 0:
            data, source = sock.recvfrom(2048)
            if source[0] == ip:
                return data
            deadline -= 0.1
    return b""


async def _ask(ip: str, port: int, packet: bytes, timeout: float) -> bytes:
    try:
        return await asyncio.wait_for(asyncio.to_thread(_udp_question, ip, port, packet, timeout),
                                      timeout=timeout + 0.5)
    except (OSError, asyncio.TimeoutError):
        return b""


async def _resolve_local_name(ip: str, timeout: float = DNS_TIMEOUT) -> tuple[str, str]:
    """NetBIOS e depois mDNS; devolve (nome, método) ou ('Não identificado', '')."""
    if not _local_name_allowed(ip):
        return "Não identificado", ""
    transaction_id = int.from_bytes(socket.inet_aton(ip)[2:], "big") or 1
    name = parse_netbios_status(await _ask(ip, NETBIOS_PORT, netbios_status_query(transaction_id), timeout),
                                transaction_id)
    if name:
        return name, "NetBIOS"
    name = parse_mdns_reverse(await _ask(ip, MDNS_PORT, mdns_reverse_query(ip, transaction_id), timeout), ip)
    if name:
        return name, "mDNS"
    return "Não identificado", ""


async def _resolve_name(ip: str, timeout: float = DNS_TIMEOUT) -> tuple[str, str]:
    """DNS reverso primeiro; se não houver nome, pergunta o nome anunciado na rede local."""
    hostname = await _resolve_hostname(ip, timeout)
    if hostname != "Não identificado":
        return hostname, "DNS reverso"
    return await _resolve_local_name(ip, timeout)


# ---------------------------------------------------------------------------
# Anúncios na rede local. Um Windows com firewall ligado não responde a ping nem
# a portas, mas impressoras, roteadores e computadores anunciam nome e serviços
# por multicast. A escuta só lê pacotes que chegam a este computador; as únicas
# mensagens enviadas são perguntas de descoberta padrão (mDNS, SSDP, WS-Discovery)
# para grupos multicast locais (TTL 1), mais um GET da descrição UPnP que o
# próprio aparelho anunciou, sempre dentro do escopo autorizado.
MDNS_GROUP, LLMNR_GROUP, SSDP_GROUP = "224.0.0.251", "224.0.0.252", "239.255.255.250"
LISTEN_PORTS = (("mDNS", MDNS_PORT, MDNS_GROUP), ("LLMNR", 5355, LLMNR_GROUP), ("SSDP", 1900, SSDP_GROUP),
                ("WSD", 3702, SSDP_GROUP), ("NetBIOS", NETBIOS_PORT, None), ("NetBIOS", 138, None))
MDNS_BROWSE = ("_services._dns-sd._udp.local", "_ipp._tcp.local", "_ipps._tcp.local", "_printer._tcp.local",
               "_pdl-datastream._tcp.local", "_uscan._tcp.local", "_workstation._tcp.local",
               "_device-info._tcp.local", "_smb._tcp.local", "_googlecast._tcp.local", "_airplay._tcp.local")
SSDP_SEARCH = (b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\n"
               b"MX: 2\r\nST: ssdp:all\r\n\r\n")
MAX_ANNOUNCEMENTS_PER_HOST = 24
MAX_ANNOUNCEMENT_TEXT = 200
_SSDP_HEADERS = ("server", "user-agent", "st", "nt", "location")
_WSD_TYPES = re.compile(rb"<(?:[\w-]+:)?Types>([^<]{1,400})</(?:[\w-]+:)?Types>")
_WSD_ACTION = re.compile(rb"<(?:[\w-]+:)?Action[^>]*>[^<]*/discovery/(\w+)</(?:[\w-]+:)?Action>")
_XML_FIELD = re.compile(r"<(friendlyName|manufacturer|modelName|modelDescription|deviceType)>([^<]{1,120})<")


def _short(text: str) -> str:
    text = " ".join("".join(c if c.isprintable() else " " for c in text).split())
    return text[:MAX_ANNOUNCEMENT_TEXT]


def mdns_browse_query(unicast: bool = True) -> bytes:
    """Pergunta PTR pelos tipos de serviço usuais; com bit QU a resposta vem unicast.

    Celulares Android costumam ignorar o QU vindo de porta efêmera e responder só
    em multicast (visto no PC do dono), por isso cada rodada manda as duas formas.
    """
    qclass = b"\x80\x01" if unicast else b"\x00\x01"
    return (b"\x00\x00\x00\x00" + len(MDNS_BROWSE).to_bytes(2, "big") + b"\x00\x00\x00\x00\x00\x00"
            + b"".join(_dns_name(name) + b"\x00\x0c" + qclass for name in MDNS_BROWSE))


def mdns_reverse_queries(ips: list[str], per_packet: int = 12) -> list[bytes]:
    """Perguntas PTR reversas em multicast (QM) para os IPs já vistos no ARP."""
    packets = []
    for start in range(0, len(ips), per_packet):
        batch = ips[start:start + per_packet]
        packets.append(b"\x00\x00\x00\x00" + len(batch).to_bytes(2, "big") + b"\x00\x00\x00\x00\x00\x00"
                       + b"".join(_dns_name(".".join(reversed(ip.split("."))) + ".in-addr.arpa")
                                  + b"\x00\x0c\x00\x01" for ip in batch))
    return packets


def wsd_probe(message_id: str) -> bytes:
    return ('<?xml version="1.0" encoding="utf-8"?><soap:Envelope'
            ' xmlns:soap="http://www.w3.org/2003/05/soap-envelope"'
            ' xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"'
            ' xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery"><soap:Header>'
            '<wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To>'
            '<wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action>'
            f'<wsa:MessageID>urn:uuid:{message_id}</wsa:MessageID></soap:Header>'
            '<soap:Body><wsd:Probe/></soap:Body></soap:Envelope>').encode("ascii")


def parse_mdns_announcement(data: bytes, source: str | None = None) -> list[tuple[str, str]]:
    """Serviços (PTR), nome do aparelho (A) e modelo (TXT ty/product/usb_MDL) de uma resposta mDNS.

    De uma pergunta mDNS guarda só os tipos de serviço procurados (announce.mdns.query).
    """
    found: list[tuple[str, str]] = []
    try:
        if len(data) < 12:
            return found
        counts = [int.from_bytes(data[i:i + 2], "big") for i in (4, 6, 8, 10)]
        offset = 12
        for _ in range(min(counts[0], 32)):
            question, offset = _read_dns_name(data, offset)
            offset += 4
            # Pergunta: só o tipo de serviço procurado (aparelhos Apple procuram serviços próprios).
            service = re.search(r"(_[\w-]+\._(?:tcp|udp))\.local$", question.lower())
            if not data[2] & 0x80 and service and service.group(1) != "_services._dns-sd._udp":
                item = ("announce.mdns.query", service.group(1))
                if item not in found:
                    found.append(item)
        if not data[2] & 0x80:
            return found
        for _ in range(min(sum(counts[1:]), 64)):
            owner, offset = _read_dns_name(data, offset)
            record_type = int.from_bytes(data[offset:offset + 2], "big")
            length = int.from_bytes(data[offset + 8:offset + 10], "big")
            offset += 10
            rdata = data[offset:offset + length]
            if record_type == 0x0C:
                target, _ = _read_dns_name(data, offset)
                # Nome reverso só vale quando o próprio aparelho fala de si mesmo.
                if source and owner.lower() == ".".join(reversed(source.split("."))) + ".in-addr.arpa":
                    name = _clean_local_name(target)
                    if name and ("announce.mdns.name", name) not in found:
                        found.append(("announce.mdns.name", name))
                service = re.search(r"(_[\w-]+\._(?:tcp|udp))\.local$", owner.lower())
                if service and service.group(1) != "_services._dns-sd._udp":
                    found.append(("announce.mdns.service", service.group(1)))
                elif owner.lower().startswith("_services._dns-sd."):
                    found.append(("announce.mdns.service", target.lower().removesuffix(".local")))
            elif record_type == 0x01 and length == 4:
                name = _clean_local_name(owner)
                if name:
                    found.append(("announce.mdns.name", name))
            elif record_type == 0x10:
                index = 0
                while index < len(rdata):
                    size = rdata[index]
                    item = rdata[index + 1:index + 1 + size].decode("utf-8", "replace")
                    index += 1 + size
                    key, _, value = item.partition("=")
                    if key.lower() in ("ty", "product", "usb_mdl", "md", "model") and value.strip():
                        found.append(("announce.mdns.model", _short(value.strip("() "))))
            offset += length
    except (IndexError, ValueError):
        pass
    return found


def parse_ssdp_announcement(data: bytes) -> list[tuple[str, str]]:
    """Cabeçalhos SERVER/USER-AGENT/ST/NT/LOCATION de NOTIFY, M-SEARCH ou resposta SSDP."""
    text = data[:4096].decode("utf-8", "replace")
    lines = text.split("\r\n")
    if not lines or not lines[0].upper().startswith(("NOTIFY", "M-SEARCH", "HTTP/1.1 200")):
        return []
    headers = {}
    for line in lines[1:]:
        key, sep, value = line.partition(":")
        if sep and key.strip().lower() in _SSDP_HEADERS and value.strip():
            headers.setdefault(key.strip().lower(), _short(value.strip()))
    found = [("announce.ssdp." + key, headers[key]) for key in _SSDP_HEADERS
             if key in headers and key != "location"]
    if "location" in headers:
        found.append(("announce.ssdp.location", headers["location"]))
    return found


def parse_wsd_announcement(data: bytes) -> list[tuple[str, str]]:
    """Tipo de aparelho (Types) de Hello/ProbeMatches e sondas Probe (feitas pelo Windows)."""
    action = _WSD_ACTION.search(data[:16384])
    found = []
    if action and action.group(1) == b"Probe":
        found.append(("announce.wsd.probe", "Procura dispositivos via WS-Discovery"))
    types = _WSD_TYPES.search(data[:16384])
    if types:
        found.append(("announce.wsd.types", _short(types.group(1).decode("utf-8", "replace"))))
    return found


def _netbios_decode(data: bytes, offset: int) -> str | None:
    if len(data) < offset + 34 or data[offset] != 0x20:
        return None
    raw = data[offset + 1:offset + 33]
    if any(not 0x41 <= c <= 0x50 for c in raw):
        return None
    decoded = bytes(((raw[i] - 0x41) << 4) | (raw[i + 1] - 0x41) for i in range(0, 32, 2))
    if decoded[15] not in (0x00, 0x20):  # estação ou servidor, não nomes de grupo/serviço
        return None
    return _clean_local_name(decoded[:15].decode("ascii", "replace"))


def parse_netbios_announcement(data: bytes, port: int) -> list[tuple[str, str]]:
    """Nome próprio em registro de nome (UDP 137, opcode 5/8) ou datagrama (UDP 138)."""
    if port == 138 and len(data) >= 14 + 34 and data[0] in (0x10, 0x11, 0x12):
        name = _netbios_decode(data, 14)
    elif port == NETBIOS_PORT and len(data) >= 12 + 34 and (data[2] >> 3) & 0x0F in (5, 8, 9):
        name = _netbios_decode(data, 12)
    else:
        return []
    return [("netbios.announcement", name)] if name else []


def parse_announcement(protocol: str, port: int, data: bytes, source: str | None = None) -> list[tuple[str, str]]:
    if protocol == "mDNS":
        return parse_mdns_announcement(data, source)
    if protocol == "SSDP":
        return parse_ssdp_announcement(data)
    if protocol == "WSD":
        return parse_wsd_announcement(data)
    if protocol == "LLMNR":
        return [("announce.llmnr", "Pergunta nomes por LLMNR")] if len(data) >= 12 else []
    if protocol == "NetBIOS":
        return parse_netbios_announcement(data, port)
    # Resposta unicast às nossas perguntas: identifica o protocolo pelo conteúdo.
    if data[:4].upper() == b"HTTP":
        return parse_ssdp_announcement(data)
    if b"discovery" in data[:2048]:
        return parse_wsd_announcement(data)
    return parse_mdns_announcement(data, source)


def _open_listener(port: int, group: str | None, local_ipv4: str) -> socket.socket | None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("", port))
        if group:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                            socket.inet_aton(group) + socket.inet_aton(local_ipv4))
        sock.setblocking(False)
        return sock
    except OSError as exc:
        # NetBIOS costuma pertencer ao próprio Windows; seguimos sem ele.
        LOG.info("Escuta UDP/%s indisponível: %s", port, exc)
        sock.close()
        return None


def _send_discovery_questions(sock: socket.socket, reverse_targets: list[str] = ()) -> None:
    import uuid
    questions = [(mdns_browse_query(True), (MDNS_GROUP, MDNS_PORT)), (mdns_browse_query(False), (MDNS_GROUP, MDNS_PORT)),
                 (SSDP_SEARCH, (SSDP_GROUP, 1900)), (wsd_probe(str(uuid.uuid4())), (SSDP_GROUP, 3702))]
    questions += [(packet, (MDNS_GROUP, MDNS_PORT)) for packet in mdns_reverse_queries(list(reverse_targets))]
    for packet, target in questions:
        try:
            sock.sendto(packet, target)
        except OSError as exc:
            LOG.info("Pergunta de descoberta para %s não enviada: %s", target, exc)


def listen_for_announcements(network: ipaddress.IPv4Network, local_ipv4: str, duration: float,
                             cancel_event: threading.Event | None = None,
                             rounds: int = 3, reverse_targets: list[str] = ()) -> dict[str, list[tuple[str, str]]]:
    """Escuta anúncios por `duration` segundos e devolve, por IP do escopo, o que cada aparelho disse.

    `reverse_targets`: IPs já vistos (ARP) cujo nome é perguntado por PTR reversa em multicast.
    """
    reverse_targets = [ip for ip in reverse_targets if ip != local_ipv4
                       and ipaddress.IPv4Address(ip) in network][:MAX_ADDRESSES]
    import select
    import time
    heard: dict[str, list[tuple[str, str]]] = {}
    sockets: dict[socket.socket, tuple[str, int]] = {}
    for protocol, port, group in LISTEN_PORTS:
        sock = _open_listener(port, group, local_ipv4)
        if sock:
            sockets[sock] = (protocol, port)
    asker = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        asker.bind((local_ipv4, 0))
        # Pela interface auditada: sem isso o Windows pode mandar pela placa do VirtualBox.
        asker.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local_ipv4))
        asker.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
        asker.setblocking(False)
        sockets[asker] = ("resposta", 0)
    except OSError as exc:
        LOG.info("Perguntas de descoberta desligadas: %s", exc)
        asker.close()
        asker = None
    start = time.monotonic()
    deadline = start + duration
    question_times = [start + duration * i / max(1, rounds) for i in range(max(1, rounds))]
    try:
        while time.monotonic() < deadline and not (cancel_event and cancel_event.is_set()):
            if asker and question_times and time.monotonic() >= question_times[0]:
                question_times.pop(0)
                _send_discovery_questions(asker, reverse_targets)
            ready, _, _ = select.select(list(sockets), [], [], 0.5) if sockets else ([], [], [])
            if not sockets:
                time.sleep(0.5)
            for sock in ready:
                try:
                    data, (source, _source_port) = sock.recvfrom(9000)
                except OSError:
                    continue
                try:
                    address = ipaddress.IPv4Address(source)
                except ValueError:
                    continue
                if source == local_ipv4 or address not in network:
                    continue
                protocol, port = sockets[sock]
                items = heard.setdefault(source, [])
                for item in parse_announcement(protocol, port, data, source):
                    if item not in items and len(items) < MAX_ANNOUNCEMENTS_PER_HOST:
                        items.append(item)
    finally:
        for sock in sockets:
            sock.close()
    return {ip: items for ip, items in heard.items() if items}


def fetch_upnp_description(ip: str, location: str, timeout: float = 2.0) -> list[tuple[str, str]]:
    """GET da descrição UPnP anunciada pelo próprio aparelho (só http no mesmo IP)."""
    import http.client
    from urllib.parse import urlsplit
    try:
        parts = urlsplit(location)
        if parts.scheme != "http" or parts.hostname != ip or not _local_name_allowed(ip):
            return []
        connection = http.client.HTTPConnection(ip, parts.port or 80, timeout=timeout)
        try:
            connection.request("GET", (parts.path or "/") + (f"?{parts.query}" if parts.query else ""),
                               headers={"Connection": "close"})
            response = connection.getresponse()
            body = response.read(65536).decode("utf-8", "replace") if response.status == 200 else ""
        finally:
            connection.close()
    except (OSError, ValueError, http.client.HTTPException):
        return []
    found: list[tuple[str, str]] = []
    for key, value in _XML_FIELD.findall(body):
        item = ("announce.upnp." + key.lower(), _short(value))
        if item[1] and item not in found:
            found.append(item)
    return found[:12]


def announced_name(items: list[tuple[str, str]]) -> tuple[str, str] | None:
    """Melhor nome anunciado: NetBIOS, mDNS, depois UPnP (fabricante + modelo vence o nome amigável,
    que em roteador de operadora costuma ser genérico como "Internet Home Gateway Device")."""
    values = {}
    for kind, value in items:
        values.setdefault(kind, value)
    for kind, source in (("netbios.announcement", "NetBIOS"), ("announce.mdns.name", "mDNS")):
        if values.get(kind):
            return values[kind], source
    model = values.get("announce.upnp.modelname", "")
    maker = values.get("announce.upnp.manufacturer", "")
    if model:
        first = maker.split()[0] if maker.split() else ""
        name = model if not first or first.lower() in model.lower() else f"{first} {model}"
        return _short(name), "UPnP"
    if values.get("announce.upnp.friendlyname"):
        return values["announce.upnp.friendlyname"], "UPnP"
    return None

async def _probe_host(ip: str, global_limit: asyncio.Semaphore, ping_limit: asyncio.Semaphore,
                      host_limit: asyncio.Semaphore,
                      config: SentinelConfig = DEFAULT_CONFIG) -> ScanObservation:
    ping_task = asyncio.create_task(_ping(ip, ping_limit, config.scan.icmp_timeout_seconds))
    ports = list(config.scan.ports)
    try:
        outcomes = await asyncio.gather(*(
            _connect_port(ip, port, global_limit, host_limit, config.scan.connect_timeout_seconds)
            for port in ports
        ), return_exceptions=True)
    except asyncio.CancelledError:
        ping_task.cancel()
        await asyncio.gather(ping_task, return_exceptions=True)
        raise
    opened = [port for port, outcome in zip(ports, outcomes)
              if isinstance(outcome, tuple) and outcome[0]]
    tcp_responsive = any(isinstance(outcome, tuple) and outcome[1] for outcome in outcomes)
    tcp_timeouts = sum(outcome[2] for outcome in outcomes if isinstance(outcome, tuple))
    for port, outcome in zip(ports, outcomes):
        if isinstance(outcome, Exception):
            LOG.warning("Falha de sonda em %s:%d: %s", ip, port, outcome)
    active, os_hint, ttl, icmp_timeout = await ping_task
    hostname, hostname_source = (await _resolve_name(ip, config.scan.dns_timeout_seconds)
                                 if active or opened else ("Não identificado", ""))
    if active or opened:
        LOG.info("Resolução de nome de %s: %s (%s)", ip, hostname, hostname_source or "sem nome")
    methods = (["ICMP"] if active else [])
    if tcp_responsive:
        methods.append("TCP")
    return ScanObservation(ip=ip, icmp_reachable=active, operating_system_hint=os_hint,
                           ttl=ttl, hostname=hostname, hostname_source=hostname_source,
                           open_ports=opened,
                           tcp_ports_attempted=sorted(ports), discovery_methods=methods,
                           icmp_timeout=icmp_timeout, tcp_timeouts=tcp_timeouts)

async def _probe_host_safely(ip: str, global_limit: asyncio.Semaphore, ping_limit: asyncio.Semaphore,
                             host_limit: asyncio.Semaphore,
                             config: SentinelConfig = DEFAULT_CONFIG) -> ScanObservation:
    """Garante uma observação por endereço mesmo quando uma sonda lança erro inesperado."""
    try:
        return await _probe_host(ip, global_limit, ping_limit, host_limit, config)
    except Exception:
        LOG.exception("Falha não tratada durante a sondagem do host %s", ip)
        return ScanObservation(ip=ip, icmp_reachable=False,
                               error="Falha de coleta; detalhes no log técnico.")

async def _apply_announcements(by_ip: dict[str, ScanObservation], heard: dict[str, list[tuple[str, str]]],
                               timeout: float) -> None:
    """Junta os anúncios às observações; busca a descrição UPnP anunciada e usa o nome anunciado."""
    async def describe(ip: str, items: list[tuple[str, str]]) -> None:
        location = next((value for kind, value in items if kind == "announce.ssdp.location"), None)
        if location:
            try:
                extra = await asyncio.wait_for(asyncio.to_thread(fetch_upnp_description, ip, location, timeout),
                                               timeout=timeout + 1)
            except asyncio.TimeoutError:
                extra = []
            items.extend(item for item in extra if item not in items)
    await asyncio.gather(*(describe(ip, items) for ip, items in heard.items() if ip in by_ip))
    for ip, items in heard.items():
        observation = by_ip.get(ip)
        if observation is None:
            continue
        observation.announcements = list(items)
        name = announced_name(items)
        if name and observation.hostname == "Não identificado":
            observation.hostname, observation.hostname_source = name


async def _scan_async(network: ipaddress.IPv4Network, progress=None,
                      network_profile: NetworkInterface | None = None,
                      config: SentinelConfig = DEFAULT_CONFIG,
                      cancel_event: threading.Event | None = None) -> ScanSnapshot:
    scan_config = config.scan
    if network.num_addresses > scan_config.max_hosts:
        raise ValueError(f"O escopo contém {network.num_addresses} endereços e excede o limite configurado de {scan_config.max_hosts}.")
    addresses = [str(ip) for ip in (network.hosts() if network.num_addresses > 2 else network)]
    LOG.info("Início da auditoria; escopo=%s; endereços=%d; portas=%d; workers_hosts=%d; workers_tcp=%d",
             network, len(addresses), len(scan_config.ports), scan_config.host_workers, scan_config.tcp_workers)
    snapshot = ScanSnapshot(scope=str(network), started_at=datetime.now(timezone.utc).isoformat(),
                            addresses_scanned=len(addresses))
    if network_profile:
        snapshot.interface_name = network_profile.name
        snapshot.local_ipv4 = network_profile.ipv4
        snapshot.prefix_length = network_profile.prefix_length
        snapshot.gateway = network_profile.gateway
    LOG.info("BERGA SENTINEL — NETWORK DISCOVERY | interface=%s IPv4=%s/%s gateway=%s scope=%s",
             snapshot.interface_name or "não informada", snapshot.local_ipv4 or "não informada",
             snapshot.prefix_length if snapshot.prefix_length is not None else "?",
             snapshot.gateway or "não identificado", network)
    # Primeiro aproveita entradas locais de vizinhança já conhecidas. As sondas
    # ICMP/TCP seguintes também provocam resolução ARP natural em LAN Ethernet/Wi-Fi.
    try:
        initial_neighbors = (await asyncio.to_thread(read_neighbor_table, str(network))
                            if not (cancel_event and cancel_event.is_set()) else {})
    except Exception as exc:
        initial_neighbors = {}
        snapshot.discovery_errors.append(f"ARP inicial: {type(exc).__name__}: {exc}")
        LOG.exception("Falha na descoberta inicial via ARP")
    LOG.info("Método ARP (cache local inicial): %d host(s)", len(initial_neighbors))
    active_neighbors: dict[str, tuple[str, str]] = {}
    if (not (cancel_event and cancel_event.is_set()) and network_profile
            and network_profile.network == network and platform.system().lower() in {"windows", "linux"}):
        try:
            active_neighbors = await asyncio.to_thread(
                probe_arp_network, str(network), network_profile.ipv4, network_profile.name,
                scan_config.arp_workers, ARP_ROUNDS)
            initial_neighbors.update(active_neighbors)
        except (OSError, ValueError, RuntimeError) as exc:
            snapshot.discovery_errors.append(f"ARP ativo: {type(exc).__name__}: {exc}")
            LOG.exception("Sonda ARP ativa falhou; continuará com cache local, ICMP e TCP")
    else:
        LOG.info("ARP ativo não aplicável; serão usados cache local, ICMP e TCP")
    listener: asyncio.Task | None = None
    if (scan_config.passive_listen_seconds > 0 and network_profile and network_profile.network == network
            and not (cancel_event and cancel_event.is_set())):
        LOG.info("Escuta de anúncios na rede por %.0f s (mDNS, SSDP, WS-Discovery, LLMNR, NetBIOS)",
                 scan_config.passive_listen_seconds)
        listener = asyncio.create_task(asyncio.to_thread(
            listen_for_announcements, network, network_profile.ipv4,
            float(scan_config.passive_listen_seconds), cancel_event, 3,
            sorted(initial_neighbors, key=ipaddress.IPv4Address)))
    global_limit = asyncio.Semaphore(scan_config.tcp_workers)
    ping_limit = asyncio.Semaphore(scan_config.icmp_workers)
    done = 0
    cancelled = bool(cancel_event and cancel_event.is_set())
    try:
        # Process only one bounded host batch at a time; pending coroutine count is
        # bounded by host_workers × configured_ports rather than the full subnet.
        batch_size = max(1, min(scan_config.host_workers, len(addresses) or 1))
        for offset in range(0, len(addresses), batch_size):
            if cancel_event and cancel_event.is_set():
                cancelled = True
                break
            batch = addresses[offset:offset + batch_size]
            host_limits = {ip: asyncio.Semaphore(scan_config.tcp_workers_per_host) for ip in batch}
            tasks = [asyncio.create_task(
                _probe_host_safely(ip, global_limit, ping_limit, host_limits[ip], config), name=ip)
                for ip in batch]
            async def wait_for_cancellation():
                while cancel_event is not None and not cancel_event.is_set():
                    await asyncio.sleep(0.05)

            cancel_watcher = (asyncio.create_task(wait_for_cancellation(),
                                                 name="sentinel-cancel-watcher")
                              if cancel_event is not None else None)
            try:
                pending = set(tasks)
                while pending:
                    watched = pending | ({cancel_watcher} if cancel_watcher else set())
                    finished, _ = await asyncio.wait(watched, return_when=asyncio.FIRST_COMPLETED)
                    if cancel_watcher and cancel_watcher in finished:
                        cancelled = True
                        break
                    for task in finished:
                        if task is cancel_watcher:
                            continue
                        pending.discard(task)
                        observation = task.result()
                        done += 1
                        snapshot.observations.append(observation)
                        if observation.icmp_reachable or observation.discovery_methods:
                            LOG.info("Host respondeu às sondas: %s; métodos=%s; portas=%s", observation.ip,
                                     observation.discovery_methods, observation.open_ports)
                        else:
                            LOG.debug("Sem resposta às sondas configuradas: %s", observation.ip)
                        if progress:
                            try:
                                progress(done, len(addresses), observation.ip)
                            except Exception:
                                LOG.exception("Callback de progresso falhou; scanner continuará")
            finally:
                if cancel_watcher and not cancel_watcher.done():
                    cancel_watcher.cancel()
                for task in tasks:
                    if not task.done():
                        task.cancel()
                await asyncio.gather(*tasks, *([cancel_watcher] if cancel_watcher else []),
                                     return_exceptions=True)
            if cancelled:
                break
    except asyncio.CancelledError:
        cancelled = True
        raise
    snapshot.cancelled = cancelled
    if cancelled:
        snapshot.addresses_scanned = len(snapshot.observations)
        snapshot.notes.append("Auditoria cancelada pelo operador; resultados parciais não representam cobertura completa do escopo.")

    snapshot.observations.sort(key=lambda item: ipaddress.ip_address(item.ip))
    # Segunda chance ARP no fim: o ping e as conexões TCP podem ter acordado o
    # Wi-Fi de um celular que não respondeu às rodadas iniciais.
    silent = [item.ip for item in snapshot.observations
              if item.ip not in active_neighbors and not item.discovery_methods and not item.icmp_reachable]
    if (silent and not cancelled and network_profile and network_profile.network == network
            and platform.system().lower() in {"windows", "linux"}):
        try:
            late = await asyncio.to_thread(probe_arp_network, str(network), network_profile.ipv4,
                                           network_profile.name, scan_config.arp_workers, 2, 1.0, silent)
            active_neighbors.update(late)
            initial_neighbors.update(late)
            if late:
                LOG.info("Sonda ARP final encontrou %d host(s) que não tinham respondido", len(late))
        except (OSError, ValueError, RuntimeError) as exc:
            snapshot.discovery_errors.append(f"ARP final: {type(exc).__name__}: {exc}")
    # Quem só está no cache ARP ganha mais duas chances de ICMP com prazo maior:
    # Wi-Fi em economia de energia responde ao primeiro ping com atraso.
    cached = [item for item in snapshot.observations
              if item.ip in initial_neighbors and item.ip not in active_neighbors and not item.icmp_reachable]
    if cached and not cancelled:
        retry_timeout = max(1.5, scan_config.icmp_timeout_seconds)

        async def ping_again(item: ScanObservation):
            for _ in range(2):
                active, os_hint, ttl, _timeout = await _ping(item.ip, ping_limit, retry_timeout)
                if active:
                    item.icmp_reachable, item.operating_system_hint, item.ttl = True, os_hint, ttl
                    if "ICMP" not in item.discovery_methods:
                        item.discovery_methods.append("ICMP")
                    return
        await asyncio.gather(*(ping_again(item) for item in cached))
        LOG.info("Nova tentativa ICMP para %d entrada(s) só no cache: %d responderam", len(cached),
                 sum(item.icmp_reachable for item in cached))
    heard: dict[str, list[tuple[str, str]]] = {}
    if listener is not None:
        try:
            heard = await listener
        except Exception as exc:
            snapshot.discovery_errors.append(f"Escuta de anúncios: {type(exc).__name__}: {exc}")
            LOG.exception("Falha na escuta de anúncios; a varredura segue sem ela")
        LOG.info("Escuta de anúncios: %d aparelho(s) se anunciaram", len(heard))
        # Quem se anunciou está ligado agora: mais uma pergunta ARP confirma a presença.
        quiet = [ip for ip in heard if ip not in active_neighbors]
        if quiet and not cancelled and network_profile and platform.system().lower() in {"windows", "linux"}:
            try:
                found = await asyncio.to_thread(probe_arp_network, str(network), network_profile.ipv4,
                                                network_profile.name, scan_config.arp_workers, 2, 1.0, quiet)
                active_neighbors.update(found)
                initial_neighbors.update(found)
            except (OSError, ValueError, RuntimeError) as exc:
                snapshot.discovery_errors.append(f"ARP dos anunciantes: {type(exc).__name__}: {exc}")
    LOG.info("Enriquecendo inventário com tabela local de vizinhos após ICMP/TCP")
    neighbor_map = dict(initial_neighbors)
    if not cancelled:
        try:
            final_neighbors = await asyncio.to_thread(read_neighbor_table, str(network))
            for ip, entry in final_neighbors.items():
                if ip not in active_neighbors:
                    neighbor_map[ip] = entry
        except Exception as exc:
            snapshot.discovery_errors.append(f"ARP: {type(exc).__name__}: {exc}")
            LOG.exception("Falha consultando a tabela de vizinhos após as sondas")
    by_ip = {item.ip: item for item in snapshot.observations}
    hostname_lookups = []
    for ip, (mac, state) in neighbor_map.items():
        observation = by_ip.get(ip)
        if observation:
            observation.mac_address = mac
            observation.mac_state = state
            # Só resposta à sonda SendARP ou vizinhança atualmente Reachable
            # confirma presença ARP. Stale/Permanent permanecem como pista de cache.
            method = "ARP" if ip in active_neighbors or state.lower() == "reachable" else "ARP cache"
            if method not in observation.discovery_methods:
                observation.discovery_methods.append(method)
            if observation.hostname == "Não identificado":
                hostname_lookups.append((observation, ip))
            LOG.info("Vizinho ARP associado: ip=%s mac=%s estado=%s", ip, mac, state)
    dns_limit = asyncio.Semaphore(scan_config.dns_workers)
    async def resolve_arp_hostname(observation: ScanObservation, ip: str):
        async with dns_limit:
            observation.hostname, observation.hostname_source = await _resolve_name(
                ip, scan_config.dns_timeout_seconds)
    if hostname_lookups and not cancelled:
        await asyncio.gather(*(resolve_arp_hostname(observation, ip)
                               for observation, ip in hostname_lookups))
    if heard:
        await _apply_announcements(by_ip, heard, scan_config.fingerprint_timeout_seconds)
    if network_profile and network_profile.ipv4 in by_ip:
        local = by_ip[network_profile.ipv4]
        local.discovery_methods.append("LOCAL HOST")
        if network_profile.mac_address and local.mac_address == "Não identificado":
            local.mac_address = network_profile.mac_address
            local.mac_state = "Interface local"
        if local.hostname == "Não identificado":
            local.hostname = "LOCAL HOST"
    method_order = {"ARP": 0, "ICMP": 1, "TCP": 2, "LOCAL HOST": 3}
    for observation in snapshot.observations:
        observation.discovery_methods = sorted(set(observation.discovery_methods),
                                               key=lambda method: method_order.get(method, 99))
    snapshot.method_counts = {
        method: sum(method in observation.discovery_methods for observation in snapshot.observations)
        for method in ("ARP", "ICMP", "TCP", "LOCAL HOST", "ARP cache")
    }
    snapshot.timeout_counts = {
        "ICMP": sum(item.icmp_timeout for item in snapshot.observations),
        "TCP": sum(item.tcp_timeouts for item in snapshot.observations),
    }
    snapshot.discovery_errors.extend(
        f"{item.ip}: {item.error}" for item in snapshot.observations if item.error
    )

    snapshot.notes.extend([
        "A ausência de resposta não confirma que um host esteja desligado; ICMP e portas podem ser filtrados.",
        "A pista de sistema operacional usa heurística de TTL de ping e pode estar incorreta ou indisponível quando ICMP é filtrado.",
        "Entradas ARP em cache sem resposta ativa são listadas como não confirmadas e não contam como host ativo.",
        "O inventário lista respostas ICMP/TCP e vizinhos MAC observados; equipamentos silenciosos podem permanecer invisíveis.",
        "A classificação de fabricante depende de uma base OUI local; nenhum endereço MAC é enviado para serviços externos.",
    ])
    active_methods = {"ARP", "ICMP", "TCP", "LOCAL HOST"}
    responding = sum(bool(active_methods.intersection(item.discovery_methods))
                     for item in snapshot.observations)
    LOG.info("BERGA SENTINEL — NETWORK DISCOVERY %s | escopo=%s | endereços sondados=%d | hosts ativos=%d | entradas observadas=%d | por método=%s | timeouts=%s | erros=%d",
             "cancelada" if cancelled else "concluída",
             network, len(addresses), responding, len(snapshot.observations), snapshot.method_counts, snapshot.timeout_counts,
             len(snapshot.discovery_errors))
    return snapshot

def scan_network(scope: str | None = None, progress=None,
                 network_profile: NetworkInterface | None = None,
                 config: SentinelConfig = DEFAULT_CONFIG,
                 cancel_event: threading.Event | None = None) -> ScanSnapshot:
    """Sonda todos os endereços autorizados com concorrência global e por host limitada."""
    profile = network_profile
    if scope is None:
        profile = profile or detect_active_interface()
        scope = profile.scope
    network = validate_scope(scope, config.scan.max_hosts)
    if profile and profile.network != network:
        # Permite escopo manual autorizado, mas não atribui metadados de outra rede.
        profile = None
    return asyncio.run(_scan_async(network, progress, profile, config, cancel_event))
