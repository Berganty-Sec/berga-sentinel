"""Identificação protocolar não autenticada, sem comandos de alteração."""

import logging
import re
import struct
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

from .config import DEFAULT_CONFIG
from .models import Device, Evidence
from .service_catalog import BANNER_PORTS, COMMON_PORTS, HTTP_PORTS, HTTPS_PORTS

LOG = logging.getLogger(__name__)
MAX_FINGERPRINT_WORKERS = DEFAULT_CONFIG.scan.fingerprint_workers
FINGERPRINT_TIMEOUT = DEFAULT_CONFIG.scan.fingerprint_timeout_seconds
MAX_RESPONSE_BYTES = 4096

def _printable(data: bytes) -> str:
    text = data.decode("utf-8", errors="replace")
    text = "".join(character if character.isprintable() or character in "\r\n\t" else " " for character in text)
    return text.strip()[:512]

def _read_banner(device: Device, port: int, timeout: float = FINGERPRINT_TIMEOUT) -> list[Evidence]:
    results: list[Evidence] = []
    try:
        with socket.create_connection((device.ip, port), timeout=timeout) as connection:
            connection.settimeout(timeout)
            if port == 23:
                connection.sendall(b"\r\n")
            if port == 21:
                try:
                    greeting = _printable(connection.recv(2048))  # greeting FTP
                    if greeting:
                        results.append(Evidence("service.banner", greeting.splitlines()[0][:200],
                                                "Banner TCP em 21", confidence=0.8))
                    connection.sendall(b"FEAT\r\n")  # consulta de capacidade; não autentica nem altera estado
                    chunks = []
                    total = 0
                    # Exige o terminador da resposta multilinha para evitar conclusões
                    # a partir de uma resposta FEAT truncada.
                    while total < MAX_RESPONSE_BYTES:
                        chunk = connection.recv(min(1024, MAX_RESPONSE_BYTES - total))
                        if not chunk:
                            break
                        chunks.append(chunk)
                        total += len(chunk)
                        if b"211 End" in b"".join(chunks):
                            break
                    response = b"".join(chunks)
                    text = _printable(response)
                    if text:
                        results.append(Evidence("ftp.features", text, "Resposta à consulta FTP FEAT", confidence=0.85))
                except (OSError, TimeoutError):
                    pass
            else:
                try:
                    data = connection.recv(MAX_RESPONSE_BYTES)
                    if port == 23 and b"\xff" in data:
                        results.append(Evidence("service.telnet_protocol", "Negociação de opções Telnet recebida.",
                                                "Resposta ao protocolo Telnet", confidence=0.95))
                    product = _mysql_greeting(data) if port == 3306 else _vnc_greeting(data) if port == 5900 else ""
                    if product:
                        results.append(Evidence("service.product", product,
                                                f"Apresentação do serviço na porta {port}", confidence=0.9))
                    text = _printable(data) if port not in (3306, 5900) else ""
                    if text:
                        results.append(Evidence("service.banner", text, f"Banner TCP em {port}", confidence=0.8))
                except (OSError, TimeoutError):
                    pass
    except (OSError, TimeoutError) as exc:
        LOG.debug("Fingerprint de banner indisponível para %s:%d: %s", device.ip, port, exc)
    return _tag(results, port)


def _tag(results: list[Evidence], port: int) -> list[Evidence]:
    for item in results:
        item.technical_details.setdefault("port", port)
    return results


def _mysql_greeting(data: bytes) -> str:
    """Versão anunciada no pacote inicial do MySQL/MariaDB (antes de qualquer login)."""
    if len(data) < 6:
        return ""
    if data[4] == 0xFF:
        return "MySQL/MariaDB (recusou conexões deste computador)"
    if data[4] != 0x0A or b"\x00" not in data[5:]:
        return ""
    text = _printable(data[5:data.index(b"\x00", 5)])[:60]
    if not text:
        return ""
    if "mariadb" in text.lower():
        return "MariaDB " + text.removeprefix("5.5.5-").split("-MariaDB")[0]
    return "MySQL " + text


def _vnc_greeting(data: bytes) -> str:
    match = re.match(rb"RFB (\d{3})\.(\d{3})\n", data)
    return f"VNC (protocolo RFB {int(match.group(1))}.{int(match.group(2))})" if match else ""

MAX_HTTP_BYTES = 16384
HTTP_HEADERS_KEPT = ("server:", "www-authenticate:", "x-device-model:", "x-printer:", "x-powered-by:")


def _http_head(device: Device, port: int, use_tls: bool,
               timeout: float = FINGERPRINT_TIMEOUT) -> list[Evidence]:
    """Pede só a página inicial (GET /), como um navegador, e lê no máximo 16 KB.

    Guarda a linha de status, alguns cabeçalhos de identificação, o título da
    página e, em HTTPS, a versão TLS e os dados públicos do certificado. Nunca
    envia credenciais, cookies nem formulários.
    """
    results: list[Evidence] = []
    raw_socket = None
    try:
        raw_socket = socket.create_connection((device.ip, port), timeout=timeout)
        raw_socket.settimeout(timeout)
        connection = raw_socket
        if use_tls:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE  # apenas coleta de metadados, nunca envia credenciais
            connection = context.wrap_socket(raw_socket, server_hostname=device.hostname if device.hostname != "Não identificado" else device.ip)
            results.append(Evidence("tls.negotiated", f"{connection.version()} / {connection.cipher()[0] if connection.cipher() else 'cifra desconhecida'}", f"Handshake TLS na porta {port}", confidence=0.95))
            certificate = certificate_summary(connection.getpeercert(binary_form=True) or b"")
            if certificate:
                results.append(Evidence("tls.certificate", certificate.pop("text"), f"Certificado TLS na porta {port}",
                                        confidence=0.95, technical_details=certificate))
        request = f"GET / HTTP/1.0\r\nHost: {device.ip}\r\nUser-Agent: BergaSentinel-Audit\r\nAccept: text/html\r\nConnection: close\r\n\r\n".encode("ascii")
        connection.sendall(request)
        chunks, total = [], 0
        while total < MAX_HTTP_BYTES:
            chunk = connection.recv(min(4096, MAX_HTTP_BYTES - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if b"</title" in b"".join(chunks).lower():
                break
        response = b"".join(chunks)
        head, _, body = response.partition(b"\r\n\r\n")
        headers = _printable(head)
        if headers:
            status = headers.splitlines()[0] if headers.splitlines() else headers[:120]
            results.append(Evidence("http.head_response", status, f"GET / porta {port}", confidence=0.9))
            for header in headers.splitlines()[1:]:
                if header.lower().startswith(HTTP_HEADERS_KEPT):
                    key, value = header.split(":", 1)
                    results.append(Evidence(f"http.header.{key.lower()}", value.strip()[:200], f"Cabeçalho HTTP na porta {port}", confidence=0.85))
        title = page_title(body)
        if title:
            results.append(Evidence("http.title", title, f"Título da página inicial na porta {port}", confidence=0.85))
    except (OSError, TimeoutError, ssl.SSLError) as exc:
        LOG.debug("Fingerprint HTTP/TLS indisponível para %s:%d: %s", device.ip, port, exc)
    finally:
        if raw_socket:
            try:
                raw_socket.close()
            except OSError:
                pass
    return _tag(results, port)


def page_title(body: bytes) -> str:
    import html
    match = re.search(rb"<title[^>]*>(.*?)</title", body, re.IGNORECASE | re.DOTALL)
    if not match:
        return ""
    return " ".join(html.unescape(_printable(match.group(1))).split())[:120]


def _der(data: bytes, index: int) -> tuple[int, int, int]:
    """(tag, início do conteúdo, fim) de um elemento DER; ValueError se truncado."""
    if index + 2 > len(data):
        raise ValueError("DER truncado")
    tag, length = data[index], data[index + 1]
    index += 2
    if length & 0x80:
        count = length & 0x7F
        if not 0 < count <= 4 or index + count > len(data):
            raise ValueError("DER inválido")
        length = int.from_bytes(data[index:index + count], "big")
        index += count
    if index + length > len(data):
        raise ValueError("DER truncado")
    return tag, index, index + length


def _der_children(data: bytes, start: int, end: int) -> list[tuple[int, int, int]]:
    items, index = [], start
    while index < end:
        item = _der(data, index)
        items.append(item)
        index = item[2]
    return items


_NAME_OIDS = {b"\x55\x04\x03": "CN", b"\x55\x04\x0a": "O"}


def _der_name(data: bytes, start: int, end: int) -> dict[str, str]:
    name: dict[str, str] = {}
    for _, set_start, set_end in _der_children(data, start, end):
        for _, seq_start, seq_end in _der_children(data, set_start, set_end):
            parts = _der_children(data, seq_start, seq_end)
            if len(parts) == 2 and parts[0][0] == 0x06:
                key = _NAME_OIDS.get(data[parts[0][1]:parts[0][2]])
                if key and key not in name:
                    name[key] = " ".join(_printable(data[parts[1][1]:parts[1][2]]).split())[:100]
    return name


def _der_time(data: bytes, item: tuple[int, int, int]) -> datetime | None:
    tag, start, end = item
    text = data[start:end].decode("ascii", errors="replace")
    try:
        if tag == 0x17:
            return datetime.strptime(text, "%y%m%d%H%M%SZ").replace(tzinfo=timezone.utc)
        if tag == 0x18:
            return datetime.strptime(text, "%Y%m%d%H%M%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    return None


def certificate_summary(der: bytes, now: datetime | None = None) -> dict:
    """Dados públicos de um certificado X.509 (DER): titular, emissor e validade.

    Lido do próprio handshake TLS; sem validar cadeia, sem biblioteca externa.
    """
    try:
        _, cert_start, cert_end = _der(der, 0)
        _, tbs_start, tbs_end = _der_children(der, cert_start, cert_end)[0]
        fields = _der_children(der, tbs_start, tbs_end)
        if fields and fields[0][0] == 0xA0:  # versão explícita
            fields = fields[1:]
        issuer, validity, subject = fields[2], fields[3], fields[4]
        issuer_name = _der_name(der, issuer[1], issuer[2])
        subject_name = _der_name(der, subject[1], subject[2])
        times = _der_children(der, validity[1], validity[2])
        not_after = _der_time(der, times[1]) if len(times) == 2 else None
    except (ValueError, IndexError):
        return {}
    now = now or datetime.now(timezone.utc)
    self_signed = der[issuer[1]:issuer[2]] == der[subject[1]:subject[2]]
    expired = bool(not_after and not_after < now)
    holder = subject_name.get("CN") or subject_name.get("O") or "sem nome"
    text = f"Certificado de {holder}"
    text += "; autoassinado" if self_signed else f"; emitido por {issuer_name.get('O') or issuer_name.get('CN') or 'emissor sem nome'}"
    if not_after:
        text += f"; {'venceu' if expired else 'vence'} em {not_after.date().isoformat()}"
    return {"text": text[:200], "subject": holder, "self_signed": self_signed, "expired": expired,
            "not_after": not_after.isoformat() if not_after else ""}

def _probe_legacy_tls(device: Device, port: int, version: ssl.TLSVersion,
                      timeout: float = FINGERPRINT_TIMEOUT) -> Evidence | None:
    """Tests whether a TLS endpoint accepts a legacy protocol; no credentials are sent."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        context.minimum_version = version
        context.maximum_version = version
        context.set_ciphers("DEFAULT:@SECLEVEL=0")
        with socket.create_connection((device.ip, port), timeout=timeout) as raw:
            raw.settimeout(timeout)
            with context.wrap_socket(raw, server_hostname=device.ip) as secured:
                negotiated = secured.version() or version.name
                return Evidence("tls.legacy_version", negotiated,
                                f"Handshake TLS limitado a {version.name} na porta {port}", confidence=0.95,
                                technical_details={"port": port})
    except (OSError, ssl.SSLError, ValueError, TimeoutError):
        return None

def _probe_smb1(device: Device, timeout: float = FINGERPRINT_TIMEOUT) -> list[Evidence]:
    """Envia apenas uma negociação SMB sem autenticação, sem acesso a arquivos."""
    dialect = b"\x02NT LM 0.12\x00"
    smb_header = struct.pack("<4sBIBHH8sHHHHH", b"\xffSMB", 0x72, 0, 0x18, 0xC853,
                             0, bytes(8), 0, 0, 0, 0, 1)
    body = b"\x00" + struct.pack("<H", len(dialect)) + dialect
    payload = smb_header + body
    packet = b"\x00" + len(payload).to_bytes(3, "big") + payload
    try:
        with socket.create_connection((device.ip, 445), timeout=timeout) as connection:
            connection.settimeout(timeout)
            connection.sendall(packet)
            netbios = connection.recv(4)
            if len(netbios) != 4:
                return [Evidence("smb.smb1_probe", "Sem resposta completa à negociação SMB1.", "Negociação SMB sem autenticação", confidence=0.4)]
            length = int.from_bytes(netbios[1:], "big")
            response = bytearray()
            while len(response) < min(length, 2048):
                chunk = connection.recv(min(2048, length) - len(response))
                if not chunk:
                    break
                response.extend(chunk)
            if len(response) >= 35 and response[:4] == b"\xffSMB" and response[4] == 0x72:
                status = struct.unpack_from("<I", response, 5)[0]
                dialect_index = struct.unpack_from("<H", response, 33)[0]
                if status == 0 and dialect_index != 0xFFFF:
                    return [Evidence("smb.smb1_supported", f"Servidor aceitou o dialeto SMB1 (índice {dialect_index}).",
                                     "Negociação SMB sem autenticação, sem acesso a arquivos", confidence=0.99)]
            return [Evidence("smb.smb1_probe", "SMB1 não foi confirmado pela resposta observada.",
                             "Negociação SMB sem autenticação", confidence=0.65)]
    except (OSError, TimeoutError) as exc:
        LOG.debug("Negociação SMB1 não conclusiva em %s: %s", device.ip, exc)
        return [Evidence("smb.smb1_probe", f"Negociação SMB1 não conclusiva: {type(exc).__name__}.",
                         "Negociação SMB sem autenticação", confidence=0.35)]

# RDP: só o pedido de conexão X.224 (o mesmo primeiro pacote de qualquer cliente)
# pedindo TLS sem NLA. A resposta diz se o servidor exige NLA; não há login.
RDP_NEGOTIATION_REQUEST = bytes.fromhex("030000130ee00000000000" "0100080001000000")
RDP_FAILURES = {1: "exige TLS", 2: "só aceita a segurança RDP antiga, sem TLS e sem NLA",
                3: "sem certificado TLS", 5: "exige NLA (autenticação antes da sessão)",
                6: "exige TLS com autenticação do usuário"}


def _probe_rdp(device: Device, timeout: float = FINGERPRINT_TIMEOUT) -> list[Evidence]:
    try:
        with socket.create_connection((device.ip, 3389), timeout=timeout) as connection:
            connection.settimeout(timeout)
            connection.sendall(RDP_NEGOTIATION_REQUEST)
            data = connection.recv(64)
    except (OSError, TimeoutError) as exc:
        LOG.debug("Negociação RDP não conclusiva em %s: %s", device.ip, exc)
        return []
    if len(data) < 11 or data[0] != 3 or data[5] != 0xD0:
        return []
    if len(data) < 19:
        value, nla = "Servidor RDP antigo, sem negociação de segurança (sem NLA)", False
    elif data[11] == 0x02:
        selected = struct.unpack_from("<I", data, 15)[0]
        value, nla = ("Aceitou conexão com TLS sem exigir NLA" if selected == 1
                      else "Aceitou conexão sem exigir NLA"), False
    elif data[11] == 0x03:
        code = struct.unpack_from("<I", data, 15)[0]
        value, nla = f"Recusou TLS sem NLA: {RDP_FAILURES.get(code, f'código {code}')}", code in (5, 6)
        if code == 1:
            return []
    else:
        return []
    return _tag([Evidence("rdp.nla_required" if nla else "rdp.nla_not_required", value,
                          "Negociação RDP sem autenticação (pedido de conexão X.224)", confidence=0.9)], 3389)


def _probe_one(device: Device, port: int, timeout: float = FINGERPRINT_TIMEOUT) -> list[Evidence]:
    if port in HTTP_PORTS:
        return _http_head(device, port, False, timeout)
    if port in HTTPS_PORTS:
        results = _http_head(device, port, True, timeout)
        for version in (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1):
            evidence = _probe_legacy_tls(device, port, version, timeout)
            if evidence:
                results.append(evidence)
        return _tag(results, port)
    if port == 445:
        return _tag(_probe_smb1(device, timeout), 445)
    if port == 3389:
        return _probe_rdp(device, timeout)
    if port in BANNER_PORTS:
        return _read_banner(device, port, timeout)
    return []


PROBED_PORTS = HTTP_PORTS | HTTPS_PORTS | BANNER_PORTS | {445, 3389}
# Marcadores fechados de cada serviço, usados pelo servidor e pelas regras.
SERVICE_FLAGS = ("tls", "tls_legacy", "cert_self_signed", "cert_expired", "smb1", "rdp_nla_required",
                 "rdp_nla_not_required", "telnet", "ftp_no_tls")


def _ssh_product(banner: str) -> str:
    match = re.match(r"SSH-[\d.]+-([^\s]+)(?:\s+(.*))?", banner)
    if not match:
        return ""
    software, comment = match.group(1), (match.group(2) or "").strip()
    software = software.replace("_", " ", 1) if software.lower().startswith(("openssh_", "dropbear_")) else software
    if software.upper() == "ROSSSH":
        software = "MikroTik RouterOS SSH"
    return f"{software} ({comment.split('-')[0]})" if comment else software


def service_summaries(device: Device) -> list[dict]:
    """Resumo por porta aberta: nome do catálogo, produto e detalhe observados, marcadores.

    Só o que o próprio serviço anunciou; nada é deduzido de versão (sem CVE).
    """
    by_port: dict[int, list[Evidence]] = {}
    for item in device.evidence:
        port = item.technical_details.get("port") if isinstance(item.technical_details, dict) else None
        if isinstance(port, int):
            by_port.setdefault(port, []).append(item)
    summaries = []
    for port in sorted(set(device.open_ports)):
        items = by_port.get(port, [])
        kinds = {item.kind: item for item in items}
        product, details, flags = "", [], set()
        if "service.product" in kinds:
            product = kinds["service.product"].value
        banner = kinds.get("service.banner")
        if banner and not product:
            first = banner.value.splitlines()[0] if banner.value else ""
            product = _ssh_product(first) if port == 22 else first.removeprefix("220 ").removeprefix("+OK ").removeprefix("* OK ")[:80]
        if "http.header.server" in kinds and not product:
            product = kinds["http.header.server"].value
        if "http.title" in kinds:
            details.append(f"Página: {kinds['http.title'].value}")
        if "http.header.www-authenticate" in kinds:
            details.append("Pede login na página inicial")
        if "tls.negotiated" in kinds:
            flags.add("tls")
            details.append(kinds["tls.negotiated"].value.split(" / ")[0])
        if "tls.legacy_version" in kinds:
            flags.add("tls_legacy")
        certificate = kinds.get("tls.certificate")
        if certificate:
            details.append(certificate.value)
            if certificate.technical_details.get("self_signed"):
                flags.add("cert_self_signed")
            if certificate.technical_details.get("expired"):
                flags.add("cert_expired")
        if "smb.smb1_supported" in kinds:
            flags.add("smb1")
            details.append("Aceita SMBv1")
        for kind, flag in (("rdp.nla_required", "rdp_nla_required"), ("rdp.nla_not_required", "rdp_nla_not_required")):
            if kind in kinds:
                flags.add(flag)
                details.append(kinds[kind].value)
        if "service.telnet_protocol" in kinds:
            flags.add("telnet")
        if "ftp.features" in kinds and "AUTH TLS" not in kinds["ftp.features"].value.upper():
            flags.add("ftp_no_tls")
        summaries.append({"port": port, "name": COMMON_PORTS.get(port, ""), "product": " ".join(product.split())[:80],
                          "detail": "; ".join(details)[:200], "flags": sorted(flags)})
    return summaries

def collect_service_fingerprints(devices: list[Device], max_workers: int = MAX_FINGERPRINT_WORKERS,
                                 timeout: float = FINGERPRINT_TIMEOUT) -> None:
    jobs = [(device, port) for device in devices for port in device.open_ports
            if port in PROBED_PORTS]
    LOG.info("Coletando fingerprints não autenticados para %d serviço(s)", len(jobs))
    if not jobs:
        return
    workers = max(1, min(max_workers, len(jobs)))
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="sentinel-fingerprint") as pool:
        # Submit bounded batches so a large inventory cannot leave every probe
        # job queued in the executor at once.
        for offset in range(0, len(jobs), workers * 2):
            batch = jobs[offset:offset + workers * 2]
            futures = {pool.submit(_probe_one, device, port, timeout): (device, port)
                       for device, port in batch}
            for future in as_completed(futures):
                device, port = futures[future]
                try:
                    findings = future.result()
                    for evidence in findings:
                        evidence.host_ip = device.ip
                    device.evidence.extend(findings)
                except Exception:
                    LOG.exception("Falha ao obter fingerprint de %s:%d", device.ip, port)
