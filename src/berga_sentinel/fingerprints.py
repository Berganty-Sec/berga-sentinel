"""Classificação prudente de tipo de ativo a partir de evidências coletadas."""

import re

from .models import Device
from .service_catalog import LIKELY_PRINTER_PORTS, WINDOWS_PORTS

MOBILE_VENDOR_HINTS = ("samsung", "xiaomi", "google", "motorola", "oneplus", "oppo", "vivo", "huawei", "hon hai")
ANDROID_NAME_HINTS = ("android", "galaxy", "redmi", "xiaomi", "poco", "pixel", "moto", "oneplus")
APPLE_MOBILE_NAME_HINTS = ("iphone", "ipad")
PRINTER_VENDOR_HINTS = ("hewlett", "hp inc", "brother", "canon", "epson", "lexmark", "xerox", "ricoh", "kyocera", "konica")

def is_private_mac(mac_address: str) -> bool:
    """MAC administrado localmente (bit 0x02 do primeiro octeto), típico de MAC aleatório."""
    compact = "".join(c for c in mac_address.lower() if c in "0123456789abcdef")
    return len(compact) == 12 and bool(int(compact[:2], 16) & 0x02) and not int(compact[:2], 16) & 0x01


# Fabricantes de placa-mãe, notebook ou placa de rede de PC: um MAC com estes
# prefixos quase sempre é um computador (Windows na maioria das redes de escritório).
PC_VENDOR_HINTS = ("giga-byte", "gigabyte", "asustek", "micro-star", "asrock", "intel corporate", "dell",
                   "lenovo", "acer", "liteon", "quanta", "compal", "wistron", "pegatron", "elitegroup",
                   "azurewave", "clevo", "positivo", "realtek semiconductor")
# Fabricantes de roteador, ponto de acesso, ONT de operadora ou switch.
ROUTER_VENDOR_HINTS = ("tp-link", "intelbras", "mercusys", "d-link", "tenda", "zte", "arris", "technicolor",
                       "sagemcom", "askey", "mitrastar", "fiberhome", "nokia shanghai", "ubiquiti", "mikrotik",
                       "routerboard", "cisco", "netgear", "juniper", "aruba", "ruckus", "cambium", "zyxel",
                       "linksys", "belkin", "eero", "edimax", "comfast", "multilaser", "greatek", "huawei")
# Nome padrão que o Windows dá ao instalar (DESKTOP-XXXXXXX, LAPTOP-XXXXXXXX).
WINDOWS_DEFAULT_NAME = ("desktop-", "laptop-", "win-")
PRINTER_ANNOUNCEMENTS = ("_ipp._tcp", "_ipps._tcp", "_printer._tcp", "_pdl-datastream._tcp", "_uscan._tcp",
                         "printdevicetype", "scandevicetype", "urn:schemas-upnp-org:device:printer")
ROUTER_ANNOUNCEMENTS = ("internetgatewaydevice", "wandevice", "wanconnectiondevice", "wfadevice",
                        "lanconnectiondevice", "wlanaccesspoint")
# Serviços que só aparelhos Apple anunciam (Continuidade, Handoff, sincronização).
APPLE_ANNOUNCEMENTS = ("_companion-link._tcp", "_rdlink._tcp", "_apple-mobdev2._tcp")
MEDIA_ANNOUNCEMENTS = ("_googlecast._tcp", "_airplay._tcp", "_raop._tcp", "device:mediarenderer", "dial-multiscreen-org:device")
WINDOWS_ANNOUNCEMENTS = ("microsoft-windows", "pub:computer", "netbios.announcement", "wsd.probe", "llmnr")


def _announcements(device: Device, questions: bool = False) -> str:
    """Texto das evidências de anúncio na rede (mDNS, SSDP, WS-Discovery, LLMNR, NetBIOS).

    Perguntas mDNS ficam de fora por padrão: quem procura impressora não é impressora.
    """
    return "\n".join(f"{item.kind} {item.value}".lower() for item in device.evidence
                     if item.kind.startswith(("announce.", "netbios."))
                     and (questions or item.kind != "announce.mdns.query"))


def _set(device: Device, kind: str, confidence: float) -> None:
    device.device_type, device.device_type_confidence = kind, confidence


def classify_device(device: Device) -> None:
    """Preenche tipo estimado e confiança sem substituir hostname ou MAC observado.

    Ordem: evidência forte (portas, serviços anunciados, papel de gateway, nome
    padrão do Windows) antes de pistas fracas (fabricante do MAC). Um Windows com
    firewall ligado não responde a ping nem a portas, mas ainda anuncia o próprio
    nome (NetBIOS/LLMNR/WS-Discovery) e tem MAC de placa-mãe ou notebook.
    """
    vendor = device.mac_vendor.lower()
    hostname = device.hostname.lower()
    system = device.operating_system.lower()
    evidence_text = " ".join(item.value.lower() for item in device.evidence)
    announced = _announcements(device)
    ports = set(device.open_ports)
    printer_vendor = any(word in vendor for word in PRINTER_VENDOR_HINTS)
    windows_said = ("windows" in system or ports.intersection(WINDOWS_PORTS)
                    or any(word in announced for word in WINDOWS_ANNOUNCEMENTS[:3])
                    or re.search(r"^announce\.ssdp\.(server|user-agent) .*windows", announced, re.M))
    if device.role == "Gateway":
        # O roteador pode ter porta de impressão (USB) ou anunciar serviços; o papel vence.
        _set(device, "Roteador (gateway da rede)", 0.95)
    elif ports.intersection(LIKELY_PRINTER_PORTS) or any(word in announced for word in PRINTER_ANNOUNCEMENTS):
        _set(device, "Impressora de rede provável", 0.95 if printer_vendor else 0.85)
    elif windows_said or hostname.startswith(WINDOWS_DEFAULT_NAME):
        _set(device, "Windows provável", 0.9 if "windows" in system or "microsoft-windows" in announced
             or "pub:computer" in announced else 0.8)
    elif any(word in announced for word in MEDIA_ANNOUNCEMENTS):
        _set(device, "TV ou aparelho de mídia provável", 0.8)
    elif any(word in hostname for word in APPLE_MOBILE_NAME_HINTS):
        _set(device, "iPhone ou iPad provável", 0.85)
    elif any(word in _announcements(device, questions=True) for word in APPLE_ANNOUNCEMENTS):
        _set(device, "Aparelho Apple provável (iPhone, iPad ou Mac)", 0.75)
    elif any(word in hostname for word in ANDROID_NAME_HINTS) or (
            any(word in vendor for word in MOBILE_VENDOR_HINTS) and not ports.intersection(WINDOWS_PORTS)):
        _set(device, "Android provável", 0.9 if any(word in hostname for word in ANDROID_NAME_HINTS) else 0.65)
    elif any(word in announced for word in ROUTER_ANNOUNCEMENTS):
        _set(device, "Roteador ou ponto de acesso Wi-Fi provável", 0.85)
    elif printer_vendor or any(word in evidence_text for word in PRINTER_VENDOR_HINTS):
        _set(device, "Impressora de rede provável", 0.65)
    elif is_private_mac(device.mac_address) and not ports.intersection(WINDOWS_PORTS):
        # Android, iOS e Windows 10+ usam MAC aleatório por rede Wi-Fi; sem portas de
        # Windows, um celular ou tablet é o caso mais comum.
        _set(device, "Celular ou tablet provável (MAC privado)", 0.55)
    elif any(word in announced for word in WINDOWS_ANNOUNCEMENTS):
        # LLMNR e sondas WS-Discovery partem quase sempre do Windows (Linux com
        # systemd-resolved também fala LLMNR, por isso a confiança é menor).
        _set(device, "Windows provável", 0.7)
    elif "linux" in system or "unix" in system:
        _set(device, "Linux/Unix provável", 0.75)
    elif any(word in vendor for word in ROUTER_VENDOR_HINTS):
        _set(device, "Roteador ou ponto de acesso Wi-Fi provável",
             0.75 if ports.intersection({53, 80, 443, 8080, 8443}) else 0.6)
    elif any(word in vendor for word in PC_VENDOR_HINTS):
        # Sem resposta a sondas e com MAC de placa-mãe/notebook: típico de Windows
        # com firewall ligado (perfil de rede Pública).
        _set(device, "Computador provável (Windows com firewall)" if not device.open_ports
             else "Computador provável", 0.6)
    else:
        _set(device, "Dispositivo de rede não classificado", 0.25)

def _evidence(device: Device, kind: str) -> list[str]:
    return [item.value for item in device.evidence if item.kind == kind and item.value]


def infer_operating_system(device: Device) -> tuple[str, float, list[str]]:
    """Pontua sistemas candidatos com evidências observadas; ("", 0, []) sem base suficiente.

    Cada pista soma peso ao candidato e vira uma frase de "por quê". Só devolve um
    sistema quando o melhor soma pelo menos 0,45 e fica 0,15 acima do segundo:
    sem evidência suficiente o campo fica como estava (nunca se inventa sistema).
    """
    scores: dict[str, float] = {}
    reasons: dict[str, list[str]] = {}

    def add(system: str, weight: float, reason: str) -> None:
        scores[system] = scores.get(system, 0.0) + weight
        reasons.setdefault(system, []).append(reason)

    ports = set(device.open_ports)
    hostname = device.hostname.lower()
    vendor = device.mac_vendor.lower()
    announced = _announcements(device, questions=True)
    smb_ports = sorted(ports & {135, 139, 445})
    if smb_ports:
        add("Windows", min(0.45, 0.2 * len(smb_ports)), f"Portas de compartilhamento Windows abertas ({', '.join(map(str, smb_ports))})")
    if ports & {5985, 5986}:
        add("Windows", 0.35, "WinRM (gerência remota do Windows) respondeu")
    if _evidence(device, "rdp.nla_required") or _evidence(device, "rdp.nla_not_required"):
        add("Windows", 0.3, "Respondeu à negociação de Área de Trabalho Remota (RDP)")
    elif 3389 in ports:
        add("Windows", 0.15, "Porta 3389 (Área de Trabalho Remota) aberta")
    if hostname.startswith(WINDOWS_DEFAULT_NAME):
        add("Windows", 0.4, f"Nome padrão de instalação do Windows ({device.hostname})")
    if "microsoft-windows" in announced or "pub:computer" in announced:
        add("Windows", 0.4, "Anunciou-se como computador Windows (WS-Discovery)")
    elif "llmnr" in announced:
        add("Windows", 0.15, "Fez perguntas LLMNR (comum no Windows)")
    for server in _evidence(device, "http.header.server"):
        if re.search(r"microsoft-(iis|httpapi)", server, re.I):
            add("Windows", 0.4, f"Servidor web da Microsoft ({server})")
    for banner in _evidence(device, "service.banner"):
        lowered = banner.lower()
        if lowered.startswith("ssh-"):
            distro = next((name for name in ("Ubuntu", "Debian", "Raspbian", "CentOS", "Red Hat", "Fedora", "FreeBSD")
                           if name.lower() in lowered), "")
            if "rosssh" in lowered:
                add("RouterOS (MikroTik)", 0.6, "SSH do MikroTik RouterOS")
            elif "dropbear" in lowered:
                add("Linux embarcado", 0.5, "SSH Dropbear (comum em roteadores e câmeras)")
            elif distro == "FreeBSD":
                add("FreeBSD", 0.6, f"SSH anuncia {distro}")
            elif distro:
                add(f"Linux ({distro})", 0.6, f"SSH anuncia {distro}")
            elif "openssh" in lowered and "windows" in lowered:
                add("Windows", 0.4, "OpenSSH para Windows")
            elif "openssh" in lowered:
                add("Linux", 0.3, "OpenSSH sem indicação de Windows")
    if 8291 in ports:
        add("RouterOS (MikroTik)", 0.5, "Porta 8291 (Winbox do MikroTik) aberta")
    if any(word in hostname for word in APPLE_MOBILE_NAME_HINTS):
        add("iOS", 0.6, f"Nome de iPhone ou iPad ({device.hostname})")
    elif any(word in hostname for word in ("macbook", "imac", "mac-mini", "macmini")):
        add("macOS", 0.6, f"Nome de Mac ({device.hostname})")
    if any(word in announced for word in APPLE_ANNOUNCEMENTS):
        add("iOS ou macOS", 0.4, "Anuncia serviços exclusivos da Apple")
    if "apple" in vendor:
        add("iOS ou macOS", 0.3, "Placa de rede da Apple")
    if any(word in hostname for word in ANDROID_NAME_HINTS):
        add("Android", 0.6, f"Nome típico de Android ({device.hostname})")
    if 5555 in ports:
        add("Android", 0.25, "Porta 5555 (depuração Android) aberta")
    ttl_hint = _evidence(device, "os.ttl_hint")
    if ttl_hint:
        family = ("Windows" if "Windows" in ttl_hint[0] else "Linux" if "Linux" in ttl_hint[0] else "")
        if family:
            add(family, 0.15, f"TTL do ping típico de {family} ({ttl_hint[0].split(';')[0]})")
    # Agrupa variantes: "Linux (Ubuntu)" também conta como Linux; Apple genérico soma aos dois.
    for name in list(scores):
        if name.startswith("Linux (") and "Linux" in scores:
            scores[name] += scores.pop("Linux")
            reasons[name] += reasons.pop("Linux")
    if "iOS ou macOS" in scores:
        for name in ("iOS", "macOS"):
            if name in scores:
                scores[name] += scores.pop("iOS ou macOS")
                reasons[name] += reasons.pop("iOS ou macOS")
                break
    if not scores:
        return "", 0.0, []
    ranked = sorted(scores.items(), key=lambda item: item[1], reverse=True)
    best, score = ranked[0]
    runner_up = ranked[1][1] if len(ranked) > 1 else 0.0
    if score < 0.45 or score - runner_up < 0.15:
        return "", 0.0, []
    return best, round(min(0.95, score), 2), reasons[best][:6]


def identification_basis(device: Device) -> list[str]:
    """Fatos observados (não deduções) que sustentam nome, tipo e sistema; no máximo 8."""
    facts: list[str] = []

    def add(text: str) -> None:
        text = " ".join(text.split())[:160]
        if text and text not in facts and len(facts) < 8:
            facts.append(text)

    maker = _evidence(device, "announce.upnp.manufacturer")
    model = _evidence(device, "announce.upnp.modelname") or _evidence(device, "announce.mdns.model")
    if maker or model:
        add(f"Anuncia fabricante/modelo: {' '.join((maker[:1] + model[:1]))}")
    for kind, label in (("netbios.name", "Nome NetBIOS"), ("mdns.name", "Nome mDNS"), ("upnp.name", "Nome UPnP"),
                        ("dns.reverse_name", "Nome no DNS")):
        for value in _evidence(device, kind)[:1]:
            add(f"{label}: {value}")
    services = sorted({value for value in _evidence(device, "announce.mdns.service")})[:4]
    if services:
        add(f"Serviços anunciados: {', '.join(services)}")
    for detail in device.service_details:
        if detail.get("product"):
            add(f"Porta {detail['port']}: {detail['product']}")
    for title in _evidence(device, "http.title")[:1]:
        add(f"Página web: {title}")
    if device.open_ports:
        add(f"Portas abertas: {', '.join(map(str, sorted(device.open_ports)[:12]))}")
    if device.mac_vendor and not device.mac_vendor.startswith(("Não identificado", "MAC ", "Fabricante ")):
        add(f"Fabricante da placa de rede: {device.mac_vendor}")
    elif device.mac_address != "Não identificado" and is_private_mac(device.mac_address):
        add("MAC privado (aleatório), típico de celular ou notebook moderno")
    return facts


def client_display_name(device: Device) -> str:
    if device.is_local:
        return "LOCAL HOST"
    if device.hostname != "Não identificado":
        return device.hostname
    return f"{device.device_type} ({device.ip})"


def client_device_type(device: Device) -> str:
    """Traduz a classificação técnica provável para uma descrição curta ao cliente."""
    return {
        "Windows provável": "Computador Windows",
        "Android provável": "Celular ou tablet Android",
        "iPhone ou iPad provável": "iPhone ou iPad",
        "Celular ou tablet provável (MAC privado)": "Celular ou tablet",
        "Impressora de rede provável": "Impressora de rede",
        "Linux/Unix provável": "Dispositivo Linux/Unix",
        "Roteador (gateway da rede)": "Roteador da rede",
        "Roteador ou ponto de acesso Wi-Fi provável": "Roteador ou ponto de acesso Wi-Fi",
        "Computador provável (Windows com firewall)": "Computador (provavelmente Windows)",
        "Computador provável": "Computador",
        "TV ou aparelho de mídia provável": "TV ou aparelho de mídia",
        "Aparelho Apple provável (iPhone, iPad ou Mac)": "iPhone, iPad ou Mac",
        "Dispositivo de rede não classificado": "Outro dispositivo de rede",
    }.get(device.device_type, device.device_type)
