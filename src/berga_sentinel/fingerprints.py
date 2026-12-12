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
