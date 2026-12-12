"""Normaliza observações do scanner como evidências atribuídas aos ativos."""

from .models import AuditResult, Evidence, ScanSnapshot
from .config import DEFAULT_CONFIG, SentinelConfig
from .fingerprints import classify_device, identification_basis, infer_operating_system
from .service_fingerprint import collect_service_fingerprints, service_summaries
from .service_catalog import COMMON_PORTS

ANNOUNCEMENT_SOURCES = {
    "mdns": "Anúncio mDNS/DNS-SD do aparelho", "ssdp": "Anúncio SSDP/UPnP do aparelho",
    "wsd": "Mensagem WS-Discovery do aparelho", "llmnr": "Pergunta LLMNR feita pelo aparelho",
    "upnp": "Descrição UPnP publicada pelo aparelho", "announcement": "Nome NetBIOS anunciado em broadcast",
}


def collect_network_evidence(result: AuditResult, snapshot: ScanSnapshot,
                             config: SentinelConfig = DEFAULT_CONFIG) -> None:
    by_ip = {device.ip: device for device in result.devices}
    for observation in snapshot.observations:
        device = by_ip.get(observation.ip)
        if device is None:
            continue
        if observation.icmp_reachable:
            device.evidence.append(Evidence(
                kind="icmp.reachable", value="Host respondeu a uma sondagem ICMP.",
                source="ICMP echo", confidence=0.9, host_ip=observation.ip,
                technical_details={"ttl": observation.ttl} if observation.ttl is not None else {},
            ))
        if observation.operating_system_hint != "Não identificado":
            device.evidence.append(Evidence(
                kind="os.ttl_hint", value=f"TTL observado={observation.ttl}; pista={observation.operating_system_hint}",
                source="Inferência heurística baseada no TTL de ICMP", confidence=0.35,
                host_ip=observation.ip, technical_details={"ttl": observation.ttl or 0},
            ))
        if observation.hostname != "Não identificado":
            device.evidence.append(Evidence(
                kind={"NetBIOS": "netbios.name", "mDNS": "mdns.name", "UPnP": "upnp.name"}.get(
                    observation.hostname_source, "dns.reverse_name"),
                value=observation.hostname,
                source={"NetBIOS": "Nome NetBIOS anunciado pelo aparelho",
                        "mDNS": "Nome mDNS anunciado pelo aparelho",
                        "UPnP": "Nome UPnP anunciado pelo aparelho"}.get(
                    observation.hostname_source, "Resolução DNS reversa"),
                confidence=0.65 if observation.hostname_source in ("", "DNS reverso") else 0.8,
                host_ip=observation.ip,
            ))
        if observation.mac_address != "Não identificado":
            device.evidence.append(Evidence(
                kind="network.mac_address", value=observation.mac_address,
                source=f"Tabela local de vizinhos ARP ({observation.mac_state})", confidence=0.9,
                host_ip=observation.ip, technical_details={"neighbor_state": observation.mac_state},
            ))
        for kind, value in observation.announcements:
            device.evidence.append(Evidence(
                kind=kind, value=value, source=ANNOUNCEMENT_SOURCES.get(kind.split(".")[1] if "." in kind else kind,
                                                                        "Anúncio na rede local"),
                confidence=0.8, host_ip=observation.ip,
            ))
        for port in observation.open_ports:
            service = COMMON_PORTS.get(port, "serviço desconhecido")
            device.services[port] = service
            device.evidence.append(Evidence(
                kind="tcp.open_port", value=f"TCP/{port} respondeu ({service}).",
                source="Conexão TCP", confidence=0.95, host_ip=observation.ip,
                technical_details={"protocol": "tcp", "port": port, "catalog_label": service},
            ))
    collect_service_fingerprints(result.devices, config.scan.fingerprint_workers,
                                 config.scan.fingerprint_timeout_seconds)
    for device in result.devices:
        device.service_details = service_summaries(device)
        system, confidence, reasons = infer_operating_system(device)
        if system:
            device.operating_system, device.operating_system_confidence = system, confidence
            device.attribute_provenance["operating_system"] = {
                "method": "Pontuação de evidências observadas: " + "; ".join(reasons),
                "observed_at": device.collected_at, "confidence": confidence,
            }
        elif device.operating_system != "Não identificado":
            device.operating_system_confidence = 0.35  # só o TTL do ping, pista fraca
        classify_device(device)
        device.identification_basis = identification_basis(device)
        device.attribute_provenance["device_type"] = {
            "method": "Inferência por OUI, hostname e serviços observados",
            "observed_at": device.collected_at,
            "confidence": device.device_type_confidence,
        }
