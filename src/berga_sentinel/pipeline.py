"""Orquestra o fluxo Scanner → Inventário → Evidências → Regras → Risco."""

import logging
import threading
from datetime import datetime, timezone

from .config import DEFAULT_CONFIG, SentinelConfig
from .checks import collect_windows_evidence
from .evidence import collect_network_evidence
from .inventory import build_inventory
from .risk import classify_risks
from .rules import evaluate_rules
from .scanner import scan_network
from .network_interface import NetworkInterface

LOG = logging.getLogger(__name__)

def run_audit(scope: str, progress=None, on_stage=None, audit_id: str | None = None,
              network_profile: NetworkInterface | None = None,
              config: SentinelConfig = DEFAULT_CONFIG,
              cancel_event: threading.Event | None = None):
    def stage(name: str):
        LOG.info("Etapa da auditoria: %s", name)
        if on_stage:
            on_stage(name)

    stage("Scanner")
    snapshot = scan_network(scope, progress, network_profile, config, cancel_event)
    stage("Inventário")
    result = build_inventory(snapshot, audit_id)
    stage("Evidências")
    if not snapshot.cancelled and not (cancel_event and cancel_event.is_set()):
        collect_network_evidence(result, snapshot, config)
        if not (cancel_event and cancel_event.is_set()):
            windows_evidence = collect_windows_evidence()
            for evidence in windows_evidence:
                evidence.host_ip = result.local_ipv4 or "LOCAL HOST"
                evidence.technical_details.setdefault("scope", result.scope)
            result.evidence.extend(windows_evidence)
    stage("Regras")
    evaluate_rules(result, config)
    stage("Risco")
    classify_risks(result, config)
    result.notes.append("Severidade e pontuação são classificações heurísticas do Berga Sentinel; não equivalem a CVSS nem confirmam vulnerabilidade.")
    result.completed_at = datetime.now(timezone.utc).isoformat()
    result.cancelled = snapshot.cancelled or bool(cancel_event and cancel_event.is_set())
    LOG.info("Auditoria %s concluída: %d ativos, %d achados", result.audit_id,
             len(result.devices), sum(len(device.findings) for device in result.devices) + len(result.findings))
    return result


def upload_scan(audit_file, agent_config, runner=None) -> str:
    """Send auditoria-completa.json with the agent runner; returns a line for the audit log."""
    import json
    import subprocess
    import sys
    command = [sys.executable, "-B", "-m", "berga_sentinel.agent.runner", "--config", str(agent_config),
               "--send-network-scan", str(audit_file)]
    try:
        run = runner or subprocess.run
        completed = run(command, capture_output=True, text=True, timeout=90,
                        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        lines = [line for line in (completed.stdout or "").splitlines() if line.startswith("{")]
        outcome = json.loads(lines[-1]) if lines else {}
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        LOG.warning("Envio da varredura ao servidor falhou: %s", type(exc).__name__)
        return "Envio ao servidor falhou (não foi possível executar o agente). Os relatórios locais foram gerados normalmente."
    if completed.returncode == 0 and outcome.get("event") == "network_scan_sent":
        repeat = "" if outcome.get("created") else " (já estava no servidor)"
        return f"Envio ao servidor: {outcome.get('device_count')} dispositivos enviados{repeat}."
    LOG.warning("Envio da varredura ao servidor recusado: %s", outcome.get("error", "sem detalhe"))
    return (f"Envio ao servidor falhou ({outcome.get('error', 'sem detalhe')}). "
            "Os relatórios locais foram gerados normalmente.")


def scan_and_send_main(argv=None, *, detect=None, audit=None, upload=None, logs=None) -> int:
    """Headless scan of the active network, then upload with the local agent ([server] in the TOML).

    For a periodic task (for example every 15 minutes in the Windows Task Scheduler), so the
    dashboard knows which devices are online now. Only the last result is kept locally.
    """
    import argparse
    import json
    from pathlib import Path
    from .config import load_config
    from .logging_config import configure_logging
    from .network_interface import detect_active_interface
    from .reporting import write_audit_json
    parser = argparse.ArgumentParser(prog="berga_sentinel scan-and-send", description=scan_and_send_main.__doc__)
    parser.add_argument("--config", type=Path, required=True, help="berga-sentinel.toml with a [server] section")
    parser.add_argument("--output", type=Path, required=True, help="Folder for the last scan (ultima-varredura.json)")
    args = parser.parse_args(argv)
    try:
        if not args.config.is_file():
            raise ValueError("Configuração não encontrada")
        config = load_config(args.config)
        if not config.server.agent_config:
            raise ValueError("A seção [server] com agent_config é obrigatória")
        args.output.mkdir(parents=True, exist_ok=True)
        (logs or configure_logging)(args.output)  # berga-sentinel.log na pasta de saída, com rotação
        attempts = 3
        for attempt in range(1, attempts + 1):
            try:
                profile = (detect or detect_active_interface)()
                break
            except OSError:
                if attempt == attempts:
                    raise
                LOG.warning("Detecção da interface falhou (tentativa %d de %d); nova tentativa",
                            attempt, attempts)
        result = (audit or run_audit)(profile.scope, None, None, None, profile, config)
        if result.cancelled:
            raise ValueError("Varredura cancelada")
        target = args.output / "ultima-varredura.json"
        temporary = args.output / "ultima-varredura.json.tmp"
        write_audit_json(result, temporary)
        temporary.replace(target)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(json.dumps({"event": "network_scan_failed", "error": str(exc)}, ensure_ascii=False))
        return 1
    message = (upload or upload_scan)(target, config.server.agent_config)
    sent = message.startswith("Envio ao servidor:")
    print(json.dumps({"event": "network_scan_sent" if sent else "network_scan_not_sent", "scope": result.scope,
                      "devices": len(result.devices), "active": sum(d.is_active for d in result.devices),
                      "message": message}, ensure_ascii=False))
    return 0 if sent else 1
