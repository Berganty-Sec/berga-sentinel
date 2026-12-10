"""Built-in evidence rules; each plugin rule is independently registered."""

from __future__ import annotations

from .config import DEFAULT_CONFIG, SentinelConfig
from .models import AuditResult, Device, Evidence, Finding
from .rule_engine import RuleEvaluator, RuleRegistry

DEFAULT_RULES = RuleRegistry()


def _finding(title: str, recommendation: str, category: str, score: int,
             evidence: Evidence, justification: str, rule_id: str,
             context: dict[str, str | int | float | bool] | None = None) -> Finding:
    return Finding(
        title=title,
        severity="Informativa",
        evidence=evidence.value,
        recommendation=recommendation,
        category=category,
        risk_score=score,
        confidence=evidence.confidence,
        context=dict(context or {}),
        rule_id=rule_id,
        justification=justification,
    )


def _context(device: Device | None, **extra: str | int | float | bool) -> dict[str, str | int | float | bool]:
    values: dict[str, str | int | float | bool] = dict(extra)
    if device:
        values.update({"asset_type": device.device_type, "asset_criticality": device.criticality})
    return values


def _telnet(_result: AuditResult, device: Device | None, evidence: Evidence):
    yield _finding(
        "Protocolo Telnet confirmado e acessível",
        "Desative Telnet quando não for necessário; prefira administração por SSH ou canal protegido.",
        "Protocolo administrativo em texto claro", 62, evidence,
        "A resposta confirmou negociação Telnet; nenhuma autenticação foi tentada.",
        "protocol.telnet.cleartext",
        _context(device, exposure="Acessível a partir do notebook na rede auditada",
                 service_expected_for_role=False if device and device.device_type in (
                     "Impressora de rede provável", "Android provável") else "unknown"),
    )


def _smb1(_result: AuditResult, device: Device | None, evidence: Evidence):
    yield _finding(
        "Servidor SMBv1 aceitou negociação",
        "Confirme dependências legadas e desative SMBv1 conforme a política do cliente, usando mudança controlada.",
        "Protocolo legado confirmado", 72, evidence,
        "A negociação SMB sem autenticação foi aceita; nenhum login ou acesso a arquivo ocorreu.",
        "protocol.smb1.accepted",
        _context(device, exposure="Negociação SMB acessível na rede auditada"),
    )


def _legacy_tls(_result: AuditResult, device: Device | None, evidence: Evidence):
    yield _finding(
        f"Endpoint TLS aceita {evidence.value}",
        "Revise compatibilidade e desabilite versões TLS legadas onde não forem necessárias.",
        "Protocolo criptográfico legado", 58, evidence,
        "Handshake limitado à versão indicada foi concluído sem enviar credenciais.",
        "protocol.tls.legacy",
        _context(device, exposure="Handshake TLS acessível na rede auditada"),
    )


def _ftp_features(_result: AuditResult, device: Device | None, evidence: Evidence):
    response = evidence.value.lower()
    if "211 end" not in response or "auth tls" in response:
        return
    yield _finding(
        "Servidor FTP não anunciou AUTH TLS na resposta FEAT",
        "Confirme a política de criptografia do serviço; a resposta FEAT isolada não prova que TLS esteja indisponível.",
        "Configuração de serviço a validar", 34, evidence,
        "A resposta FTP FEAT completa não continha AUTH TLS; isso não confirma a configuração de todos os modos do servidor.",
        "service.ftp.tls_not_advertised",
        _context(device, exposure="Acessível a partir do notebook na rede auditada",
                 tls_support_advertised=False),
    )


WINDOWS_RULES: dict[str, tuple[str, int, str, str]] = {
    "windows.firewall.disabled_profiles": (
        "Firewall do Windows desabilitado em perfis", 55,
        "Revise as políticas do cliente e habilite os perfis de firewall que deveriam estar ativos.",
        "O coletor local reportou um ou mais perfis desabilitados.",
    ),
    "windows.defender.antivirus_enabled": (
        "Microsoft Defender não reporta antivírus ativo", 70,
        "Confirme qual antivírus está aprovado pela organização; um antivírus de terceiros pode explicar este estado.",
        "O estado recebido foi false; a presença de outro antivírus ainda precisa ser verificada.",
    ),
    "windows.updates.pending_count": (
        "Atualizações de software pendentes detectadas", 45,
        "Revise as atualizações disponíveis conforme a política de mudança do cliente.",
        "A coleta encontrou atualizações oferecidas pelo Windows Update Agent, sem inferir criticidade ou CVEs.",
    ),
    "windows.uac.enable_lua": (
        "UAC desabilitado", 65,
        "Revise a política local de UAC e mantenha-a habilitada conforme a política do cliente.",
        "O valor EnableLUA recebido foi false.",
    ),
}


# Windows hardening controls (agent schema 1.1). The agent evidence importer derives
# one condition keyword per control from the collected fields; only the conditions
# listed here are findings, and any other value must be one of the known safe
# conditions. Scores map to severity through the configured thresholds
# (defaults 80/60/40/20), so >= 62 stays "Alta" after the 0.95 evidence confidence.
HARDENING_SAFE_VALUES: dict[str, tuple[str, ...]] = {
    "windows.bitlocker.system_drive": ("protected", "encrypting", "not_supported"),
    "windows.secure_boot.enabled": ("enabled",),
    "windows.remote_desktop.exposure": ("disabled",),
    "windows.smb1.enabled": ("disabled",),
    "windows.accounts.builtin": ("disabled",),
    "windows.uac.admin_prompt": ("prompts", "uac_disabled"),
    "windows.defender.protection": ("healthy", "antivirus_disabled", "replaced"),
    "windows.updates.status": ("current",),
    "windows.firewall.inbound_default": ("block",),
    "windows.accounts.local_admins": ("single",),
    "windows.antivirus.status": ("active",),
}
HARDENING_RULES: dict[str, dict[str, tuple[str, int, str, str]]] = {
    "windows.bitlocker.system_drive": {
        "off": (
            "BitLocker desligado no disco do sistema", 62,
            "Ative o BitLocker no disco C: (Configurações > Privacidade e segurança > Criptografia do dispositivo, "
            "ou Painel de Controle > Criptografia de Unidade de Disco BitLocker) e guarde a chave de recuperação "
            "fora do computador.",
            "O Windows informou que o disco do sistema não está criptografado; se o computador for perdido "
            "ou roubado, os arquivos podem ser lidos retirando o disco.",
        ),
        "suspended": (
            "BitLocker suspenso no disco do sistema", 62,
            "Retome a proteção do BitLocker no disco C: (Gerenciar BitLocker > Retomar proteção).",
            "O Windows informou que a proteção BitLocker do disco do sistema está pausada; enquanto isso a "
            "chave fica acessível e o disco pode ser lido.",
        ),
        "decrypting": (
            "BitLocker sendo removido do disco do sistema", 62,
            "Confirme se a remoção da criptografia foi autorizada; se não foi, ative o BitLocker de novo.",
            "O Windows informou que o disco do sistema está sendo descriptografado.",
        ),
    },
    "windows.secure_boot.enabled": {
        "disabled": (
            "Inicialização segura (Secure Boot) desativada", 45,
            "Ative o Secure Boot nas configurações UEFI do computador, depois de confirmar que o sistema "
            "inicia em modo UEFI.",
            "O Windows informou que o Secure Boot está desligado; programas maliciosos podem carregar "
            "antes do Windows.",
        ),
    },
    "windows.remote_desktop.exposure": {
        "enabled_without_nla": (
            "Área de Trabalho Remota ligada sem autenticação prévia (NLA)", 75,
            "Desligue a Área de Trabalho Remota se ninguém precisa dela; se precisar, exija autenticação no "
            "nível da rede (NLA) e não a exponha diretamente à internet.",
            "O registro do Windows informou acesso remoto permitido sem exigir NLA, o que deixa a tela de "
            "login exposta a ataques pela rede.",
        ),
        "enabled": (
            "Área de Trabalho Remota ligada", 50,
            "Desligue a Área de Trabalho Remota se ninguém precisa acessar este computador remotamente; se "
            "precisar, restrinja quem pode entrar e não a exponha diretamente à internet.",
            "O registro do Windows informou que conexões de Área de Trabalho Remota são aceitas; ela é "
            "um alvo comum de tentativas de senha e ransomware.",
        ),
    },
    "windows.smb1.enabled": {
        "enabled": (
            "Compartilhamento antigo (SMBv1) ativado", 70,
            "Desative o SMBv1 (Recursos do Windows > Suporte para Compartilhamento de Arquivos SMB 1.0/CIFS) "
            "depois de confirmar que nenhum equipamento antigo depende dele.",
            "O Windows informou o protocolo SMBv1 ativado; ele foi usado por ransomware como o WannaCry.",
        ),
    },
    "windows.accounts.builtin": {
        "guest_and_admin": (
            "Contas internas Convidado e Administrador ativadas", 65,
            "Desative a conta Convidado e o Administrador interno; use contas nomeadas com senha forte.",
            "O Windows informou as duas contas internas ativadas; elas são alvos conhecidos de ataque.",
        ),
        "guest": (
            "Conta Convidado ativada", 62,
            "Desative a conta Convidado (Gerenciamento do Computador > Usuários e Grupos Locais).",
            "O Windows informou a conta Convidado ativada; ela permite entrar sem uma conta própria.",
        ),
        "admin": (
            "Administrador interno ativado", 50,
            "Desative o Administrador interno e use uma conta nomeada com permissão de administrador.",
            "O Windows informou o Administrador interno ativado; o nome é conhecido e alvo comum de "
            "tentativas de senha.",
        ),
    },
    "windows.uac.admin_prompt": {
        "silent": (
            "UAC eleva permissões de administrador sem perguntar", 55,
            "Volte o nível do UAC para o padrão do Windows (notificar quando programas tentarem fazer "
            "alterações).",
            "O UAC está ligado, mas configurado para elevar administradores sem confirmação, o que permite "
            "a programas maliciosos ganhar permissão total sem aviso.",
        ),
    },
    "windows.defender.protection": {
        "realtime_off": (
            "Proteção em tempo real do Defender desligada", 70,
            "Ligue a proteção em tempo real (Segurança do Windows > Proteção contra vírus e ameaças).",
            "O Defender está no controle do computador, mas informou a proteção em tempo real desligada.",
        ),
        "signatures_stale": (
            "Assinaturas do Defender desatualizadas", 55,
            "Atualize as definições de vírus (Segurança do Windows > Atualizações de proteção) e verifique "
            "por que a atualização automática parou.",
            "As assinaturas de vírus do Defender tinham mais de 7 dias na data da coleta.",
        ),
        "tamper_off": (
            "Proteção contra adulteração do Defender desligada", 45,
            "Ligue a proteção contra adulteração (Segurança do Windows > Proteção contra vírus e ameaças > "
            "Gerenciar configurações).",
            "O Defender informou a proteção contra adulteração desligada; um programa malicioso pode "
            "desativar o antivírus.",
        ),
        "passive": (
            "Defender em modo passivo (outro antivírus no controle)", 15,
            "Confirme que o outro antivírus instalado é o aprovado pela organização e está atualizado.",
            "O Defender informou modo passivo; a proteção depende de outro produto que o Sentinel não avalia.",
        ),
    },
    "windows.updates.status": {
        "service_disabled": (
            "Serviço Windows Update desativado", 70,
            "Volte o tipo de inicialização do serviço Windows Update para Manual e confirme que o "
            "computador volta a receber atualizações.",
            "O serviço Windows Update está desativado; o computador não recebe correções de segurança.",
        ),
        "stale": (
            "Atualizações do Windows paradas há mais de 35 dias", 65,
            "Abra o Windows Update, instale as atualizações e reinicie; verifique por que a instalação "
            "automática parou.",
            "A última instalação de atualizações registrada pelo Windows foi há mais de 35 dias da coleta.",
        ),
        "paused": (
            "Atualizações do Windows pausadas", 50,
            "Retome as atualizações no Windows Update, a menos que a pausa tenha sido combinada.",
            "O Windows informou as atualizações pausadas na data da coleta.",
        ),
        "pending": (
            "Atualizações do Windows aguardando instalação ou reinício", 35,
            "Instale as atualizações disponíveis e reinicie o computador para concluí-las.",
            "O Windows informou atualizações baixadas sem instalar ou um reinício pendente.",
        ),
    },
    # Agent schema 1.2.
    "windows.firewall.inbound_default": {
        "allow": (
            "Firewall aceita conexões de entrada sem regra", 62,
            "Volte a ação padrão de entrada do perfil para Bloquear (Firewall do Windows com Segurança "
            "Avançada > Propriedades) e libere só os programas que precisam, com regras próprias.",
            "O Windows informou um perfil do firewall que aceita qualquer conexão de entrada que nenhuma "
            "regra bloqueia; o padrão do Windows é bloquear.",
        ),
    },
    "windows.accounts.local_admins": {
        "multiple": (
            "Mais de uma conta administradora local ativa", 45,
            "Deixe uma só conta administradora no computador e use contas comuns no dia a dia; desative "
            "contas administradoras que ninguém usa.",
            "Cada conta administradora a mais é mais uma senha que, se descoberta, dá controle total do "
            "computador.",
        ),
    },
    "windows.antivirus.status": {
        "none": (
            "Nenhum antivírus ativo", 80,
            "Ative o Microsoft Defender ou o antivírus aprovado pela organização e confirme a proteção em "
            "Segurança do Windows > Proteção contra vírus e ameaças.",
            "A Central de Segurança do Windows não informou nenhum antivírus ligado.",
        ),
        "outdated": (
            "Antivírus com assinaturas desatualizadas", 55,
            "Atualize as definições do antivírus e verifique por que a atualização automática parou.",
            "A Central de Segurança do Windows informou um antivírus ligado com definições desatualizadas.",
        ),
    },
}


def _hardening_state(evidence_kind: str) -> RuleEvaluator:
    conditions, safe = HARDENING_RULES[evidence_kind], HARDENING_SAFE_VALUES[evidence_kind]

    def evaluate(_result: AuditResult, device: Device | None, evidence: Evidence):
        value = evidence.value.strip()
        if value in safe:
            return
        if value not in conditions:
            yield _finding(
                "Estado de segurança Windows não pôde ser interpretado",
                "Confirme manualmente o estado do controle e revise o log técnico da coleta.",
                "Verificação Windows", 10, evidence,
                "O valor retornado não correspondeu ao formato esperado; nenhum estado inseguro foi presumido.",
                f"posture.windows.unreadable:{evidence_kind}",
                _context(device, collection_source=evidence.source),
            )
            return
        title, score, recommendation, justification = conditions[value]
        yield _finding(
            title, recommendation, "Postura Windows", score, evidence, justification,
            f"posture.{evidence_kind.replace('.', '_')}",
            _context(device, collection_source=evidence.source, observed_value=value),
        )
    return evaluate


def _windows_state(evidence_kind: str) -> RuleEvaluator:
    title, score, recommendation, justification = WINDOWS_RULES[evidence_kind]

    def evaluate(_result: AuditResult, device: Device | None, evidence: Evidence):
        value = evidence.value.strip().lower()
        if evidence_kind == "windows.firewall.disabled_profiles":
            valid, insecure = value.isdigit(), value.isdigit() and int(value) > 0
            observed = f"Perfis desabilitados: {evidence.value}"
        elif evidence_kind == "windows.updates.pending_count":
            valid, insecure = value.isdigit(), value.isdigit() and int(value) > 0
            observed = f"Atualizações pendentes: {evidence.value}"
        else:
            valid = value in {"true", "false", "1", "0"}
            insecure = value in {"false", "0"}
            observed = f"Valor observado: {evidence.value}"
        if not valid:
            yield _finding(
                "Estado de segurança Windows não pôde ser interpretado",
                "Confirme manualmente o estado do controle e revise o log técnico da coleta.",
                "Verificação Windows", 10, evidence,
                "O valor retornado não correspondeu ao formato esperado; nenhum estado inseguro foi presumido.",
                f"posture.windows.unreadable:{evidence_kind}",
                _context(device, collection_source=evidence.source),
            )
            return
        if not insecure:
            return
        yield _finding(
            title, recommendation, "Postura Windows", score, evidence, justification,
            f"posture.{evidence_kind.replace('.', '_')}",
            _context(device, collection_source=evidence.source, observed_value=observed),
        )
    return evaluate


def _windows_error(_result: AuditResult, device: Device | None, evidence: Evidence):
    yield _finding(
        "Não foi possível verificar uma configuração Windows",
        "Revise a disponibilidade da consulta e confirme o estado com o responsável técnico; falha de coleta não comprova configuração insegura.",
        "Verificação Windows", 10, evidence,
        "A consulta não retornou um estado utilizável; a condição de segurança permanece desconhecida.",
        f"posture.windows.collection_error:{evidence.kind.removesuffix('.error')}",
        _context(device, collection_source=evidence.source),
    )


def _windows_not_available(_result: AuditResult, device: Device | None, evidence: Evidence):
    yield _finding(
        "Verificações Windows locais não executadas",
        "Execute o auditor em um notebook Windows se estas verificações locais forem necessárias.",
        "Verificação Windows", 10, evidence,
        "O host que executa a auditoria não é Windows; nenhuma configuração de outros computadores foi inferida.",
        "posture.windows.local_checks_unavailable",
        _context(device, collection_source=evidence.source),
    )


for _kind, _evaluator in (
    ("service.telnet_protocol", _telnet),
    ("smb.smb1_supported", _smb1),
    ("tls.legacy_version", _legacy_tls),
    ("ftp.features", _ftp_features),
):
    DEFAULT_RULES.register(
        {"service.telnet_protocol": "protocol.telnet.cleartext",
         "smb.smb1_supported": "protocol.smb1.accepted",
         "tls.legacy_version": "protocol.tls.legacy",
         "ftp.features": "service.ftp.tls_not_advertised"}[_kind],
        _kind, _evaluator,
    )
for _kind in WINDOWS_RULES:
    DEFAULT_RULES.register(f"posture.{_kind.replace('.', '_')}", _kind, _windows_state(_kind))
for _kind in HARDENING_RULES:
    DEFAULT_RULES.register(f"posture.{_kind.replace('.', '_')}", _kind, _hardening_state(_kind))
DEFAULT_RULES.register("posture.windows.collection_error", "windows.*.error", _windows_error)
DEFAULT_RULES.register("posture.windows.local_checks_unavailable", "windows.not_available",
                       _windows_not_available)


def register_rule(rule_id: str, evidence_kind: str, evaluator: RuleEvaluator) -> None:
    """Register an additional evidence rule without editing the dispatcher."""
    DEFAULT_RULES.register(rule_id, evidence_kind, evaluator)


def evaluate_rules(result: AuditResult, config: SentinelConfig = DEFAULT_CONFIG,
                   registry: RuleRegistry | None = None) -> None:
    """Apply registered rules; conclusions remain separate from collected evidence."""
    (registry or DEFAULT_RULES).evaluate(result, config.rules.enabled_rule_ids)
