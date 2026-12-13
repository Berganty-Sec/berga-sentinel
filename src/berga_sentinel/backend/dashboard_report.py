"""Per-client PDF security report for the operator dashboard (pt-BR).

The report reuses DashboardReader, so every read keeps the operator's own
authorization, integrity checks and freshness rules. It never reads raw
snapshots. The Windows control interpretation mirrors securityControls() and
inventoryProfile() in frontend/core.js: tests/fixtures/security_controls_parity.json
is checked by both core.test.mjs and tests/test_dashboard_report.py, so a change
on one side that is not mirrored on the other fails a test.
"""
from datetime import datetime, timedelta, timezone
from decimal import Decimal, ROUND_HALF_UP
from io import BytesIO
import re
import unicodedata

from .dashboard_queries import DashboardResponseLimit, InvalidDashboardRequest
from .operator_storage import DashboardNotAvailable, authorize_operator


REPORT_PERMISSIONS = ('endpoints:read', 'inventory:read', 'analyses:read')
MAX_REPORT_ENDPOINTS = 300
MAX_REPORT_OBSERVATIONS = 1000
MAX_REPORT_NETWORK_DEVICES = 2048
MAX_COMPANY_CHARACTERS = 80
MAX_REPORT_BYTES = 16 * 1024 * 1024

# ---------------------------------------------------------------------------
# Text helpers mirroring frontend/core.js (labels, observationValue, bytes...).
LABELS = {'completed': 'Concluída', 'partial': 'Parcial', 'not_analyzable': 'Não analisável', 'failed': 'Falha',
          'fresh': 'Recente', 'stale': 'Antigo', 'future': 'Data futura', 'current': 'Atual',
          'superseded': 'Substituído', 'historical_version': 'Versão histórica', 'ok': 'Coletado',
          'error': 'Erro', 'missing': 'Ausente', 'unknown': 'Não verificado', 'on_schedule': 'Em dia',
          'overdue': 'Atrasado', 'silent': 'Sem contato', 'never_received': 'Nunca enviou',
          'not_available': 'Não disponível', 'collection_failed': 'Falha na coleta', 'complete': 'Completa',
          'not_applicable': 'Não se aplica', 'responding': 'Respondeu', 'cache_only': 'Só no cache ARP',
          'online': 'Online', 'no_response': 'Sem resposta', 'offline': 'Offline'}
ERROR_NAMES = {'timeout': 'tempo esgotado', 'source_unavailable': 'fonte indisponível',
               'permission_denied': 'permissão negada', 'output_limit': 'saída acima do limite',
               'windows_api_failed': 'falha da API do Windows', 'output_read_failed': 'falha ao ler a saída',
               'unexpected_output': 'resposta inesperada', 'collector_failed': 'falha do coletor',
               'snapshot_limit': 'snapshot acima do limite'}
FIELD_NAMES = {'identity.hostname': 'Nome do computador', 'identity.windows_edition': 'Edição do Windows',
               'identity.windows_version': 'Versão do Windows', 'identity.windows_build': 'Build do Windows',
               'identity.architecture': 'Arquitetura', 'identity.uptime_seconds': 'Tempo ligado',
               'inventory.cpu': 'Processador', 'inventory.ram_total_bytes': 'Memória RAM',
               'inventory.disks_status': 'Discos locais', 'inventory.interfaces_status': 'Adaptadores de rede físicos'}
ITEM_NAMES = {'disks': 'Disco', 'interfaces': 'Adaptador'}
PROPERTY_NAMES = {'name': 'nome', 'total_bytes': 'capacidade', 'free_bytes': 'espaço livre',
                  'used_bytes': 'espaço usado', 'description': 'descrição', 'enabled': 'ativo'}
POLICY_SOURCE = 'Local/collection-policy'
ITEM_PATH = re.compile(r'^inventory\.(disks|interfaces)\[(\d+)\]\.(\w+)$')


NETWORK_BASIS_NAMES = {'observado': 'Observado', 'a investigar': 'A investigar', 'mudança': 'Mudança recente'}


def _network_findings_sentence(meta):
    counts = {k: v for k, v in (meta.get('finding_counts') or {}).items() if v}
    if not counts:
        return ''
    return (' Achados da rede por severidade: ' + ', '.join(f'{name}: {count}' for name, count in counts.items())
            + ' (detalhes na seção da rede).')


def js_text(value):
    """String(value) as JavaScript writes it, for values interpolated in the same messages."""
    if value is None:
        return 'null'
    if value is True or value is False:
        return 'true' if value else 'false'
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value)


def label(value):
    if value is None:
        return 'Não disponível'
    return LABELS.get(value, js_text(value)) if isinstance(value, str) else js_text(value)


def _number(value):
    return type(value) in (int, float) and value == value and value not in (float('inf'), float('-inf'))


def _decimal_text(amount, digits):
    rounded = Decimal(repr(float(amount))).quantize(Decimal(1) if digits == 0 else Decimal('0.1'), rounding=ROUND_HALF_UP)
    whole, _, fraction = f'{rounded:f}'.partition('.')
    sign = '-' if whole.startswith('-') else ''
    whole = whole.lstrip('-')
    groups = []
    while len(whole) > 3:
        groups.insert(0, whole[-3:])
        whole = whole[:-3]
    text = sign + '.'.join([whole] + groups)
    fraction = fraction.rstrip('0')
    return text + (',' + fraction if fraction else '')


def bytes_text(value):
    if not _number(value) or isinstance(value, bool) or value < 0:
        return js_text(value)
    units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB']
    index, amount = 0, value
    while amount >= 1024 and index < len(units) - 1:
        amount /= 1024
        index += 1
    return f'{_decimal_text(amount, 1 if index else 0)} {units[index]}'


def duration_text(seconds):
    if type(seconds) is not int or seconds < 0:
        return js_text(seconds)
    days, hours, minutes = seconds // 86400, seconds % 86400 // 3600, seconds % 3600 // 60
    return f'{days} d {hours} h' if days else f'{hours} h {minutes} min' if hours else f'{minutes} min'


def field_label(path):
    if path in FIELD_NAMES:
        return FIELD_NAMES[path]
    item = ITEM_PATH.match(js_text(path) if path is not None else '')
    if item:
        return f'{ITEM_NAMES[item[1]]} {int(item[2]) + 1} · {PROPERTY_NAMES.get(item[3], item[3])}'
    return '' if path is None else js_text(path)


def observation_value(o):
    if not o or o.get('status') != 'ok':
        o = o or {}
        if o.get('source') == POLICY_SOURCE:
            return 'Não coletado · grupo desativado na configuração do agente'
        if o.get('status') == 'not_available':
            return 'Não informado pelo Windows'
        if o.get('status') == 'not_applicable':
            return 'Não se aplica a este sistema'
        if o.get('status') == 'collection_failed':
            error = o.get('collection_error')
            return f'Falha na coleta · {ERROR_NAMES.get(error) if error in ERROR_NAMES else label(error)}'
        return 'Não verificado'
    path, value = js_text(o.get('field')), o.get('value')
    if value is True or value is False:
        return 'Sim' if value else 'Não'
    if path.endswith('_bytes'):
        return bytes_text(value)
    if path == 'identity.uptime_seconds':
        return duration_text(value)
    if path == 'inventory.disks_status':
        return f'{js_text(value)} {"disco" if value == 1 else "discos"}'
    if path == 'inventory.interfaces_status':
        return f'{js_text(value)} {"adaptador" if value == 1 else "adaptadores"}'
    return js_text(value)


def parse_instant(value, tz):
    """Date.parse for the ISO forms the agent sends; a time without offset is local (tz)."""
    if not isinstance(value, str) or not value:
        return None
    try:
        if re.fullmatch(r'\d{4}-\d{2}-\d{2}', value):
            return datetime.fromisoformat(value).replace(tzinfo=timezone.utc)
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=tz)


def calendar_days(at, seen, tz):
    return max(0, (seen.astimezone(tz).date() - at.astimezone(tz).date()).days)


def local_date_time(moment, tz):
    return moment.astimezone(tz).strftime('%d/%m/%Y, %H:%M')


def local_date(moment, tz):
    return moment.astimezone(tz).strftime('%d/%m/%Y')


# ---------------------------------------------------------------------------
# Grouped endpoint profile (inventoryProfile in core.js).
def adapter_type(name, description):
    text = f'{"" if name is None else js_text(name)} {"" if description is None else js_text(description)}'.lower()
    if re.search(r'virtualbox|vmware|hyper-v|virtual|tap-windows|wireguard|wintun|vpn|loopback|tunnel', text):
        return 'Virtual'
    if 'bluetooth' in text:
        return 'Bluetooth'
    if re.search(r'wi-?fi|wireless|wlan|802\.11|sem fio', text):
        return 'Wi-Fi'
    if re.search(r'ethernet|gbe|gigabit|\blan\b|i2\d\d|realtek pcie|killer e', text):
        return 'Ethernet'
    if re.search(r'wwan|mobile broadband|lte|5g', text):
        return 'Celular'
    return 'Outro'


def inventory_profile(items):
    by_field = {js_text(o.get('field')): o for o in items or []}

    def ok_value(path):
        o = by_field.get(path)
        return o.get('value') if o and o.get('status') == 'ok' else None

    gaps = [{'field': o.get('field'), 'label': field_label(o.get('field')), 'value': observation_value(o)}
            for o in by_field.values() if o.get('status') != 'ok']
    lists = {'disks': {}, 'interfaces': {}}
    for path, o in by_field.items():
        match = ITEM_PATH.match(path)
        if not match:
            continue
        index = int(match[2])
        entry = lists[match[1]].setdefault(index, {'index': index})
        if o.get('status') == 'ok':
            entry[match[3]] = o.get('value')

    def ordered(mapping):
        return [mapping[key] for key in sorted(mapping)]

    def finite(value):
        return value if _number(value) and not isinstance(value, bool) else None

    disks = []
    for d in ordered(lists['disks']):
        total, free = finite(d.get('total_bytes')), finite(d.get('free_bytes'))
        used = finite(d.get('used_bytes'))
        if used is None and total is not None and free is not None:
            used = total - free
        percent = (min(100, max(0, int(Decimal(repr(used / total * 100)).quantize(Decimal(1), rounding=ROUND_HALF_UP))))
                   if total and total > 0 and used is not None else None)
        disks.append({'name': d.get('name') if d.get('name') is not None else f'Disco {d["index"] + 1}',
                      'total': total, 'free': free, 'used': used, 'percent': percent,
                      'low': percent is not None and percent >= 90})
    adapters = [{'name': a.get('name') if a.get('name') is not None else f'Adaptador {a["index"] + 1}',
                 'description': a.get('description'), 'type': adapter_type(a.get('name'), a.get('description')),
                 'enabled': a.get('enabled') if isinstance(a.get('enabled'), bool) else None}
                for a in ordered(lists['interfaces'])]

    def count(path, values):
        value = ok_value(path)
        return value if type(value) is int else len(values)

    with_total = [d for d in disks if d['total'] is not None]
    total = sum(d['total'] or 0 for d in disks)
    free = sum(d['free'] or 0 for d in disks)
    storage = ({'total': total, 'free': free,
                'percent': int(Decimal(repr((total - free) / total * 100)).quantize(Decimal(1), rounding=ROUND_HALF_UP)) if total else None}
               if with_total else None)
    return {'hostname': ok_value('identity.hostname'),
            'windows': {'edition': ok_value('identity.windows_edition'), 'version': ok_value('identity.windows_version'),
                        'build': ok_value('identity.windows_build'), 'architecture': ok_value('identity.architecture'),
                        'uptime': ok_value('identity.uptime_seconds')},
            'hardware': {'cpu': ok_value('inventory.cpu'), 'ram': ok_value('inventory.ram_total_bytes')},
            'disks': disks, 'disk_count': count('inventory.disks_status', disks), 'storage': storage,
            'adapters': adapters, 'adapter_count': count('inventory.interfaces_status', adapters),
            'active_adapters': sum(a['enabled'] is True for a in adapters), 'gaps': gaps,
            'observations': len(by_field)}


def windows_summary(windows):
    parts = [windows.get('edition'), f'build {js_text(windows["build"])}' if windows.get('build') else None]
    parts = [js_text(p) for p in parts if p]
    return ' · '.join(parts) if parts else None


# ---------------------------------------------------------------------------
# Windows security controls (securityControls in core.js).
FIREWALL_PROFILE_NAMES = {'Domain': 'Domínio', 'Private': 'Privado', 'Public': 'Público'}
NETWORK_CATEGORY_NAMES = {'Public': 'Pública', 'Private': 'Privada', 'DomainAuthenticated': 'Domínio'}
UPDATE_SERVICE_NAMES = {'Running': 'em execução', 'Stopped': 'parado no momento (o Windows o inicia quando precisa)',
                        'Paused': 'pausado', 'StartPending': 'iniciando', 'StopPending': 'parando',
                        'ContinuePending': 'retomando', 'PausePending': 'pausando'}
UPDATE_ATTENTION_DAYS = 35
SIGNATURE_ATTENTION_DAYS = 7
DEFENDER_MODES = {'Normal': 'normal (protegendo)', 'Passive Mode': 'passivo', 'SxS Passive Mode': 'passivo (lado a lado)',
                  'EDR Block Mode': 'bloqueio EDR', 'Not running': 'parado'}
UAC_LEVELS = {0: 'eleva sem perguntar', 1: 'pede senha na tela protegida', 2: 'pede confirmação na tela protegida',
              3: 'pede senha', 4: 'pede confirmação', 5: 'padrão do Windows (confirma programas de terceiros)'}
START_TYPES = {'Automatic': 'automático', 'AutomaticDelayedStart': 'automático (atrasado)',
               'Manual': 'manual (o Windows inicia quando precisa)', 'Disabled': 'desativado',
               'Boot': 'na inicialização', 'System': 'pelo sistema'}
BITLOCKER_STATES = {0: ('unknown', 'Disco não suporta criptografia', None), 1: ('ok', 'Ativada', None),
                    2: ('alert', 'Desativada', 'Sem criptografia, os dados podem ser lidos se o computador for perdido ou roubado'),
                    3: ('unknown', 'Criptografando agora', None), 4: ('alert', 'Sendo removida (descriptografando)', None),
                    5: ('alert', 'Suspensa', 'A proteção está pausada; retome-a no Windows'),
                    6: ('ok', 'Ativada (disco bloqueado)', None)}
UPDATED_AGENT = 'Não verificado · requer o agente atualizado'
CONTROL_SHORT_NAMES = {'firewall': 'Firewall', 'defender': 'Defender', 'updates': 'Windows Update',
                       'bitlocker': 'BitLocker', 'uac': 'UAC', 'secure_boot': 'Secure Boot',
                       'remote_desktop': 'Acesso remoto', 'smb1': 'SMBv1', 'guest': 'Contas internas',
                       'antivirus': 'Antivírus', 'local_accounts': 'Contas locais'}
CONTROL_GUIDANCE = {
    'firewall': 'Ativar o Firewall do Windows em todos os perfis de rede (Domínio, Privado e Público) e '
                'bloquear as conexões de entrada que nenhuma regra permite.',
    'defender': 'Manter o Microsoft Defender, ou outro antivírus gerenciado, ativo, com proteção em tempo real, '
                'proteção contra adulteração e assinaturas atualizadas.',
    'updates': 'Instalar as atualizações pendentes, reiniciar os computadores com reinício pendente e não deixar '
               'o Windows Update pausado ou desativado.',
    'bitlocker': 'Ativar a criptografia BitLocker no disco do sistema, principalmente em notebooks, e guardar a '
                 'chave de recuperação em local seguro.',
    'uac': 'Manter o Controle de Conta de Usuário ativado, com confirmação para administradores na tela protegida.',
    'secure_boot': 'Ativar o Secure Boot no firmware (UEFI) quando o hardware permitir.',
    'remote_desktop': 'Desativar a Área de Trabalho Remota onde ela não for necessária; onde for, exigir NLA e '
                      'restringir o acesso pela rede.',
    'smb1': 'Desativar o protocolo SMBv1 (recurso opcional do Windows).',
    'guest': 'Desativar as contas internas Convidado e Administrador; usar contas nominais com senha forte.',
    'antivirus': 'Manter um antivírus ativo e com assinaturas atualizadas em todos os computadores.',
    'local_accounts': 'Deixar uma só conta administradora por computador, usar contas comuns no dia a dia e '
                      'desativar contas que ninguém usa.'}


def _is(value, expected):
    """JavaScript === for booleans and numbers (Python's True == 1 must not match)."""
    return type(value) is type(expected) and value == expected


def security_controls(analysis, tz):
    """Tone, status and details of each card; the card's rule line is not shown in the PDF."""
    analysis = analysis or {}
    by_field = {js_text(o.get('field')): o for o in analysis.get('security_observations') or []}
    for evaluation in analysis.get('evaluations') or []:
        for o in evaluation.get('observations') or []:
            by_field.setdefault(js_text(o.get('field')), o)

    def ok(path):
        o = by_field.get(path)
        return o.get('value') if o and o.get('status') == 'ok' else None

    def gap(path):
        o = by_field.get(path)
        return observation_value(o) if o else UPDATED_AGENT

    def instant_of(path, *, observed=False):
        o = by_field.get(path)
        if not o:
            return None
        return parse_instant(o.get('observed_at') if observed else (o.get('value') if o.get('status') == 'ok' else None), tz)

    def days_before(path):
        at, seen = instant_of(path), instant_of(path, observed=True)
        return calendar_days(at, seen, tz) if at and seen else None

    def items(prefix):
        pattern = re.compile('^' + re.escape(prefix) + r'\[(\d+)\](?:\.(\w+))?$')
        found = {}
        for path, o in by_field.items():
            match = pattern.match(path)
            if not match:
                continue
            entry = found.setdefault(int(match[1]), {'index': int(match[1])})
            if o.get('status') == 'ok':
                entry[match[2] or 'value'] = o.get('value')
        return [found[key] for key in sorted(found)]

    def yes(value, on, off):
        return on if value is True else off if value is False else 'não informado'

    def status_of(path):
        o = by_field.get(path)
        return o.get('status') if o else None

    # Firewall: every profile must be enabled.
    profiles = items('security.firewall_profiles')
    known = [p for p in profiles if isinstance(p.get('enabled'), bool)]
    disabled = [p for p in known if p['enabled'] is False]
    networks = [NETWORK_CATEGORY_NAMES.get(p.get('value'), p.get('value')) if isinstance(p.get('value'), str) else p.get('value')
                for p in items('security.active_profiles')]
    networks = [js_text(n) for n in networks if n]
    firewall_missing = status_of('security.firewall_status') != 'ok'

    # Schema 1.2: what the profile does with inbound connections no rule allows (NotConfigured = default, block).
    def inbound(name):
        return ok(f'security.firewall_{js_text(name).lower()}_inbound')

    def inbound_text(name):
        return {'Allow': ' · entrada liberada', 'Block': ' · entrada bloqueada',
                'NotConfigured': ' · entrada bloqueada'}.get(inbound(name), '') if isinstance(inbound(name), str) else ''
    allow_in = [n for n in ('Domain', 'Private', 'Public') if inbound(n) == 'Allow']
    tone = ('unknown' if firewall_missing or not known else 'alert' if disabled or allow_in
            else 'ok' if len(known) == len(profiles) else 'unknown')

    def profile_name(p):
        name = p.get('name')
        if name in FIREWALL_PROFILE_NAMES:
            return FIREWALL_PROFILE_NAMES[name]
        return js_text(name) if name is not None else f'Perfil {p["index"] + 1}'

    firewall = {'id': 'firewall', 'title': 'Firewall do Windows', 'tone': tone,
                'details': [f'{profile_name(p)}: {yes(p.get("enabled"), "ativado", "desativado")}'
                            f'{inbound_text(p.get("name")) if p.get("enabled") is True else ""}' for p in profiles]
                + [f'Rede em uso: {", ".join(networks)}' if networks else None,
                   'Conexões de entrada sem regra são aceitas; o padrão do Windows é bloquear' if allow_in else None]}
    firewall['status'] = (f'Desativado em {len(disabled)} {"perfil" if len(disabled) == 1 else "perfis"}' if disabled
                          else 'Entrada liberada por padrão: ' + ', '.join(FIREWALL_PROFILE_NAMES[n] for n in allow_in)
                          if tone == 'alert' else 'Ativado em todos os perfis' if tone == 'ok'
                          else gap('security.firewall_status') if firewall_missing else 'Estado dos perfis não informado')

    # Schema 1.2: antivirus products registered in Windows Security Center (Defender included).
    av_count = status_of('security.antivirus_status')
    products = items('security.antivirus_products')
    active_av = [p for p in products if p.get('enabled') is True]
    outdated_av = [p for p in active_av if p.get('up_to_date') is False]
    third_party = [p for p in active_av if isinstance(p.get('name'), str) and not re.search('defender', p['name'], re.I)]
    covered = bool(third_party) and all(p.get('up_to_date') is True for p in third_party)

    # Microsoft Defender.
    av, realtime = ok('security.defender_enabled'), ok('security.defender_realtime_enabled')
    signatures = ok('security.defender_signature_version')
    sig_days, tamper = days_before('security.defender_signature_updated'), ok('security.defender_tamper_protected')
    mode = ok('security.defender_running_mode')
    passive = mode is not None and mode != 'Normal'
    old_signatures = sig_days is not None and sig_days > SIGNATURE_ATTENTION_DAYS
    # Another up-to-date antivirus in control makes a passive or disabled Defender expected, not a gap.
    replaced = covered and (_is(av, False) or passive)
    defender_alert = not replaced and (_is(av, False) or _is(realtime, False) or passive or old_signatures or _is(tamper, False))
    if replaced:
        status = (f'{"Em modo passivo" if passive and _is(av, True) else "Desativado"}: '
                  f'{", ".join(js_text(p["name"]) for p in third_party)} protege o computador')
    elif _is(av, True):
        if passive:
            status = ('Em modo passivo: outro antivírus está no controle' if re.search('passive', js_text(mode), re.I)
                      else f'Antivírus em modo {js_text(mode)}')
        elif _is(realtime, False):
            status = 'Antivírus ativo, proteção em tempo real desligada'
        elif old_signatures:
            status = f'Antivírus ativo, assinaturas de {sig_days} dias atrás'
        else:
            status = 'Antivírus ativo'
    else:
        status = 'Antivírus desativado' if _is(av, False) else gap('security.defender_enabled')
    realtime_text = (yes(realtime, 'ativada', 'desativada') if realtime is not None
                     else gap('security.defender_realtime_enabled').lower())
    defender = {'id': 'defender', 'title': 'Microsoft Defender',
                'tone': 'ok' if replaced else 'alert' if defender_alert else 'ok' if _is(av, True) and _is(realtime, True) else 'unknown',
                'status': status,
                'details': [f'Proteção em tempo real: {realtime_text}',
                            (('Assinaturas de vírus atualizadas no dia da coleta' if sig_days == 0 else
                              f'Assinaturas de vírus atualizadas há {sig_days} {"dia" if sig_days == 1 else "dias"}')
                             if sig_days is not None else None),
                            f'Versão das assinaturas: {js_text(signatures)}' if signatures else None,
                            f'Proteção contra adulteração: {yes(tamper, "ativada", "desativada")}' if tamper is not None else None,
                            f'Modo do Defender: {DEFENDER_MODES.get(mode, js_text(mode)) if isinstance(mode, str) else js_text(mode)}'
                            if mode is not None else None]}

    # UAC.
    lua, prompt, secure_desktop = ok('security.uac_enabled'), ok('security.uac_admin_prompt'), ok('security.uac_secure_desktop')
    silent = _is(lua, True) and _is(prompt, 0)
    uac = {'id': 'uac', 'title': 'Controle de Conta de Usuário (UAC)',
           'tone': 'alert' if _is(lua, False) or silent else 'ok' if _is(lua, True) else 'unknown',
           'status': ('Ativado, mas administradores não recebem confirmação' if silent else 'Ativado' if _is(lua, True)
                      else 'Desativado' if _is(lua, False) else gap('security.uac_enabled')),
           'details': ['Pede confirmação antes de mudanças com permissão de administrador',
                       (f'Nível para administradores: '
                        f'{UAC_LEVELS[prompt] if type(prompt) is int and prompt in UAC_LEVELS else js_text(prompt)}'
                        if prompt is not None else None),
                       f'Tela protegida na confirmação: {yes(secure_desktop, "sim", "não")}' if secure_desktop is not None else None]}

    # Windows Update.
    last_obs = by_field.get('security.updates_last_install')
    service = ok('security.updates_service_state')
    last_at, days = instant_of('security.updates_last_install'), days_before('security.updates_last_install')
    reboot, pending = ok('security.reboot_pending'), ok('security.updates_pending_count')
    pending_number = pending if _number(pending) and not isinstance(pending, bool) else None
    search_at = parse_instant(ok('security.updates_last_search'), tz)
    start_type = ok('security.updates_service_start')
    service_off = start_type == 'Disabled'
    paused_at = parse_instant(ok('security.updates_paused_until'), tz)
    paused_seen = instant_of('security.updates_paused_until', observed=True)
    paused = bool(paused_at and paused_seen and paused_at > paused_seen)
    paused_text = local_date(paused_at, tz) if paused else None
    has_pending = pending_number is not None and pending_number > 0
    old_updates = days is not None and days > UPDATE_ATTENTION_DAYS
    if service_off:
        status = 'Serviço Windows Update desativado'
    elif paused:
        status = f'Atualizações pausadas até {paused_text}'
    elif _is(reboot, True):
        status = (f'Reinício pendente e {js_text(pending)} {"atualização" if pending == 1 else "atualizações"} sem instalar'
                  if has_pending else 'Reinício pendente para concluir atualizações')
    elif has_pending:
        status = f'{js_text(pending)} {"atualização disponível" if pending == 1 else "atualizações disponíveis"} sem instalar'
    elif days is None:
        status = ('Nenhuma instalação registrada pelo Windows' if last_obs and last_obs.get('status') == 'ok'
                  else gap('security.updates_last_install'))
    elif old_updates:
        status = f'Sem instalar atualizações há {days} dias'
    else:
        status = ('Atualização instalada no dia da coleta' if days == 0
                  else f'Atualização instalada há {days} {"dia" if days == 1 else "dias"}')
    service_text = ((UPDATE_SERVICE_NAMES.get(service, js_text(service)) if isinstance(service, str) else js_text(service))
                    if service else gap('security.updates_service_state').lower())
    update = {'id': 'updates', 'title': 'Windows Update',
              'tone': ('alert' if service_off or paused or _is(reboot, True) or has_pending or old_updates
                       else 'unknown' if days is None else 'ok'),
              'status': status,
              'details': ['Última instalação: ' + local_date_time(last_at, tz) if last_at else None,
                          f'Disponíveis sem instalar: {js_text(pending)}' if pending is not None else None,
                          f'Reinício pendente: {"sim" if reboot else "não"}' if reboot is not None else None,
                          'Última busca do Windows: ' + local_date_time(search_at, tz) if search_at else None,
                          f'Serviço Windows Update: {service_text}',
                          (f'Início do serviço: {START_TYPES.get(start_type, js_text(start_type)) if isinstance(start_type, str) else js_text(start_type)}'
                           if start_type else None),
                          f'Pausadas até: {paused_text}' if paused else None]}

    # Schema 1.1 hardening controls; an older agent does not collect them.
    drive = ok('security.bitlocker_system_drive')
    drive_state = BITLOCKER_STATES.get(drive) if type(drive) is int else None
    bitlocker = {'id': 'bitlocker', 'title': 'Criptografia do disco (BitLocker)',
                 'tone': drive_state[0] if drive_state else 'unknown',
                 'status': drive_state[1] if drive_state else gap('security.bitlocker_system_drive'),
                 'details': ['Disco do sistema (onde o Windows está instalado)', drive_state[2] if drive_state else None]}
    boot, boot_obs = ok('security.secure_boot_enabled'), by_field.get('security.secure_boot_enabled')
    secure_boot = {'id': 'secure_boot', 'title': 'Inicialização segura (Secure Boot)',
                   'tone': 'ok' if _is(boot, True) else 'alert' if _is(boot, False) else 'unknown',
                   'status': ('Ativada' if _is(boot, True) else 'Desativada' if _is(boot, False)
                              else 'Não disponível neste computador (BIOS legado)'
                              if boot_obs and boot_obs.get('status') == 'not_available'
                              else gap('security.secure_boot_enabled')),
                   'details': ['Impede que programas maliciosos carreguem antes do Windows']}
    rdp, nla = ok('security.remote_desktop_enabled'), ok('security.remote_desktop_nla')
    remote = {'id': 'remote_desktop', 'title': 'Área de Trabalho Remota',
              'tone': 'ok' if _is(rdp, False) else 'alert' if _is(rdp, True) else 'unknown',
              'status': ('Desativada' if _is(rdp, False) else ('Ativada sem autenticação prévia' if _is(nla, False) else 'Ativada')
                         if _is(rdp, True) else gap('security.remote_desktop_enabled')),
              'details': ['Deixe ativada só se alguém precisa acessar este computador remotamente' if _is(rdp, True)
                          else 'Acesso remoto ao computador pela rede',
                          f'Autenticação no nível da rede (NLA): {yes(nla, "exigida", "não exigida")}'
                          if _is(rdp, True) and nla is not None else None]}
    smb = ok('security.smb1_enabled')
    smb1 = {'id': 'smb1', 'title': 'Compartilhamento antigo (SMBv1)',
            'tone': 'ok' if _is(smb, False) else 'alert' if _is(smb, True) else 'unknown',
            'status': 'Desativado' if _is(smb, False) else 'Ativado' if _is(smb, True) else gap('security.smb1_enabled'),
            'details': ['Protocolo antigo de compartilhamento de arquivos, explorado por ransomware']}
    guest_on, admin_on = ok('security.guest_account_enabled'), ok('security.admin_account_enabled')
    if _is(guest_on, True) and _is(admin_on, True):
        status = 'Convidado e Administrador ativados'
    elif _is(guest_on, True):
        status = 'Conta Convidado ativada'
    elif _is(admin_on, True):
        status = 'Administrador interno ativado'
    elif _is(guest_on, False) and _is(admin_on, False):
        status = 'Desativadas'
    else:
        status = gap('security.guest_account_enabled' if guest_on is None else 'security.admin_account_enabled')
    guest = {'id': 'guest', 'title': 'Contas internas (Convidado e Administrador)',
             'tone': ('alert' if _is(guest_on, True) or _is(admin_on, True)
                      else 'ok' if _is(guest_on, False) and _is(admin_on, False) else 'unknown'),
             'status': status,
             'details': ['Convidado (sem senha): ' + (yes(guest_on, 'ativada', 'desativada') if guest_on is not None
                                                     else gap('security.guest_account_enabled').lower()),
                         'Administrador interno (alvo comum de ataques): ' + (yes(admin_on, 'ativado', 'desativado')
                                                                             if admin_on is not None
                                                                             else gap('security.admin_account_enabled').lower())]}
    # Schema 1.2 coverage controls.
    def product_name(p, fallback):
        return js_text(p['name']) if p.get('name') is not None else fallback
    if av_count == 'not_available':
        status = 'Não disponível neste Windows (sem Central de Segurança)'
    elif av_count != 'ok':
        status = gap('security.antivirus_status')
    elif not active_av:
        status = 'Nenhum antivírus ativo' if products else 'Nenhum antivírus registrado'
    elif outdated_av:
        status = 'Assinaturas desatualizadas: ' + ', '.join(product_name(p, 'antivírus sem nome') for p in outdated_av)
    elif len(active_av) == 1:
        status = f'{product_name(active_av[0], "Antivírus")} ativo e atualizado'
    else:
        status = f'{len(active_av)} antivírus ativos e atualizados'
    antivirus = {'id': 'antivirus', 'title': 'Antivírus',
                 'tone': 'unknown' if av_count != 'ok' else 'alert' if not active_av or outdated_av else 'ok',
                 'status': status,
                 'details': [f'{product_name(p, "Antivírus sem nome")}: '
                             f'{"ativo" if p.get("enabled") is True else "desligado" if p.get("enabled") is False else "estado não informado"}'
                             f'{" · atualizado" if p.get("up_to_date") is True else " · desatualizado" if p.get("up_to_date") is False else ""}'
                             for p in products] + ['Antivírus registrados na Central de Segurança do Windows']}
    users, admins = ok('security.local_users_enabled'), ok('security.local_admins_enabled')
    many_admins = _number(admins) and not isinstance(admins, bool) and admins > 1
    if admins is None:
        status = gap('security.local_admins_enabled')
    elif many_admins:
        status = f'{js_text(admins)} contas administradoras ativas'
    else:
        status = (f'{"?" if users is None else js_text(users)} {"conta ativa" if _is(users, 1) else "contas ativas"}, '
                  f'{"nenhuma administradora" if _is(admins, 0) else "1 administradora"}')
    accounts = {'id': 'local_accounts', 'title': 'Contas locais e administradores',
                'tone': 'unknown' if admins is None else 'alert' if many_admins else 'ok',
                'status': status,
                'details': [f'Contas locais ativas: {js_text(users)}' if users is not None else None,
                            f'Administradoras ativas: {js_text(admins)}' if admins is not None else None,
                            'Deixe uma só conta administradora e use contas comuns no dia a dia' if many_admins
                            else 'Desative contas que ninguém usa mais',
                            'Contas de domínio ou do Microsoft Entra ID não entram na contagem']}
    controls = [{**c, 'details': [d for d in c['details'] if d]}
                for c in (firewall, defender, update, bitlocker, uac, secure_boot, remote, smb1, guest, antivirus, accounts)]
    return {'controls': controls, 'ok': sum(c['tone'] == 'ok' for c in controls),
            'alert': sum(c['tone'] == 'alert' for c in controls),
            'unknown': sum(c['tone'] == 'unknown' for c in controls)}


# ---------------------------------------------------------------------------
# Request parameters.
def report_options(company, utc_offset):
    """Validates the two report parameters; raises InvalidDashboardRequest."""
    if company is not None:
        company = unicodedata.normalize('NFC', company).strip()
        if (len(company) > MAX_COMPANY_CHARACTERS
                or any(unicodedata.category(c).startswith(('C', 'Z')) and c != ' ' for c in company)):
            raise InvalidDashboardRequest('Invalid company name')
        company = company or None
    offset = 0
    if utc_offset is not None:
        if not re.fullmatch(r'-?\d{1,3}', utc_offset) or not -840 <= int(utc_offset) <= 840:
            raise InvalidDashboardRequest('Invalid UTC offset')
        offset = int(utc_offset)
    return company, timezone(timedelta(minutes=offset))


def report_filename(company, client_id, generated):
    base = unicodedata.normalize('NFKD', company or '').encode('ascii', 'ignore').decode('ascii')
    slug = re.sub(r'[^a-z0-9]+', '-', base.lower()).strip('-')[:40] or 'cliente-' + client_id[:8]
    return f'relatorio-seguranca-{slug}-{generated.strftime("%Y%m%d")}.pdf'


# ---------------------------------------------------------------------------
# Data collection through the authorized reader.
def _pages(read, limit, maximum):
    items, cursor, seen, first = [], None, set(), None
    while True:
        page = read(limit=50, cursor=cursor)
        if first is None:
            first = page
        items.extend(page['items'])
        cursor = page['page']['next_cursor']
        if cursor is None or len(items) >= maximum:
            return first, items[:maximum], cursor is not None
        if cursor in seen:
            raise DashboardResponseLimit('Pagination did not advance')
        seen.add(cursor)


def collect_report(reader, context, client_id, reference):
    """Everything the report shows, read with the operator's own permissions."""
    with reader.repository._connection() as db:
        db.execute('BEGIN')
        for permission in REPORT_PERMISSIONS:
            authorize_operator(db, context, client_id, permission)
    endpoints_page, endpoints, truncated = _pages(
        lambda **kw: reader.endpoints(context, client_id, reference_time=reference, **kw), 50, MAX_REPORT_ENDPOINTS)
    computers = []
    for endpoint in endpoints:
        endpoint_id = endpoint['endpoint_id']
        try:
            inventory_page, observations, _ = _pages(
                lambda **kw: reader.inventory(context, client_id, endpoint_id, reference_time=reference, **kw),
                50, MAX_REPORT_OBSERVATIONS)
            inventory_meta = inventory_page['metadata']
        except DashboardNotAvailable:
            inventory_meta, observations = None, []
        current = reader.current_analysis(context, client_id, endpoint_id, reference_time=reference)['items']
        computers.append({'endpoint': endpoint, 'inventory': inventory_meta, 'observations': observations,
                          'analysis': current[0] if current else None})
    network = None
    try:
        network_page, devices, network_truncated = _pages(
            lambda **kw: reader.network(context, client_id, reference_time=reference, **kw), 50,
            MAX_REPORT_NETWORK_DEVICES)
        network = {'metadata': network_page['metadata'], 'devices': devices, 'truncated': network_truncated}
    except DashboardNotAvailable:
        network = None
    return {'client_id': client_id, 'endpoints_metadata': endpoints_page['metadata'], 'computers': computers,
            'endpoints_truncated': truncated, 'network': network}


# ---------------------------------------------------------------------------
# PDF rendering.
TONE_TEXT = {'ok': 'OK', 'alert': 'Atenção', 'unknown': 'Não verificado'}
SEVERITY_ORDER = ('Crítica', 'Alta', 'Média', 'Baixa', 'Informativa')
CONTACT_TEXT = {'on_schedule': 'Em dia', 'overdue': 'Atrasado', 'silent': 'Sem contato',
                'never_received': 'Nunca enviou', 'future': 'Data futura'}
ROLE_NAMES = {'gateway': 'Gateway', 'auditor': 'Computador do auditor', 'host': 'Dispositivo'}


# Rule evidence is a raw observed value ("off", "pending", false); the report reads it in Portuguese.
EVIDENCE_WORDS = {'off': 'desligado', 'on': 'ligado', 'pending': 'pendente', 'true': 'sim', 'false': 'não',
                  'enabled': 'ativado', 'disabled': 'desativado', 'allow': 'entrada liberada', 'block': 'entrada bloqueada',
                  'missing': 'ausente', 'unknown': 'desconhecido', 'suspended': 'suspensa', 'decrypting': 'descriptografando',
                  'paused': 'pausadas', 'outdated': 'desatualizado', 'none': 'nenhum', 'stale': 'desatualizado',
                  'admin': 'administrador interno ativado', 'guest': 'convidado ativado',
                  'guest_and_admin': 'convidado e administrador ativados', 'enabled_without_nla': 'ativada sem NLA',
                  'multiple': 'vários administradores', 'passive': 'modo passivo', 'realtime_off': 'tempo real desligado',
                  'service_disabled': 'serviço desativado', 'signatures_stale': 'assinaturas antigas',
                  'silent': 'eleva sem perguntar', 'tamper_off': 'proteção contra adulteração desligada'}


def evidence_text(value):
    text = js_text(value)
    return EVIDENCE_WORDS.get(text.strip().lower(), text)


def _computer_name(computer, profile):
    name = profile['hostname']
    return js_text(name) if name else 'Endpoint ' + computer['endpoint']['endpoint_id'][:8]


def _summaries(data, tz):
    rows = []
    for computer in data['computers']:
        profile = inventory_profile(computer['observations'])
        controls = security_controls(computer['analysis'], tz) if computer['analysis'] else None
        rows.append({'computer': computer, 'profile': profile, 'controls': controls,
                     'name': _computer_name(computer, profile),
                     'findings': list((computer['analysis'] or {}).get('findings') or [])})
    rows.sort(key=lambda row: (row['name'].lower(), row['computer']['endpoint']['endpoint_id']))
    return rows


def render_report(data, *, company, tz, generated):
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_LEFT
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.pdfgen import canvas as pdf_canvas
    from reportlab.platypus import (CondPageBreak, KeepTogether, PageBreak, Paragraph, SimpleDocTemplate,
                                    Spacer, Table, TableStyle)
    from xml.sax.saxutils import escape

    navy, teal, ink, muted = (colors.HexColor(c) for c in ('#10243a', '#16a085', '#1d2b3a', '#5b6b7b'))
    line, zebra = colors.HexColor('#cfd8e1'), colors.HexColor('#f3f6f9')
    tone_fill = {'ok': colors.HexColor('#dff3e8'), 'alert': colors.HexColor('#fde4d3'), 'unknown': colors.HexColor('#e8ebef')}
    tone_ink = {'ok': colors.HexColor('#1b6b43'), 'alert': colors.HexColor('#a3400f'), 'unknown': colors.HexColor('#55606c')}
    severity_fill = {'Crítica': colors.HexColor('#f8d3d6'), 'Alta': colors.HexColor('#fde4d3'),
                     'Média': colors.HexColor('#fdf0cf'), 'Baixa': colors.HexColor('#e1ecf7'),
                     'Informativa': colors.HexColor('#e8ebef')}

    base = ParagraphStyle('base', fontName='Helvetica', fontSize=9, leading=12, textColor=ink, alignment=TA_LEFT)
    small = ParagraphStyle('small', parent=base, fontSize=7.6, leading=9.6)
    small_muted = ParagraphStyle('small_muted', parent=small, textColor=muted)
    cell_bold = ParagraphStyle('cell_bold', parent=small, fontName='Helvetica-Bold')
    head_cell = ParagraphStyle('head_cell', parent=small, fontName='Helvetica-Bold', textColor=colors.white)
    h1 = ParagraphStyle('h1', parent=base, fontName='Helvetica-Bold', fontSize=15, leading=19, textColor=navy,
                        spaceBefore=4, spaceAfter=6)
    h2 = ParagraphStyle('h2', parent=base, fontName='Helvetica-Bold', fontSize=11.5, leading=15, textColor=navy,
                        spaceBefore=8, spaceAfter=4)
    h3 = ParagraphStyle('h3', parent=base, fontName='Helvetica-Bold', fontSize=9.5, leading=13, textColor=ink,
                        spaceBefore=6, spaceAfter=3)
    body = ParagraphStyle('body', parent=base, spaceAfter=4)
    bullet = ParagraphStyle('bullet', parent=body, leftIndent=10, bulletIndent=0)
    kpi_number = ParagraphStyle('kpi_number', parent=base, fontName='Helvetica-Bold', fontSize=20, leading=24, spaceAfter=2)

    def p(text, style=body):
        return Paragraph(escape(text if isinstance(text, str) else js_text(text)), style)

    def when(value):
        moment = parse_instant(value, tz)
        return moment.astimezone(tz).strftime('%d/%m/%Y %H:%M') if moment else 'Não disponível'

    offset = generated.astimezone(tz).utcoffset()
    minutes = int(offset.total_seconds() // 60)
    zone = 'UTC' if minutes == 0 else f'UTC{"+" if minutes > 0 else "-"}{abs(minutes) // 60:02d}:{abs(minutes) % 60:02d}'
    generated_text = generated.astimezone(tz).strftime('%d/%m/%Y %H:%M') + ' (' + zone + ')'
    client_label = company or 'Cliente ' + data['client_id'][:8]

    def table(rows, widths, *, header=True, styles=()):
        result = Table(rows, colWidths=[w * mm for w in widths], repeatRows=1 if header else 0)
        commands = [('GRID', (0, 0), (-1, -1), 0.35, line), ('VALIGN', (0, 0), (-1, -1), 'TOP'),
                    ('LEFTPADDING', (0, 0), (-1, -1), 4), ('RIGHTPADDING', (0, 0), (-1, -1), 4),
                    ('TOPPADDING', (0, 0), (-1, -1), 3), ('BOTTOMPADDING', (0, 0), (-1, -1), 3)]
        if header:
            commands += [('BACKGROUND', (0, 0), (-1, 0), navy),
                         ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, zebra])]
        result.setStyle(TableStyle(commands + list(styles)))
        return result

    def heads(*names):
        return [p(name, head_cell) for name in names]

    rows = _summaries(data, tz)
    analysed = [r for r in rows if r['controls']]
    total_ok = sum(r['controls']['ok'] for r in analysed)
    total_alert = sum(r['controls']['alert'] for r in analysed)
    total_unknown = sum(r['controls']['unknown'] for r in analysed)
    checks = total_ok + total_alert + total_unknown
    findings = [(r, f) for r in rows for f in r['findings']]
    severities = {s: sum(f.get('severity') == s for _, f in findings) for s in SEVERITY_ORDER}
    network = data['network']
    presence = (network or {}).get('metadata', {}).get('presence_counts') or {}
    alerts_by_control = {}
    for r in analysed:
        for control in r['controls']['controls']:
            if control['tone'] == 'alert':
                alerts_by_control.setdefault(control['id'], []).append(r['name'])

    story = []
    # Cover.
    story += [Spacer(1, 22 * mm), p('RELATÓRIO DE SEGURANÇA', ParagraphStyle('kicker', parent=base, fontName='Helvetica-Bold',
                                                                            fontSize=10, textColor=teal, leading=13)),
              p(client_label, ParagraphStyle('cover_title', parent=base, fontName='Helvetica-Bold', fontSize=26,
                                             leading=31, textColor=navy, spaceBefore=4, spaceAfter=6)),
              p('Postura de segurança dos computadores Windows e dispositivos da rede', ParagraphStyle(
                  'cover_sub', parent=base, fontSize=12, leading=16, textColor=muted, spaceAfter=14))]
    facts = [[p('Cliente', cell_bold), p(data['client_id'], small)],
             [p('Gerado em', cell_bold), p(generated_text, small)],
             [p('Computadores', cell_bold), p(f'{len(rows)} {"registrado" if len(rows) == 1 else "registrados"}' + (' (lista limitada aos primeiros '
                                                                             f'{MAX_REPORT_ENDPOINTS})' if data['endpoints_truncated'] else ''), small)],
             [p('Rede', cell_bold), p(f'{js_text(network["metadata"]["scope"])}, varredura de {when(network["metadata"]["completed_at"])}'
                                      if network else 'Nenhuma varredura de rede recebida', small)],
             [p('Origem dos dados', cell_bold), p('Berga Sentinel: agente somente leitura nos computadores e auditor de rede autorizado', small)]]
    story.append(table(facts, [38, 140], header=False, styles=[('BACKGROUND', (0, 0), (0, -1), zebra)]))
    story.append(Spacer(1, 10 * mm))

    def kpi(number, captions, color):
        caption = captions[0] if number == 1 else captions[1]  # "1 computador", "0 computadores"
        return [Paragraph(f'<font color="{color}">{escape(js_text(number))}</font>', kpi_number), p(caption, small_muted)]
    kpis = Table([[kpi(len(rows), ('computador', 'computadores'), '#10243a'),
                   kpi(total_ok, ('verificação OK', 'verificações OK'), '#1b6b43'),
                   kpi(total_alert, ('ponto de atenção', 'pontos de atenção'), '#a3400f'),
                   kpi(len(findings), ('achado das regras', 'achados das regras'), '#10243a'),
                   kpi(presence.get('online', 0) if network else '—',
                       ('dispositivo online na rede', 'dispositivos online na rede'), '#10243a')]],
                 colWidths=[35.6 * mm] * 5)
    kpis.setStyle(TableStyle([('BOX', (0, 0), (-1, -1), 0.5, line), ('INNERGRID', (0, 0), (-1, -1), 0.5, line),
                              ('VALIGN', (0, 0), (-1, -1), 'TOP'), ('TOPPADDING', (0, 0), (-1, -1), 7),
                              ('BOTTOMPADDING', (0, 0), (-1, -1), 7), ('LEFTPADDING', (0, 0), (-1, -1), 7)]))
    story += [kpis, Spacer(1, 10 * mm),
              p('Documento confidencial. Contém informações sobre a configuração de segurança do ambiente do cliente; '
                'compartilhe apenas com pessoas autorizadas.', small_muted), PageBreak()]

    # Executive summary.
    story.append(p('1. Resumo executivo', h1))
    if not rows:
        story.append(p('Nenhum computador está registrado para este cliente.'))
    else:
        story.append(p(('Foi avaliado 1 computador' if len(rows) == 1 else f'Foram avaliados {len(rows)} computadores')
                       + f' com o agente Berga Sentinel; {len(analysed)} {"tem" if len(analysed) == 1 else "têm"} análise atual. '
                       f'Das {checks} verificações dos controles do Windows, {total_ok} estão OK, {total_alert} '
                       f'{"pede" if total_alert == 1 else "pedem"} atenção e {total_unknown} não '
                       f'{"pôde" if total_unknown == 1 else "puderam"} ser verificadas.'))
        if findings:
            story.append(p('Achados das regras de análise por severidade: ' + ', '.join(
                f'{name}: {count}' for name, count in severities.items() if count) + '.'))
        else:
            story.append(p('As regras de análise não geraram achados nas análises atuais. Isso não comprova '
                           'segurança: vale só para os controles avaliados.'))
        if network:
            offline = presence.get('offline', 0)
            story.append(p(f'Na rede {js_text(network["metadata"]["scope"])}, o auditor encontrou '
                           f'{network["metadata"]["device_count"]} dispositivos na última varredura '
                           f'({presence.get("online", 0)} online e {presence.get("no_response", 0)} sem resposta).'
                           + (f' {offline} {"dispositivo visto" if offline == 1 else "dispositivos vistos"} em '
                              f'varreduras anteriores {"está" if offline == 1 else "estão"} offline agora.' if offline else '')
                           + _network_findings_sentence(network['metadata'])))
    if alerts_by_control:
        story.append(p('Principais pontos de atenção e recomendações', h2))
        attention = [heads('Controle', 'Computadores afetados', 'Recomendação')]
        order = list(CONTROL_SHORT_NAMES)
        for control_id in sorted(alerts_by_control, key=lambda c: (-len(alerts_by_control[c]), order.index(c))):
            names = alerts_by_control[control_id]
            attention.append([p(CONTROL_SHORT_NAMES[control_id], cell_bold),
                              p(f'{len(names)} de {len(analysed)}: ' + ', '.join(names[:12])
                                + (f' e mais {len(names) - 12}' if len(names) > 12 else ''), small),
                              p(CONTROL_GUIDANCE[control_id], small)])
        story.append(table(attention, [32, 56, 90]))
    elif analysed:
        story.append(p(f'Nenhum dos {len(CONTROL_SHORT_NAMES)} controles verificados pede atenção nas análises atuais.'))

    # Control matrix.
    if rows:
        story += [CondPageBreak(60 * mm), p('2. Controles por computador', h1),
                  p('Situação de cada controle do Windows na coleta mais recente analisada. "Não verif." (não verificado) '
                    'significa que o dado não foi coletado ou que o agente é anterior ao controle; não indica que esteja '
                    'seguro.',
                    small_muted), Spacer(1, 2 * mm)]
        matrix_head = ParagraphStyle('matrix_head', parent=head_cell, fontSize=6.1, leading=7.4)
        matrix_name = ParagraphStyle('matrix_name', parent=cell_bold, fontSize=6.4, leading=7.8)
        matrix_text = {'ok': 'OK', 'alert': 'Atenção', 'unknown': 'Não verif.'}
        matrix = [[p('Computador', matrix_head)] + [p(name, matrix_head) for name in CONTROL_SHORT_NAMES.values()]]
        styles = []
        for index, r in enumerate(rows, start=1):
            row = [p(r['name'], matrix_name)]
            if r['controls']:
                for column, control in enumerate(r['controls']['controls'], start=1):
                    row.append(p(matrix_text[control['tone']], ParagraphStyle(
                        f'tone_{control["tone"]}', parent=small, fontSize=6.1, leading=7.6, fontName='Helvetica-Bold',
                        textColor=tone_ink[control['tone']])))
                    styles.append(('BACKGROUND', (column, index), (column, index), tone_fill[control['tone']]))
            else:
                row += [p('Sem análise atual', small_muted)] + [''] * (len(CONTROL_SHORT_NAMES) - 1)
                styles.append(('SPAN', (1, index), (-1, index)))
            matrix.append(row)
        count = len(CONTROL_SHORT_NAMES)
        styles += [('LEFTPADDING', (1, 0), (-1, -1), 1.5), ('RIGHTPADDING', (1, 0), (-1, -1), 1.5)]
        story.append(table(matrix, [34] + [144 / count] * count, styles=styles))
        overview = [heads('Computador', 'Windows', 'Contato', 'Última coleta', 'OK', 'Atenção', 'Não verif.', 'Achados')]
        for r in rows:
            endpoint, meta, controls = r['computer']['endpoint'], r['computer']['inventory'], r['controls']
            contact = CONTACT_TEXT.get(endpoint.get('contact_state'), label(endpoint.get('contact_state'))) \
                if endpoint.get('enabled') else 'Registro desativado'
            overview.append([p(r['name'], cell_bold), p(windows_summary(r['profile']['windows']) or 'Não informado', small),
                             p(contact, small), p(when((meta or {}).get('completed_at')), small)]
                            + [p(js_text(controls[key]) if controls else '—', small) for key in ('ok', 'alert', 'unknown')]
                            + [p(js_text(len(r['findings'])), small)])
        story += [Spacer(1, 4 * mm), table(overview, [34, 42, 20, 26, 11, 15, 15, 15])]

    # One section per computer.
    for number, r in enumerate(rows, start=1):
        computer, profile, controls = r['computer'], r['profile'], r['controls']
        endpoint, meta, analysis = computer['endpoint'], computer['inventory'], computer['analysis']
        w, hw = profile['windows'], profile['hardware']
        story += [PageBreak(), p('3. Detalhes por computador', h1)] if number == 1 else [CondPageBreak(90 * mm)]
        title = [p(r['name'], h2)]
        identity = [[p('Windows', cell_bold), p(' · '.join(js_text(x) for x in (w['edition'], f'versão {js_text(w["version"])}' if w['version'] else None,
                                                                               f'build {js_text(w["build"])}' if w['build'] else None,
                                                                               w['architecture']) if x) or 'Não informado', small),
                     p('Processador', cell_bold), p(hw['cpu'] or 'Não informado', small)],
                    [p('Memória RAM', cell_bold), p(bytes_text(hw['ram']) if hw['ram'] is not None else 'Não informada', small),
                     p('Ligado há', cell_bold), p(duration_text(w['uptime']) if w['uptime'] is not None else 'Não informado', small)],
                    [p('Armazenamento', cell_bold),
                     p(f'{profile["disk_count"]} {"disco" if profile["disk_count"] == 1 else "discos"}'
                       + (f' · {bytes_text(profile["storage"]["free"])} livres de {bytes_text(profile["storage"]["total"])}'
                          if profile['storage'] else ''), small),
                     p('Rede', cell_bold),
                     p(f'{profile["adapter_count"]} {"adaptador" if profile["adapter_count"] == 1 else "adaptadores"}'
                       + (f' · {profile["active_adapters"]} {"ativo" if profile["active_adapters"] == 1 else "ativos"}'
                          if profile['adapters'] else ''), small)],
                    [p('Última coleta', cell_bold), p(when((meta or {}).get('completed_at')), small),
                     p('Contato com o servidor', cell_bold),
                     p((CONTACT_TEXT.get(endpoint.get('contact_state'), label(endpoint.get('contact_state')))
                        if endpoint.get('enabled') else 'Registro desativado')
                       + (f' · último em {when(endpoint.get("last_contact_at"))}' if endpoint.get('last_contact_at') else ''), small)],
                    [p('Identificador', cell_bold), p(endpoint['endpoint_id'], small_muted),
                     p('Análise', cell_bold),
                     p(f'{label((analysis or {}).get("effective_state"))} · regras {js_text(analysis.get("rules_version"))[:12]}'
                       if analysis else 'Sem análise atual', small)]]
        block = title + [table(identity, [28, 61, 30, 59], header=False,
                               styles=[('BACKGROUND', (0, 0), (0, -1), zebra), ('BACKGROUND', (2, 0), (2, -1), zebra)])]
        story.append(KeepTogether(block))
        if profile['disks']:
            disk_rows = [heads('Disco', 'Capacidade', 'Livre', 'Uso')]
            for d in profile['disks']:
                disk_rows.append([p(js_text(d['name']), small), p(bytes_text(d['total']) if d['total'] is not None else '—', small),
                                  p(bytes_text(d['free']) if d['free'] is not None else '—', small),
                                  p((f'{d["percent"]}%' if d['percent'] is not None else 'Não informado')
                                    + (' · pouco espaço' if d['low'] else ''), small)])
            story += [p('Discos', h3), table(disk_rows, [50, 40, 40, 48])]
        if controls:
            control_rows = [heads('Controle', 'Situação', 'Detalhes')]
            styles = []
            for index, control in enumerate(controls['controls'], start=1):
                control_rows.append([p(control['title'], cell_bold),
                                     Paragraph(f'<b>{escape(TONE_TEXT[control["tone"]])}</b><br/>{escape(control["status"])}',
                                               ParagraphStyle(f'status_{control["tone"]}', parent=small,
                                                              textColor=tone_ink[control['tone']])),
                                     Paragraph('<br/>'.join(escape(d) for d in control['details']) or '—', small)])
                styles.append(('BACKGROUND', (1, index), (1, index), tone_fill[control['tone']]))
            story += [p(f'Controles de segurança ({controls["ok"]} OK · {controls["alert"]} com atenção · '
                        f'{controls["unknown"]} não verificados)', h3),
                      table(control_rows, [44, 52, 82], styles=styles)]
        else:
            story.append(p('Sem análise atual para este computador: os controles não puderam ser avaliados. '
                           'Ausência de dados não significa ausência de risco.', small_muted))
        if r['findings']:
            ordered = sorted(r['findings'], key=lambda f: SEVERITY_ORDER.index(f.get('severity'))
                             if f.get('severity') in SEVERITY_ORDER else 99)
            finding_rows = [heads('Severidade', 'Achado', 'Evidência', 'Recomendação')]
            styles = []
            for index, finding in enumerate(ordered, start=1):
                finding_rows.append([p(js_text(finding.get('severity')), cell_bold), p(js_text(finding.get('title')), small),
                                     p(evidence_text(finding.get('evidence')), small), p(js_text(finding.get('recommendation')), small)])
                styles.append(('BACKGROUND', (0, index), (0, index),
                               severity_fill.get(finding.get('severity'), zebra)))
            story.append(KeepTogether([p('Achados das regras de análise', h3),
                                       table(finding_rows, [22, 42, 54, 60], styles=styles)]))
        elif analysis:
            story.append(p('As regras de análise não geraram achados para este computador.', small_muted))
        if profile['gaps']:
            story.append(p(f'Lacunas de coleta do inventário ({len(profile["gaps"])}): ' + '; '.join(
                f'{g["label"]}: {g["value"]}' for g in profile['gaps'][:20]) + ('…' if len(profile['gaps']) > 20 else ''),
                small_muted))

    # Network.
    section = 4 if rows else 3
    story += [PageBreak(), p(f'{section}. Dispositivos na rede', h1)]
    if not network:
        story.append(p('Nenhuma varredura de rede foi recebida para este cliente. Rode o auditor de rede com o envio '
                       'ao servidor ligado para incluir esta seção.'))
    else:
        meta = network['metadata']
        story.append(p(f'Rede {js_text(meta["scope"])}, varredura concluída em {when(meta["completed_at"])}, '
                       f'{meta["addresses_scanned"]} endereços verificados. Gateway: {js_text(meta.get("gateway") or "não identificado")}. '
                       f'Offline indica um dispositivo que respondeu numa varredura dos últimos '
                       f'{(meta.get("history") or {}).get("days", 30)} dias desta rede e não respondeu agora. Tipo e '
                       'sistema são estimativas.', small_muted))
        story.append(Spacer(1, 2 * mm))
        device_rows = [heads('Endereço', 'Nome', 'Fabricante / tipo', 'MAC', 'Portas abertas', 'Situação')]
        styles = []
        for index, device in enumerate(network['devices'], start=1):
            presence_state = device.get('presence') or ('online' if device.get('active') else 'no_response')
            kind = ' · '.join(js_text(x) for x in (device.get('vendor'), device.get('device_type') or device.get('os_hint')) if x)
            device_rows.append([Paragraph(f'<b>{escape(device["ip"])}</b><br/>{escape(ROLE_NAMES.get(device.get("role"), js_text(device.get("role"))))}', small),
                                p(device.get('hostname') or 'Sem nome', small), p(kind or '—', small),
                                p(device.get('mac') or '—', small),
                                p(', '.join(str(port) for port in device.get('open_ports') or []) or 'Nenhuma da lista', small),
                                Paragraph(f'<b>{escape(LABELS.get(presence_state, presence_state))}</b><br/>'
                                          + escape('Visto em ' + when(device.get('last_seen_at')) if device.get('last_seen_at')
                                                   else 'Nunca respondeu'), small)])
            styles.append(('BACKGROUND', (5, index), (5, index),
                           tone_fill['ok' if presence_state == 'online' else 'unknown' if presence_state == 'no_response' else 'alert']))
        story.append(table(device_rows, [27, 33, 38, 27, 24, 29], styles=styles))
        if network['truncated']:
            story.append(p(f'Lista limitada aos primeiros {MAX_REPORT_NETWORK_DEVICES} dispositivos.', small_muted))
        net_findings = meta.get('findings') or []
        story += [Spacer(1, 4 * mm), p('Achados da rede', h2)]
        if not net_findings:
            story.append(p('Nenhum achado nos dispositivos que responderam à última varredura. Isso vale só para as '
                           'portas e protocolos verificados.', small))
        else:
            story.append(p('"Observado" é o que o próprio serviço mostrou; "a investigar" é só uma porta aberta, que '
                           'sozinha não confirma problema; "mudança" vem do histórico dos últimos dias.', small_muted))
            finding_rows = [heads('Severidade', 'Achado', 'Onde', 'Base', 'O que fazer')]
            finding_styles = []
            for index, item in enumerate(net_findings, start=1):
                where = ' · '.join(x for x in (js_text(item.get('hostname')) if item.get('hostname') else None, item['ip'],
                                               f'porta {item["port"]}' if item.get('port') else None) if x)
                finding_rows.append([p(item['severity'], cell_bold), p(item['title'], small), p(where, small),
                                     p(NETWORK_BASIS_NAMES.get(item['basis'], item['basis']), small),
                                     p(item['recommendation'], small)])
                finding_styles.append(('BACKGROUND', (0, index), (0, index),
                                       tone_fill['alert' if item['severity'] in ('Crítica', 'Alta', 'Média') else 'unknown']))
            story.append(table(finding_rows, [20, 42, 36, 20, 60], styles=finding_styles))

    # Method and limits.
    story += [CondPageBreak(70 * mm), p(f'{section + 1}. Metodologia e limitações', h1)]
    for note in ('O agente Berga Sentinel coleta dados somente para leitura nos computadores Windows e envia ao servidor '
                 'do cliente por canal autenticado (mTLS). Nenhuma configuração é alterada pela coleta.',
                 'Os achados vêm das regras versionadas do motor de análise. Os demais controles são indicativos: '
                 'mostram o estado informado pelo Windows sem gerar achado.',
                 f'Windows Update pede atenção com atualizações pendentes, reinício pendente, pausa, serviço desativado ou '
                 f'mais de {UPDATE_ATTENTION_DAYS} dias sem instalar. As assinaturas do Defender pedem atenção com mais de '
                 f'{SIGNATURE_ATTENTION_DAYS} dias.',
                 'O relatório reflete a coleta mais recente de cada computador. Um computador desligado ou sem contato '
                 'mostra o último estado conhecido.',
                 'A varredura de rede é feita por um computador autorizado na rede local; dispositivos que não respondem '
                 'podem não aparecer.',
                 'As recomendações devem ser revisadas pelo responsável técnico antes de qualquer mudança.'):
        story.append(Paragraph(escape(note), bullet, bulletText='•'))

    class NumberedCanvas(pdf_canvas.Canvas):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self._pages = []

        def showPage(self):
            self._pages.append(dict(self.__dict__))
            self._startPage()

        def save(self):
            total = len(self._pages)
            for state in self._pages:
                self.__dict__.update(state)
                self._decorate(total)
                super().showPage()
            super().save()

        def _decorate(self, total):
            width, height = A4
            self.saveState()
            if self._pageNumber == 1:
                self.setFillColor(navy)
                self.rect(0, height - 14 * mm, width, 14 * mm, stroke=0, fill=1)
                self.setFillColor(colors.white)
                self.setFont('Helvetica-Bold', 11)
                self.drawString(16 * mm, height - 9 * mm, 'BERGA SENTINEL')
                self.setFont('Helvetica', 8)
                self.drawRightString(width - 16 * mm, height - 9 * mm, 'SECURITY INTELLIGENCE')
            else:
                self.setStrokeColor(teal)
                self.setLineWidth(1.2)
                self.line(16 * mm, height - 12 * mm, width - 16 * mm, height - 12 * mm)
                self.setFillColor(navy)
                self.setFont('Helvetica-Bold', 8)
                self.drawString(16 * mm, height - 10 * mm, 'BERGA SENTINEL · RELATÓRIO DE SEGURANÇA')
                self.setFont('Helvetica', 8)
                self.drawRightString(width - 16 * mm, height - 10 * mm, client_label[:70])
            self.setFillColor(muted)
            self.setFont('Helvetica', 7)
            self.drawString(16 * mm, 9 * mm, f'Confidencial · gerado em {generated_text}')
            self.drawRightString(width - 16 * mm, 9 * mm, f'Página {self._pageNumber} de {total}')
            self.restoreState()

    buffer = BytesIO()
    document = SimpleDocTemplate(buffer, pagesize=A4, leftMargin=16 * mm, rightMargin=16 * mm, topMargin=18 * mm,
                                 bottomMargin=16 * mm, title=f'Relatório de segurança · {client_label}',
                                 author='Berga Sentinel', subject='Postura de segurança', creator='Berga Sentinel')
    document.build(story, canvasmaker=NumberedCanvas)
    content = buffer.getvalue()
    if len(content) > MAX_REPORT_BYTES:
        raise DashboardResponseLimit('Report exceeds budget')
    return content


def build_report(reader, context, client_id, *, reference, company=None, tz=timezone.utc):
    data = collect_report(reader, context, client_id, reference)
    return render_report(data, company=company, tz=tz, generated=reference), report_filename(company, client_id, reference.astimezone(tz))
