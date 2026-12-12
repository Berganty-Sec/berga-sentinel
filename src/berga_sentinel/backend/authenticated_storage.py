"""Authenticated writes use the existing SQLite connection/limits infrastructure."""
from datetime import datetime, timedelta, timezone
import json as _json

from .models import AuthenticatedReceipt, ProcessingState, SnapshotConflict, StorageCapacityExceeded, UnauthorizedAgent
from .registry import resolve_principal
from .storage import SQLiteSnapshotRepository


class AuthenticatedSnapshotRepository(SQLiteSnapshotRepository):
    def save_authenticated(self, snapshot, principal):
        with self._connection() as db:
            db.execute('BEGIN IMMEDIATE')
            # Recheck under the write lock so concurrent administrative disable wins safely.
            if resolve_principal(db, principal.subject) != principal or snapshot.agent_id != principal.agent_id:
                raise UnauthorizedAgent('Client not authorized')
            key = (principal.client_id, principal.agent_id, snapshot.snapshot_id)
            existing = db.execute('SELECT * FROM authenticated_snapshots WHERE client_id=? AND agent_id=? AND snapshot_id=?', key).fetchone()
            if existing:
                if existing['digest'] != snapshot.digest or existing['content'] != snapshot.content:
                    raise SnapshotConflict('Snapshot conflict')
                received_at, state = existing['received_at'], ProcessingState(existing['state'])
            else:
                count, size = db.execute('''SELECT COUNT(*), COALESCE(SUM(payload_bytes),0) FROM
                    (SELECT payload_bytes FROM snapshots UNION ALL SELECT payload_bytes FROM authenticated_snapshots)''').fetchone()
                if count >= self.limits.max_records or size + len(snapshot.content) > self.limits.max_payload_bytes:
                    raise StorageCapacityExceeded('Storage capacity exceeded')
                received_at, state = datetime.now(timezone.utc).isoformat(), ProcessingState.PENDING
                db.execute('''INSERT INTO authenticated_snapshots
                    (client_id,agent_id,snapshot_id,endpoint_id,credential,content,digest,payload_bytes,
                     started_at,completed_at,received_at,state,authenticated)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,1)''',
                    (*key, principal.endpoint_id, principal.subject, snapshot.content, snapshot.digest,
                     len(snapshot.content), snapshot.started_at, snapshot.completed_at, received_at, state.value))
            db.commit()
            return AuthenticatedReceipt(existing is None, received_at, state, True, principal.agent_id,
                                        snapshot.snapshot_id, snapshot.digest, principal.endpoint_id)


# Network discovery from the desktop auditor (network_scan.v1). Separate additive
# schema with its own version, created only by an explicit administrative step.
import hashlib as _hashlib

from .migrations import require_migrated
from .models import StorageUnavailable

NETWORK_TABLES = {
    'network_scans': '''CREATE TABLE network_scans (
        client_id TEXT NOT NULL, agent_id TEXT NOT NULL, scan_id TEXT NOT NULL,
        endpoint_id TEXT NOT NULL, credential TEXT NOT NULL REFERENCES credentials(fingerprint),
        content BLOB NOT NULL, digest TEXT NOT NULL, payload_bytes INTEGER NOT NULL CHECK(payload_bytes>0),
        scope TEXT NOT NULL, started_at TEXT NOT NULL, completed_at TEXT NOT NULL,
        received_at TEXT NOT NULL, device_count INTEGER NOT NULL CHECK(device_count>=0),
        PRIMARY KEY(client_id,agent_id,scan_id),
        FOREIGN KEY(client_id,agent_id) REFERENCES agents(client_id,agent_id))''',
}
NETWORK_CHECKSUM = _hashlib.sha256('\n'.join(NETWORK_TABLES.values()).encode()).hexdigest()
# Newest scans kept per client; older ones are deleted on insert (bounded storage).
MAX_NETWORK_SCANS_PER_CLIENT = 100


class NetworkSchemaMissing(StorageUnavailable):
    """The administrator has not created the network discovery schema."""


def network_schema_present(db):
    return db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='network_migrations'").fetchone() is not None


def require_network_schema(db):
    """Version 1 (scans) alone, or versions 1 and 2 (scans plus asset history)."""
    if not network_schema_present(db):
        raise NetworkSchemaMissing('Explicit network schema initialization required')
    versions = [tuple(row) for row in db.execute('SELECT version,checksum FROM network_migrations ORDER BY version')]
    if versions not in ([(1, NETWORK_CHECKSUM)], [(1, NETWORK_CHECKSUM), (2, NETWORK_CHECKSUM_V2)]):
        raise ValueError('Unknown network schema')
    tables = dict(NETWORK_TABLES, **(NETWORK_TABLES_V2 if len(versions) == 2 else {}))
    for name, expected in tables.items():
        row = db.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone()
        if row is None or row[0] != expected:
            raise ValueError('Unknown network schema')


def initialize_network(repository):
    """Local explicit admin operation (install/update). Idempotent; never repairs."""
    require_migrated(repository)
    with repository._connection() as db:
        db.execute('BEGIN IMMEDIATE')
        if not network_schema_present(db):
            db.execute('CREATE TABLE network_migrations (version INTEGER PRIMARY KEY, checksum TEXT NOT NULL)')
            for sql in NETWORK_TABLES.values():
                db.execute(sql)
            db.execute('CREATE INDEX network_scans_latest ON network_scans(client_id,completed_at,scan_id)')
            db.execute('INSERT INTO network_migrations VALUES (?,?)', (1, NETWORK_CHECKSUM))
        require_network_schema(db)
        if not network_assets_present(db):
            _initialize_network_assets(db)
        require_network_schema(db)
        db.commit()


def save_network_scan(repository, scan, content, principal):
    """Store one validated canonical scan for an authenticated, enabled installation."""
    digest = _hashlib.sha256(content).hexdigest()
    with repository._connection() as db:
        db.execute('BEGIN IMMEDIATE')
        require_network_schema(db)
        if resolve_principal(db, principal.subject) != principal or scan['agent_id'] != principal.agent_id:
            raise UnauthorizedAgent('Client not authorized')
        key = (principal.client_id, principal.agent_id, scan['scan_id'])
        existing = db.execute('SELECT digest,content,received_at FROM network_scans WHERE client_id=? AND agent_id=? AND scan_id=?',
                              key).fetchone()
        if existing:
            if existing['digest'] != digest or existing['content'] != content:
                raise SnapshotConflict('Network scan conflict')
            received_at = existing['received_at']
        else:
            count, size = db.execute('SELECT COUNT(*),COALESCE(SUM(payload_bytes),0) FROM network_scans').fetchone()
            if count >= repository.limits.max_records or size + len(content) > repository.limits.max_payload_bytes:
                raise StorageCapacityExceeded('Storage capacity exceeded')
            received_at = datetime.now(timezone.utc).isoformat()
            db.execute('''INSERT INTO network_scans (client_id,agent_id,scan_id,endpoint_id,credential,content,digest,
                payload_bytes,scope,started_at,completed_at,received_at,device_count) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)''',
                (*key, principal.endpoint_id, principal.subject, content, digest, len(content), scan['scope'],
                 scan['started_at'], scan['completed_at'], received_at, len(scan['devices'])))
            db.execute('''DELETE FROM network_scans WHERE client_id=? AND rowid NOT IN (SELECT rowid FROM network_scans
                WHERE client_id=? ORDER BY received_at DESC,scan_id DESC LIMIT ?)''',
                (principal.client_id, principal.client_id, MAX_NETWORK_SCANS_PER_CLIENT))
            if network_assets_present(db):
                track_network_assets(db, principal.client_id, principal.agent_id, scan)
        db.commit()
        return {'created': existing is None, 'received_at': received_at, 'authenticated': True,
                'agent_id': principal.agent_id, 'endpoint_id': principal.endpoint_id, 'scan_id': scan['scan_id'],
                'digest': digest, 'device_count': len(scan['devices'])}


# Network asset history (network schema version 2). One row per device per auditor
# installation and scanned network, plus an append-only, bounded event log. Built
# from the stored scans when the schema is created and updated on every new scan,
# so presence no longer depends on how many scans are kept.
NETWORK_TABLES_V2 = {
    'network_assets': '''CREATE TABLE network_assets (
        client_id TEXT NOT NULL, agent_id TEXT NOT NULL, scope TEXT NOT NULL, asset_key TEXT NOT NULL,
        mac TEXT, mac_random INTEGER NOT NULL CHECK(mac_random IN (0,1)),
        first_seen_at TEXT NOT NULL, last_seen_at TEXT, last_scan_at TEXT NOT NULL,
        state TEXT NOT NULL CHECK(state IN ('online','offline','unconfirmed')),
        last_ip TEXT NOT NULL, ips TEXT NOT NULL, hostname TEXT, hostnames TEXT NOT NULL,
        vendor TEXT, device_type TEXT, os_hint TEXT, ports TEXT NOT NULL,
        seen_count INTEGER NOT NULL CHECK(seen_count>=0),
        PRIMARY KEY(client_id,agent_id,scope,asset_key),
        FOREIGN KEY(client_id,agent_id) REFERENCES agents(client_id,agent_id))''',
    'network_events': '''CREATE TABLE network_events (
        event_id INTEGER PRIMARY KEY AUTOINCREMENT,
        client_id TEXT NOT NULL, agent_id TEXT NOT NULL, scope TEXT NOT NULL, asset_key TEXT NOT NULL,
        scan_id TEXT NOT NULL, occurred_at TEXT NOT NULL,
        kind TEXT NOT NULL CHECK(kind IN ('new_device','back_online','went_offline','ip_changed',
            'hostname_changed','port_opened','port_closed')),
        ip TEXT NOT NULL, detail TEXT NOT NULL,
        FOREIGN KEY(client_id,agent_id) REFERENCES agents(client_id,agent_id))''',
}
NETWORK_CHECKSUM_V2 = _hashlib.sha256('\n'.join(NETWORK_TABLES_V2.values()).encode()).hexdigest()
NETWORK_EVENT_KINDS = ('new_device', 'back_online', 'went_offline', 'ip_changed', 'hostname_changed',
                       'port_opened', 'port_closed')
# A device that answered before and has not answered for this long is offline (an event
# is recorded once). Scans run every 15 minutes; phones asleep for minutes stay online.
NETWORK_OFFLINE_AFTER_SECONDS = 2 * 3600
MAX_NETWORK_EVENTS_PER_SCAN = 200
MAX_NETWORK_EVENTS_PER_CLIENT = 5000
MAX_ASSET_HISTORY = 8  # previous IPs and hostnames remembered per asset


def network_asset_key(device):
    """Same identity the dashboard always used: the MAC, or the IP when no MAC was seen."""
    return device['mac'] or 'ip:' + device['ip']


def _mac_random(mac):
    return bool(mac) and bool(int(mac[:2], 16) & 0x02)


def network_assets_present(db):
    return (network_schema_present(db) and db.execute(
        'SELECT 1 FROM network_migrations WHERE version=2').fetchone() is not None)


def _event(db, client_id, agent_id, scope, key, scan, kind, ip, **detail):
    db.execute('''INSERT INTO network_events (client_id,agent_id,scope,asset_key,scan_id,occurred_at,kind,ip,detail)
        VALUES (?,?,?,?,?,?,?,?,?)''', (client_id, agent_id, scope, key, scan['scan_id'], scan['completed_at'],
                                       kind, ip, _json.dumps(detail, sort_keys=True, separators=(',', ':'))))


def track_network_assets(db, client_id, agent_id, scan):
    """Update assets and record events for one validated scan (caller holds the write transaction).

    Events: new_device (never seen before; not for the very first scan of a network,
    which is the baseline), back_online, went_offline, ip_changed, hostname_changed,
    port_opened / port_closed (only when the device answered TCP now, so a host that
    timed out is not reported as having closed everything). A scan older than what is
    already processed (resent after an outage) only widens first/last seen.
    """
    scope, completed = scan['scope'], scan['completed_at']
    completed_time = datetime.fromisoformat(completed)
    rows = {r['asset_key']: r for r in db.execute(
        'SELECT * FROM network_assets WHERE client_id=? AND agent_id=? AND scope=?', (client_id, agent_id, scope))}
    newest = max((r['last_scan_at'] for r in rows.values()), default=None,
                 key=lambda value: datetime.fromisoformat(value))
    late = newest is not None and datetime.fromisoformat(newest) >= completed_time
    baseline = not rows
    budget = [MAX_NETWORK_EVENTS_PER_SCAN]

    def event(key, kind, ip, **detail):
        if not late and budget[0] > 0:
            budget[0] -= 1
            _event(db, client_id, agent_id, scope, key, scan, kind, ip, **detail)

    def remember(history, value):
        values = [v for v in _json.loads(history) if v != value]
        return _json.dumps(([value] if value else []) + values[:MAX_ASSET_HISTORY - 1])

    def earlier(a, b):
        return a if b is None or (a is not None and datetime.fromisoformat(a) < datetime.fromisoformat(b)) else b

    def later(a, b):
        return a if b is None or (a is not None and datetime.fromisoformat(a) > datetime.fromisoformat(b)) else b

    seen, answered = set(), set()
    for device in scan['devices']:
        key, ip, active = network_asset_key(device), device['ip'], device['active']
        if key in seen:
            continue
        seen.add(key)
        ports = sorted(device['open_ports'])
        row = rows.get(key)
        if row is None:
            db.execute('''INSERT INTO network_assets VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)''', (
                client_id, agent_id, scope, key, device['mac'], int(_mac_random(device['mac'])), completed,
                completed if active else None, completed, 'online' if active else 'unconfirmed', ip,
                _json.dumps([ip]), device['hostname'], _json.dumps([device['hostname']] if device['hostname'] else []),
                device['vendor'], device['device_type'], device['os_hint'], _json.dumps(ports), int(active)))
            if active and not baseline:
                event(key, 'new_device', ip, mac=device['mac'], hostname=device['hostname'],
                      vendor=device['vendor'], device_type=device['device_type'], ports=ports)
            continue
        if late:
            db.execute('''UPDATE network_assets SET first_seen_at=?, last_seen_at=? WHERE client_id=? AND agent_id=?
                AND scope=? AND asset_key=?''', (earlier(completed, row['first_seen_at']),
                                                 later(completed, row['last_seen_at']) if active else row['last_seen_at'],
                                                 client_id, agent_id, scope, key))
            continue
        if not active:
            db.execute('UPDATE network_assets SET last_scan_at=? WHERE client_id=? AND agent_id=? AND scope=? AND asset_key=?',
                       (completed, client_id, agent_id, scope, key))
            continue
        answered.add(key)
        if row['state'] == 'offline':
            event(key, 'back_online', ip, offline_since=row['last_seen_at'])
        if row['last_ip'] != ip:
            event(key, 'ip_changed', ip, before=row['last_ip'], after=ip)
        hostname = device['hostname'] or row['hostname']
        if device['hostname'] and row['hostname'] and device['hostname'] != row['hostname']:
            event(key, 'hostname_changed', ip, before=row['hostname'], after=device['hostname'])
        before_ports = _json.loads(row['ports'])
        answered_tcp = 'TCP' in device['discovered_by'] or bool(ports)
        if answered_tcp:
            for port in sorted(set(ports) - set(before_ports))[:16]:
                event(key, 'port_opened', ip, port=port)
            for port in sorted(set(before_ports) - set(ports))[:16]:
                event(key, 'port_closed', ip, port=port)
        db.execute('''UPDATE network_assets SET last_seen_at=?, last_scan_at=?, state='online', last_ip=?, ips=?,
            hostname=?, hostnames=?, vendor=COALESCE(?,vendor), device_type=COALESCE(?,device_type),
            os_hint=COALESCE(?,os_hint), ports=?, seen_count=seen_count+1
            WHERE client_id=? AND agent_id=? AND scope=? AND asset_key=?''', (
            completed, completed, ip, remember(row['ips'], ip), hostname,
            remember(row['hostnames'], device['hostname']) if device['hostname'] else row['hostnames'],
            device['vendor'], device['device_type'], device['os_hint'],
            _json.dumps(ports if answered_tcp else before_ports), client_id, agent_id, scope, key))
    if late:
        return
    for key, row in rows.items():
        if key in answered:
            continue
        if key not in seen:
            db.execute('UPDATE network_assets SET last_scan_at=? WHERE client_id=? AND agent_id=? AND scope=? AND asset_key=?',
                       (completed, client_id, agent_id, scope, key))
        if row['state'] == 'online' and row['last_seen_at'] is not None and (
                completed_time - datetime.fromisoformat(row['last_seen_at'])).total_seconds() >= NETWORK_OFFLINE_AFTER_SECONDS:
            db.execute("UPDATE network_assets SET state='offline' WHERE client_id=? AND agent_id=? AND scope=? AND asset_key=?",
                       (client_id, agent_id, scope, key))
            event(key, 'went_offline', row['last_ip'], last_seen_at=row['last_seen_at'])
    db.execute('''DELETE FROM network_events WHERE client_id=? AND event_id NOT IN (SELECT event_id FROM network_events
        WHERE client_id=? ORDER BY event_id DESC LIMIT ?)''', (client_id, client_id, MAX_NETWORK_EVENTS_PER_CLIENT))


def _initialize_network_assets(db):
    """Create schema version 2 and build it from the scans already stored, oldest first."""
    from ..agent.models import validate_network_scan
    for sql in NETWORK_TABLES_V2.values():
        db.execute(sql)
    db.execute('CREATE INDEX network_events_latest ON network_events(client_id,event_id)')
    rows = db.execute('SELECT client_id,agent_id,content FROM network_scans').fetchall()
    scans = []
    for row in rows:
        scan = validate_network_scan(_json.loads(row['content'].decode('utf-8')))
        scans.append((datetime.fromisoformat(scan['completed_at']), scan['scan_id'], row['client_id'], row['agent_id'], scan))
    for _, _, client_id, agent_id, scan in sorted(scans, key=lambda item: item[:2]):
        track_network_assets(db, client_id, agent_id, scan)
    db.execute('INSERT INTO network_migrations VALUES (?,?)', (2, NETWORK_CHECKSUM_V2))


# ---------------------------------------------------------------------------
# Network findings. Computed on read from the latest scan of a scope (and the
# recent change events), never stored: a new rule or threshold applies at once to
# what the dashboard, the alerts and the report show. Each finding says how it is
# known: 'observado' (the service itself showed it), 'a investigar' (only an open
# port, which alone is not a confirmed problem) or 'mudança' (a recent change).
# No rule calls a device malicious, and nothing is deduced from a version number.
NETWORK_FINDINGS_RECENT_DAYS = 7
NETWORK_DATABASE_PORTS = {1433: 'SQL Server', 1521: 'Oracle', 3306: 'MySQL/MariaDB', 5432: 'PostgreSQL',
                          6379: 'Redis', 27017: 'MongoDB'}
NETWORK_ADMIN_PORTS = {5900: 'VNC', 8291: 'Winbox do MikroTik', 7547: 'TR-069 (gerência da operadora)',
                       5555: 'depuração Android (ADB)', 23: 'Telnet', 3389: 'Área de Trabalho Remota'}
NETWORK_CAMERA_PORTS = {37777: 'DVR/NVR Dahua', 34567: 'DVR/NVR XMEye'}
NETWORK_RULES = {
    # rule_id: (severity, basis, title, recommendation)
    'net.telnet': ('Alta', 'observado', 'Telnet sem criptografia ativo',
                   'Desative o Telnet no aparelho e use SSH ou a página HTTPS de administração.'),
    'net.telnet_port': ('Média', 'a investigar', 'Porta do Telnet (23) aberta',
                        'Confirme qual serviço responde na porta 23; se for Telnet, desative-o.'),
    'net.ftp_no_tls': ('Alta', 'observado', 'FTP sem criptografia (não oferece TLS)',
                       'Use SFTP ou FTPS; senhas e arquivos do FTP passam em texto claro pela rede.'),
    'net.smb1': ('Alta', 'observado', 'Aceita SMBv1',
                 'Desative o SMBv1 neste aparelho (protocolo antigo, explorado por ransomware como o WannaCry).'),
    'net.rdp_no_nla': ('Alta', 'observado', 'Área de Trabalho Remota sem NLA',
                       'Exija NLA (autenticação no nível da rede) e limite quem pode acessar a porta 3389.'),
    'net.rdp_open': ('Baixa', 'observado', 'Área de Trabalho Remota acessível na rede (com NLA)',
                     'Confirme se o acesso remoto é necessário e restrinja pelo firewall a quem precisa.'),
    'net.tls_legacy': ('Média', 'observado', 'Aceita TLS 1.0 ou 1.1',
                       'Desative TLS 1.0/1.1 no serviço; deixe só TLS 1.2 ou superior.'),
    'net.cert_expired': ('Média', 'observado', 'Certificado TLS vencido',
                         'Renove o certificado do serviço; com ele vencido os usuários se acostumam a ignorar alertas.'),
    'net.cert_self_signed': ('Informativa', 'observado', 'Certificado TLS autoassinado',
                             'Comum em roteadores e impressoras; para serviços usados por pessoas, prefira um '
                             'certificado de uma autoridade confiável da empresa.'),
    'net.database': ('Média', 'a investigar', 'Banco de dados acessível pela rede',
                     'Confirme se outros aparelhos precisam acessar este banco; senão, feche a porta no firewall '
                     'e mantenha senha forte.'),
    'net.remote_admin': ('Média', 'a investigar', 'Administração remota acessível pela rede',
                         'Confirme se este acesso é necessário; restrinja pelo firewall e use senha forte.'),
    'net.camera': ('Média', 'a investigar', 'Gravador de câmeras (DVR/NVR) acessível pela rede',
                   'Troque a senha padrão, atualize o firmware e não exponha o gravador à internet.'),
    'net.mqtt_cleartext': ('Baixa', 'a investigar', 'MQTT sem criptografia (porta 1883)',
                           'Se o broker for usado, prefira MQTT sobre TLS (8883) e exija autenticação.'),
    'net.new_admin_port': ('Média', 'mudança', 'Porta de administração ou banco de dados abriu recentemente',
                           'Confirme quem abriu este serviço e se ele é esperado.'),
    'net.new_unknown_device': ('Informativa', 'mudança', 'Aparelho novo não identificado na rede',
                               'Confira se o aparelho é conhecido (pelo MAC, fabricante e horário). Desconhecido '
                               'não quer dizer malicioso.'),
}
NETWORK_SEVERITY_ORDER = ('Crítica', 'Alta', 'Média', 'Baixa', 'Informativa')
_UNCLASSIFIED_TYPES = ('Dispositivo de rede não classificado', 'Não classificado')


def network_findings(scan, events=(), *, recent_days=NETWORK_FINDINGS_RECENT_DAYS):
    """Findings for the devices answering in `scan` plus recent `events` (dicts with kind,
    occurred_at, ip, asset, detail). Sorted by severity, then IP, rule and port."""
    import ipaddress
    found = []

    def add(rule_id, device, evidence, port=None):
        severity, basis, title, recommendation = NETWORK_RULES[rule_id]
        found.append({'rule_id': rule_id, 'severity': severity, 'basis': basis, 'title': title,
                      'recommendation': recommendation, 'ip': device['ip'], 'asset': network_asset_key(device),
                      'hostname': device.get('hostname'), 'port': port, 'evidence': evidence})

    for device in scan['devices']:
        if not device['active']:
            continue
        ports = set(device['open_ports'])
        services = {s['port']: s for s in device.get('services') or []}
        flags = {port: set(s['flags']) for port, s in services.items()}

        def flagged(flag):
            return sorted(port for port, values in flags.items() if flag in values)
        for port in flagged('telnet'):
            add('net.telnet', device, 'O serviço respondeu com a negociação do protocolo Telnet.', port)
        if 23 in ports and not flagged('telnet'):
            add('net.telnet_port', device, 'Só a conexão TCP na porta 23 foi confirmada.', 23)
        for port in flagged('ftp_no_tls'):
            add('net.ftp_no_tls', device, 'A resposta ao comando FEAT não lista AUTH TLS.', port)
        for port in flagged('smb1'):
            add('net.smb1', device, 'O aparelho aceitou uma negociação SMB1 (sem login).', port)
        for port in flagged('rdp_nla_not_required'):
            add('net.rdp_no_nla', device, services[port].get('detail') or 'Aceitou conexão sem exigir NLA.', port)
        for port in flagged('rdp_nla_required'):
            add('net.rdp_open', device, 'Respondeu na porta 3389 e exige NLA.', port)
        for port in flagged('tls_legacy'):
            add('net.tls_legacy', device, 'O handshake limitado a TLS 1.0/1.1 foi aceito.', port)
        for port in flagged('cert_expired'):
            add('net.cert_expired', device, services[port].get('detail') or 'Certificado com validade vencida.', port)
        for port in flagged('cert_self_signed'):
            add('net.cert_self_signed', device, 'Emissor e titular do certificado são o mesmo.', port)
        for port in sorted(ports & set(NETWORK_DATABASE_PORTS)):
            product = (services.get(port) or {}).get('product')
            add('net.database', device, f"Porta {port} ({NETWORK_DATABASE_PORTS[port]}) aceitou conexão"
                + (f"; o serviço se apresentou como {product}." if product else '.'), port)
        for port in sorted(ports & set(NETWORK_ADMIN_PORTS) - {23, 3389}):
            add('net.remote_admin', device, f"Porta {port} ({NETWORK_ADMIN_PORTS[port]}) aceitou conexão.", port)
        if 3389 in ports and 3389 not in flags:
            add('net.remote_admin', device, 'Porta 3389 (Área de Trabalho Remota) aceitou conexão; '
                'não foi possível confirmar se exige NLA.', 3389)
        for port in sorted(ports & set(NETWORK_CAMERA_PORTS)):
            add('net.camera', device, f"Porta {port} ({NETWORK_CAMERA_PORTS[port]}) aceitou conexão.", port)
        if 1883 in ports:
            add('net.mqtt_cleartext', device, 'Porta 1883 aceitou conexão.', 1883)

    # Recent changes, only for devices still answering in this scan.
    reference = datetime.fromisoformat(scan['completed_at'])
    since = reference - timedelta(days=recent_days)
    current = {network_asset_key(d): d for d in scan['devices'] if d['active']}
    watched = set(NETWORK_DATABASE_PORTS) | set(NETWORK_ADMIN_PORTS) | set(NETWORK_CAMERA_PORTS)
    seen = set()
    for event in events:
        device = current.get(event['asset'])
        try:
            when = datetime.fromisoformat(event['occurred_at'])
        except (TypeError, ValueError):
            continue
        if device is None or not since <= when <= reference:
            continue
        detail = event.get('detail') or {}
        if event['kind'] == 'port_opened' and detail.get('port') in watched and detail['port'] in device['open_ports']:
            key = ('net.new_admin_port', event['asset'], detail['port'])
            if key not in seen:
                seen.add(key)
                add('net.new_admin_port', device, f"A porta {detail['port']} não respondia antes e abriu em "
                    f"{event['occurred_at']}.", detail['port'])
        elif (event['kind'] == 'new_device' and not device.get('hostname')
              and (not device.get('device_type') or device['device_type'] in _UNCLASSIFIED_TYPES)):
            key = ('net.new_unknown_device', event['asset'], None)
            if key not in seen:
                seen.add(key)
                add('net.new_unknown_device', device, f"Apareceu pela primeira vez em {event['occurred_at']}, "
                    'sem nome e sem tipo identificado' + (f"; fabricante {device['vendor']}." if device.get('vendor')
                                                          else '.'))
    found.sort(key=lambda f: (NETWORK_SEVERITY_ORDER.index(f['severity']), int(ipaddress.IPv4Address(f['ip'])),
                              f['rule_id'], f['port'] or 0))
    return found


def recent_network_events(db, client_id, agent_id, scope, limit=MAX_NETWORK_EVENTS_PER_SCAN * 5):
    if not network_assets_present(db):
        return []
    return [{'kind': e['kind'], 'occurred_at': e['occurred_at'], 'ip': e['ip'], 'asset': e['asset_key'],
             'detail': _json.loads(e['detail'])}
            for e in db.execute('SELECT * FROM network_events WHERE client_id=? AND agent_id=? AND scope=? '
                                'ORDER BY event_id DESC LIMIT ?', (client_id, agent_id, scope, limit))]
