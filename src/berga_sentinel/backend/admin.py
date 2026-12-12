"""Trusted local registry administration; no remote enrollment or public route."""
import argparse,hashlib,json,os,sqlite3
from pathlib import Path
from uuid import uuid4
from .storage import SQLiteSnapshotRepository
from .operator_storage import OperatorRegistry,PERMISSIONS
from .gateway_config import private_file
from .analysis import CentralRiskAnalyzer

def _new_private_database(path):
    """Create an empty 0600 file that never replaces an existing one."""
    path=Path(path)
    if not path.is_absolute() or not path.parent.is_dir() or any(p.is_symlink() for p in (path.parent,*path.parent.parents)):
        raise ValueError('Absolute path inside an existing directory required')
    os.close(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_BINARY',0),0o600))
    return path

def _read_only(path):
    db=sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro',uri=True)
    # A backup to verify or restore is untrusted: no schema-defined functions/views run with privileges.
    db.execute('PRAGMA trusted_schema=OFF')
    return db

def verify_database(path):
    """Integrity, foreign keys and row counts of a backend database; read-only."""
    db=_read_only(path)
    try:
        if db.execute('PRAGMA integrity_check').fetchall()!=[('ok',)] or db.execute('PRAGMA foreign_key_check').fetchall():
            raise ValueError('Database integrity check failed')
        tables=sorted(n for (n,) in db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"))
        if 'schema_migrations' not in tables or 'agents' not in tables:
            raise ValueError('Not a migrated Sentinel backend database')
        counts={t:db.execute('SELECT count(*) FROM "'+t.replace('"','""')+'"').fetchone()[0] for t in tables}
        migrations=db.execute('SELECT max(version) FROM schema_migrations').fetchone()[0]
    finally:db.close()
    digest=hashlib.sha256(Path(path).read_bytes()).hexdigest()
    return {'sha256':digest,'schema_version':migrations,'tables':counts}

def copy_database(source,target):
    """Consistent online copy with the SQLite backup API into a new private file."""
    target=_new_private_database(target)
    try:
        src=_read_only(source)
        try:
            destination=sqlite3.connect(target)
            try:src.backup(destination)
            finally:destination.close()
        finally:src.close()
        return verify_database(target)
    except Exception:
        target.unlink(missing_ok=True);raise

# --- Retention -----------------------------------------------------------
# Dependent rows first, so foreign keys never point at a deleted snapshot.
_SNAPSHOT_CHILDREN=('risk_analyses','inventory_observations','inventory_snapshots','worker_tasks')
_FINAL_TASK_STATES=('done','blocked','exhausted')
DEFAULT_RETENTION_DAYS=90
MAX_PURGE_PER_RUN=5000

def _retention_days(days):
    if type(days) is not int or not 7<=days<=3650:
        raise ValueError('Retention must be 7..3650 days')
    return days

def _tables(db):
    return {n for (n,) in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}

def purge_expired(repository,retention_days=DEFAULT_RETENTION_DAYS,*,now=None,apply=False,limit=MAX_PURGE_PER_RUN):
    """Delete snapshots received before the retention cutoff, with their projections and analyses.

    The newest snapshot of each agent is always kept, so the dashboard never loses an
    endpoint's current state. Snapshots still being processed are skipped. One
    transaction: either the whole batch goes or nothing does.
    """
    from datetime import datetime,timedelta,timezone
    days=_retention_days(retention_days)
    now=now or datetime.now(timezone.utc)
    cutoff=(now-timedelta(days=days)).isoformat()
    with repository._connection() as db:
        db.execute('BEGIN IMMEDIATE')
        tables=_tables(db)
        if 'authenticated_snapshots' not in tables:
            raise ValueError('Not a migrated Sentinel backend database')
        active=''
        if 'worker_tasks' in tables:
            active=(" AND NOT EXISTS (SELECT 1 FROM worker_tasks t WHERE t.client_id=s.client_id AND t.agent_id=s.agent_id"
                    " AND t.snapshot_id=s.snapshot_id AND t.state NOT IN ('done','blocked','exhausted'))")
        rows=db.execute('''SELECT s.client_id,s.agent_id,s.snapshot_id FROM authenticated_snapshots s
            WHERE s.received_at<? AND s.state!='pending' AND s.snapshot_id!=(
                SELECT n.snapshot_id FROM authenticated_snapshots n WHERE n.client_id=s.client_id AND n.agent_id=s.agent_id
                ORDER BY n.received_at DESC,n.snapshot_id DESC LIMIT 1)'''+active+'''
            ORDER BY s.received_at,s.client_id,s.agent_id,s.snapshot_id LIMIT ?''',(cutoff,limit)).fetchall()
        keys=[tuple(r) for r in rows]
        deleted={name:0 for name in (*_SNAPSHOT_CHILDREN,'authenticated_snapshots') if name in tables}
        legacy=0
        if 'snapshots' in tables:
            legacy=db.execute('''SELECT count(*) FROM snapshots s WHERE s.received_at<? AND s.snapshot_id!=(
                SELECT n.snapshot_id FROM snapshots n WHERE n.agent_id=s.agent_id
                ORDER BY n.received_at DESC,n.snapshot_id DESC LIMIT 1)''',(cutoff,)).fetchone()[0]
        # Network auditor scans: same cutoff, the newest scan of each client is kept.
        network_where=('''FROM network_scans s WHERE s.received_at<? AND s.scan_id!=(SELECT n.scan_id FROM network_scans n
            WHERE n.client_id=s.client_id ORDER BY n.received_at DESC,n.scan_id DESC LIMIT 1)''')
        network=db.execute('SELECT count(*) '+network_where,(cutoff,)).fetchone()[0] if 'network_scans' in tables else 0
        # Asset history: events older than the cutoff, and devices not seen since it.
        network_events=db.execute('SELECT count(*) FROM network_events WHERE occurred_at<?',(cutoff,)).fetchone()[0] if 'network_events' in tables else 0
        asset_where="FROM network_assets WHERE COALESCE(last_seen_at,first_seen_at)<?"
        network_assets=db.execute('SELECT count(*) '+asset_where,(cutoff,)).fetchone()[0] if 'network_assets' in tables else 0
        if apply:
            for key in keys:
                for name in deleted:
                    deleted[name]+=db.execute(f'DELETE FROM "{name}" WHERE client_id=? AND agent_id=? AND snapshot_id=?',key).rowcount
            if network:
                deleted['network_scans']=db.execute('DELETE FROM network_scans WHERE rowid IN (SELECT s.rowid '+network_where+')',(cutoff,)).rowcount
            if network_events:
                deleted['network_events']=db.execute('DELETE FROM network_events WHERE occurred_at<?',(cutoff,)).rowcount
            if network_assets:
                deleted['network_assets']=db.execute('DELETE '+asset_where,(cutoff,)).rowcount
            if legacy:
                legacy=db.execute('''DELETE FROM snapshots WHERE received_at<? AND snapshot_id!=(
                    SELECT n.snapshot_id FROM snapshots n WHERE n.agent_id=snapshots.agent_id
                    ORDER BY n.received_at DESC,n.snapshot_id DESC LIMIT 1)''',(cutoff,)).rowcount
            db.commit()
        else:
            db.rollback()
    return {'retention_days':days,'cutoff':cutoff,'snapshots':len(keys),'legacy_snapshots':legacy,'network_scans':network,
            'network_events':network_events,'network_assets':network_assets,'more_pending':len(keys)==limit,'changes_applied':apply,'deleted_rows':deleted if apply else None}

# --- Erasure of an endpoint's data -------------------------------------------
ERASURE_SCHEMA='sentinel-endpoint-erasure.v1'
_ACTIVE_TASK_STATES=('projecting','analyzing')

class ErasureRefused(ValueError):
    """A precondition failed; code is safe to print."""
    def __init__(self,code):
        super().__init__(code);self.code=code

def append_audit(path,record):
    """Append one JSON line to a private (0600) log, never through a symlink; fsync before returning."""
    path=_absolute(str(path) if isinstance(path,Path) else path,'audit_log')
    if not path.parent.is_dir() or path.is_symlink():
        raise ValueError('Audit log needs an existing directory and no symlink')
    descriptor=os.open(path,os.O_WRONLY|os.O_APPEND|os.O_CREAT|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_BINARY',0),0o600)
    with os.fdopen(descriptor,'ab') as stream:
        if os.name=='posix' and os.fstat(descriptor).st_mode&0o077:
            raise ValueError('Audit log must be private (0600)')
        stream.write((json.dumps(record,sort_keys=True,ensure_ascii=False)+'\n').encode('utf-8'))
        stream.flush();os.fsync(stream.fileno())

def _actor():
    import getpass
    try:user=getpass.getuser()
    except Exception:user=None
    return {'os_user':user,'sudo_user':os.environ.get('SUDO_USER')}

def erase_endpoints(repository,client_id,endpoint_id=None,*,apply=False,audit_log=None,now=None):
    """Delete everything the backend holds about disabled endpoints of one client.

    endpoint_id=None means every endpoint of the client (end of contract). Each
    endpoint must already be disabled, so no new data arrives while erasing.
    Removed: every snapshot (the newest too), projections, analyses, worker tasks,
    legacy unauthenticated rows, certificate fingerprints and the agent record.
    Deleted pages are overwritten (secure_delete), then the file is rebuilt (VACUUM)
    so no index page keeps a deleted key, and the WAL is truncated. One
    transaction; with apply, an audit line is written before anything is deleted,
    so no erasure ever happens without a trail. Backups are not touched.
    """
    from datetime import datetime,timezone
    from ..agent.models import canonical_uuid
    canonical_uuid(client_id)
    if endpoint_id is not None:
        canonical_uuid(endpoint_id)
    if apply and audit_log is None:
        raise ValueError('An audit log is required to erase')
    now=now or datetime.now(timezone.utc)
    with repository._connection() as db:
        db.execute('PRAGMA secure_delete=ON')
        db.execute('BEGIN IMMEDIATE')
        tables=_tables(db)
        if 'authenticated_snapshots' not in tables:
            raise ValueError('Not a migrated Sentinel backend database')
        query='SELECT agent_id,endpoint_id,enabled FROM agents WHERE client_id=?'
        agents=db.execute(query+(' AND endpoint_id=?' if endpoint_id else '')+' ORDER BY endpoint_id',
                          (client_id,endpoint_id) if endpoint_id else (client_id,)).fetchall()
        if not agents:
            raise ErasureRefused('unknown_endpoint')
        if any(a['enabled'] for a in agents):
            raise ErasureRefused('endpoint_enabled')
        if 'worker_tasks' in tables and any(db.execute(
                'SELECT 1 FROM worker_tasks WHERE client_id=? AND agent_id=? AND state IN (?,?) LIMIT 1',
                (client_id,a['agent_id'],*_ACTIVE_TASK_STATES)).fetchone() for a in agents):
            raise ErasureRefused('worker_busy')
        scoped=[n for n in (*_SNAPSHOT_CHILDREN,'authenticated_snapshots','network_scans','network_events','network_assets') if n in tables]
        plan={n:0 for n in (*scoped,*(('snapshots',) if 'snapshots' in tables else ()),'credentials','agents')}
        for a in agents:
            for name in scoped:
                plan[name]+=db.execute(f'SELECT count(*) FROM "{name}" WHERE client_id=? AND agent_id=?',(client_id,a['agent_id'])).fetchone()[0]
            if 'snapshots' in plan:
                plan['snapshots']+=db.execute('SELECT count(*) FROM snapshots WHERE agent_id=?',(a['agent_id'],)).fetchone()[0]
            plan['credentials']+=db.execute('SELECT count(*) FROM credentials WHERE agent_id=?',(a['agent_id'],)).fetchone()[0]
            plan['agents']+=1
        report={'schema_version':ERASURE_SCHEMA,'client_id':client_id,
                'endpoint_ids':[a['endpoint_id'] for a in agents],'rows':plan,'changes_applied':False}
        if not apply:
            db.rollback();return report
        record={'at':now.isoformat(),'operation':'erase-endpoint','client_id':client_id,
                'endpoint_ids':report['endpoint_ids'],'agent_ids':[a['agent_id'] for a in agents],'rows':plan,**_actor()}
        append_audit(audit_log,{**record,'phase':'started'})
        deleted={n:0 for n in plan}
        for a in agents:
            for name in scoped:
                deleted[name]+=db.execute(f'DELETE FROM "{name}" WHERE client_id=? AND agent_id=?',(client_id,a['agent_id'])).rowcount
            if 'snapshots' in deleted:
                deleted['snapshots']+=db.execute('DELETE FROM snapshots WHERE agent_id=?',(a['agent_id'],)).rowcount
            deleted['credentials']+=db.execute('DELETE FROM credentials WHERE agent_id=?',(a['agent_id'],)).rowcount
            deleted['agents']+=db.execute('DELETE FROM agents WHERE agent_id=?',(a['agent_id'],)).rowcount
            if 'worker_runner' in tables:  # the round-robin cursor must not keep the identifier
                db.execute("UPDATE worker_runner SET cursor_client='',cursor_agent='' WHERE cursor_agent=?",(a['agent_id'],))
        if db.execute('PRAGMA foreign_key_check').fetchall():
            raise ValueError('Erasure would break references')
        db.commit()
        try:  # index interior pages can still hold deleted keys; rebuilding leaves none behind
            db.execute('VACUUM');db.execute('PRAGMA wal_checkpoint(TRUNCATE)');compacted=True
        except sqlite3.Error:
            compacted=False  # erased already; a later run of the command (or VACUUM) compacts
    report.update(rows=deleted,changes_applied=True,compacted=compacted)
    try:
        append_audit(audit_log,{**record,'rows':deleted,'phase':'completed'});report['audit_logged']=True
    except Exception:
        report['audit_logged']=False  # erased already; the 'started' line stays as the trail
    return report

# --- Alerts --------------------------------------------------------------
ALERT_SCHEMA='sentinel-alerts.v1'
SEVERITIES=('Crítica','Alta','Média','Baixa','Informativa')

def _absolute(path,label):
    path=Path(path) if isinstance(path,str) else None
    if path is None or not path.is_absolute():
        raise ValueError(label+' must be an absolute path')
    return path

def load_maintenance_config(path):
    """Strict JSON: unknown keys are refused, secrets only by file reference."""
    from .dashboard_queries import ContactPolicy
    raw=json.loads(Path(path).read_text(encoding='utf-8'))
    allowed={'retention_days','contact_policy','alert_contact_states','alert_severities','state_file','email','webhook'}
    if not isinstance(raw,dict) or set(raw)-allowed:
        raise ValueError('Unknown maintenance configuration keys')
    config={'retention_days':_retention_days(raw.get('retention_days',DEFAULT_RETENTION_DAYS)),
            'contact_policy':ContactPolicy(**raw.get('contact_policy',{})),
            'alert_contact_states':tuple(raw.get('alert_contact_states',['silent'])),
            'alert_severities':tuple(raw.get('alert_severities',['Crítica','Alta'])),
            'state_file':None,'email':None,'webhook':None}
    if not set(config['alert_contact_states'])<= {'overdue','silent'} or not set(config['alert_severities'])<=set(SEVERITIES):
        raise ValueError('Invalid alert selection')
    if 'email' in raw or 'webhook' in raw:
        config['state_file']=_absolute(raw.get('state_file'),'state_file')
    if 'email' in raw:
        email=raw['email']
        keys={'host','port','security','username','password_file','sender','recipients','timeout_seconds','ca_file'}
        if not isinstance(email,dict) or set(email)-keys or not {'host','sender','recipients'}<=set(email):
            raise ValueError('Invalid email configuration')
        if email.get('security','starttls') not in ('starttls','tls'):
            raise ValueError('Email requires TLS (starttls or tls)')
        recipients=email['recipients']
        if (not isinstance(recipients,list) or not 1<=len(recipients)<=50
                or any(not isinstance(r,str) or r.count('@')!=1 or any(c in r for c in '\r\n ,') for r in recipients+[email['sender']])):
            raise ValueError('Invalid email addresses')
        if ('username' in email)!=('password_file' in email):
            raise ValueError('Username and password_file go together')
        config['email']={'host':str(email['host']),'port':int(email.get('port',587 if email.get('security','starttls')=='starttls' else 465)),
            'security':email.get('security','starttls'),'username':email.get('username'),
            'password_file':_absolute(email['password_file'],'password_file') if 'password_file' in email else None,
            'sender':email['sender'],'recipients':recipients,'timeout_seconds':float(email.get('timeout_seconds',15)),
            'ca_file':_absolute(email['ca_file'],'ca_file') if 'ca_file' in email else None}
    if 'webhook' in raw:
        from urllib.parse import urlsplit
        hook=raw['webhook']
        if not isinstance(hook,dict) or set(hook)-{'url','secret_file','timeout_seconds','ca_file'} or 'url' not in hook:
            raise ValueError('Invalid webhook configuration')
        url=urlsplit(hook['url'])
        if url.scheme!='https' or not url.hostname or url.username or url.password or url.fragment:
            raise ValueError('Webhook requires an https URL without credentials')
        config['webhook']={'url':hook['url'],'timeout_seconds':float(hook.get('timeout_seconds',10)),
            'secret_file':_absolute(hook['secret_file'],'secret_file') if 'secret_file' in hook else None,
            'ca_file':_absolute(hook['ca_file'],'ca_file') if 'ca_file' in hook else None}
    for channel in ('email','webhook'):
        if config[channel] and not 1<=config[channel]['timeout_seconds']<=120:
            raise ValueError('Invalid timeout')
    return config

def collect_alerts(repository,config,*,now=None):
    """Current alert conditions; identifiers, rule ids and timestamps only, never inventory content."""
    from datetime import datetime,timezone
    from .dashboard_queries import DashboardReader,contact_state
    from .analysis_storage import require_analysis_schema
    reference=now or datetime.now(timezone.utc)
    alerts=[]
    with repository._connection() as db:
        db.execute('BEGIN')
        tables=_tables(db)
        clients=[r[0] for r in db.execute('SELECT DISTINCT client_id FROM agents WHERE enabled=1 ORDER BY client_id')]
        for client_id in clients:
            last=DashboardReader._last_contact(db,client_id)
            for agent in db.execute('SELECT * FROM agents WHERE client_id=? AND enabled=1 ORDER BY endpoint_id',(client_id,)).fetchall():
                received=last.get(agent['endpoint_id'])
                state=contact_state(received,reference,config['contact_policy'])
                if state in config['alert_contact_states']:
                    alerts.append({'key':f"contact:{client_id}:{agent['endpoint_id']}",'kind':'endpoint_'+state,
                        'client_id':client_id,'endpoint_id':agent['endpoint_id'],'last_contact_at':received})
                if not config['alert_severities'] or 'risk_analyses' not in tables:
                    continue
                require_analysis_schema(db)
                scope=DashboardReader._endpoint(db,client_id,agent['endpoint_id'])
                projection=DashboardReader._projection(db,scope)
                if projection is None:
                    continue
                row=db.execute('''SELECT * FROM risk_analyses WHERE client_id=? AND agent_id=? AND snapshot_id=?
                    ORDER BY analyzed_at DESC,analysis_id DESC LIMIT 1''',(client_id,scope.agent_id,projection.snapshot_id)).fetchone()
                if row is None:
                    continue
                result=CentralRiskAnalyzer._decode(row,projection)
                for finding in result.findings:
                    if finding.severity in config['alert_severities']:
                        alerts.append({'key':f"finding:{client_id}:{agent['endpoint_id']}:{finding.rule_id}",'kind':'finding',
                            'client_id':client_id,'endpoint_id':agent['endpoint_id'],'rule_id':finding.rule_id,
                            'title':finding.title,'severity':finding.severity,'recommendation':finding.recommendation,
                            'snapshot_id':projection.snapshot_id,
                            'analyzed_at':row['analyzed_at']})
            if config['alert_severities'] and 'network_scans' in tables:
                alerts.extend(_network_alerts(db,client_id,config['alert_severities']))
        db.rollback()
    return alerts

def _network_alerts(db,client_id,severities):
    """Findings of the client's latest network scan (as the dashboard shows them) at alerting severity."""
    from .authenticated_storage import network_findings,recent_network_events,require_network_schema
    from ..agent.models import validate_network_scan
    require_network_schema(db)
    row=db.execute('''SELECT n.* FROM network_scans n JOIN agents a ON a.client_id=n.client_id AND a.agent_id=n.agent_id
        AND a.endpoint_id=n.endpoint_id WHERE n.client_id=? AND a.enabled=1
        ORDER BY n.completed_at DESC,n.received_at DESC,n.scan_id DESC LIMIT 1''',(client_id,)).fetchone()
    if row is None or hashlib.sha256(row['content']).hexdigest()!=row['digest']:
        return []
    scan=validate_network_scan(json.loads(row['content'].decode('utf-8')))
    alerts=[]
    for f in network_findings(scan,recent_network_events(db,client_id,row['agent_id'],scan['scope'])):
        if f['severity'] in severities:
            alerts.append({'key':f"network:{client_id}:{f['asset']}:{f['rule_id']}:{f['port'] or ''}",'kind':'network_finding',
                'client_id':client_id,'endpoint_id':row['endpoint_id'],'rule_id':f['rule_id'],'title':f['title'],
                'severity':f['severity'],'recommendation':f['recommendation'],'ip':f['ip'],'port':f['port'],
                'basis':f['basis'],'scan_id':scan['scan_id'],'completed_at':scan['completed_at']})
    return alerts

def _secret(path):
    value=private_file(path).decode('utf-8').strip()
    if not value:
        raise ValueError('Empty secret file')
    return value

def _tls_context(ca_file):
    import ssl
    context=ssl.create_default_context(cafile=str(ca_file) if ca_file else None)
    context.minimum_version=ssl.TLSVersion.TLSv1_2
    return context

def _email_body(alerts):
    lines=['Berga Sentinel: novos alertas','']
    for a in alerts:
        if a['kind']=='network_finding':
            where=f"{a['ip']}"+(f" porta {a['port']}" if a['port'] else '')
            lines.append(f"- Rede, {a['severity']}: {a['title']} em {where} ({a['rule_id']}, {a['basis']}) do cliente {a['client_id']}")
            lines.append(f"  O que fazer: {a['recommendation']}")
        elif a['kind']=='finding':
            lines.append(f"- Achado {a['severity']}: {a['title']} ({a['rule_id']}) no endpoint {a['endpoint_id']} do cliente {a['client_id']}")
            if a.get('recommendation'):
                lines.append(f"  O que fazer: {a['recommendation']}")
        else:
            lines.append(f"- Endpoint {a['endpoint_id']} do cliente {a['client_id']} sem contato"
                         f" ({'último contato '+a['last_contact_at'] if a['last_contact_at'] else 'nunca enviou dados'})")
    lines+=['','Detalhes no dashboard do Sentinel. Mensagem automática; não responda.']
    return '\n'.join(lines)

def send_email(settings,alerts):
    import smtplib
    from email.message import EmailMessage
    message=EmailMessage()
    message['Subject']=f'[Sentinel] {len(alerts)} novo(s) alerta(s)'
    message['From']=settings['sender'];message['To']=', '.join(settings['recipients'])
    message.set_content(_email_body(alerts))
    context=_tls_context(settings['ca_file'])
    if settings['security']=='tls':
        client=smtplib.SMTP_SSL(settings['host'],settings['port'],timeout=settings['timeout_seconds'],context=context)
    else:
        client=smtplib.SMTP(settings['host'],settings['port'],timeout=settings['timeout_seconds'])
    with client:
        if settings['security']=='starttls':
            client.ehlo()
            if not client.has_extn('starttls'):
                raise ValueError('SMTP server does not offer STARTTLS')
            client.starttls(context=context);client.ehlo()
        if settings['username']:
            client.login(settings['username'],_secret(settings['password_file']))
        client.send_message(message)

def send_webhook(settings,alerts,*,now):
    import hmac,http.client
    from urllib.parse import urlsplit
    body=json.dumps({'schema_version':ALERT_SCHEMA,'sent_at':now.isoformat(),
                     'alerts':[{k:v for k,v in a.items() if k!='key'} for a in alerts]},sort_keys=True).encode()
    headers={'Content-Type':'application/json','User-Agent':'berga-sentinel-alerts'}
    if settings['secret_file']:
        headers['X-Sentinel-Signature']='sha256='+hmac.new(_secret(settings['secret_file']).encode(),body,hashlib.sha256).hexdigest()
    url=urlsplit(settings['url'])
    connection=http.client.HTTPSConnection(url.hostname,url.port or 443,timeout=settings['timeout_seconds'],
                                           context=_tls_context(settings['ca_file']))
    try:  # no redirects: a moved endpoint is a configuration error, not something to follow
        connection.request('POST',(url.path or '/')+('?'+url.query if url.query else ''),body=body,headers=headers)
        response=connection.getresponse();response.read(65536)
        if not 200<=response.status<300:
            raise ValueError('Webhook refused the alert')
    finally:connection.close()

def _read_state(path):
    if not path.exists():
        return {'email':[],'webhook':[]}
    private_file(path,read=False)
    state=json.loads(path.read_text(encoding='utf-8'))
    if set(state)!={'email','webhook'} or not all(isinstance(v,list) for v in state.values()):
        raise ValueError('Invalid alert state')
    return state

def _write_state(path,state):
    temporary=path.with_name(path.name+'.tmp')
    temporary.unlink(missing_ok=True)
    descriptor=os.open(temporary,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_BINARY',0),0o600)
    with os.fdopen(descriptor,'w',encoding='utf-8') as stream:
        json.dump(state,stream,sort_keys=True);stream.flush();os.fsync(stream.fileno())
    os.replace(temporary,path)

def run_alerts(repository,config,*,now=None,apply=False,senders=None):
    """Send each new condition once per channel; a condition that clears can alert again later.

    A channel that fails keeps its pending alerts for the next run; the other
    channel is not affected.
    """
    from datetime import datetime,timezone
    now=now or datetime.now(timezone.utc)
    current=collect_alerts(repository,config,now=now)
    channels=[c for c in ('email','webhook') if config[c]]
    if not channels:
        return {'alerts':len(current),'channels':{},'changes_applied':False}
    state=_read_state(config['state_file'])
    keys={a['key'] for a in current}
    senders=senders or {'email':lambda alerts:send_email(config['email'],alerts),
                        'webhook':lambda alerts:send_webhook(config['webhook'],alerts,now=now)}
    report={}
    for channel in channels:
        sent=set(state[channel])&keys  # forget cleared conditions
        new=[a for a in current if a['key'] not in sent]
        report[channel]={'new':len(new),'status':'preview' if not apply else 'nothing_to_send' if not new else None}
        if apply and new:
            try:
                senders[channel](new)
                sent|={a['key'] for a in new};report[channel]['status']='sent'
            except Exception:
                report[channel]['status']='failed'
        state[channel]=sorted(sent)
    if apply:
        _write_state(config['state_file'],state)
    return {'alerts':len(current),'channels':report,'changes_applied':apply}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--database',type=Path,required=True)
    sub=p.add_subparsers(dest='operation',required=True);sub.add_parser('status')
    reg=sub.add_parser('register-operator');reg.add_argument('--operator-id',required=True)
    reg.add_argument('--issuer',required=True);reg.add_argument('--subject',required=True);reg.add_argument('--apply',action='store_true')
    grant=sub.add_parser('grant-read');grant.add_argument('--operator-id',required=True);grant.add_argument('--client-id',required=True)
    grant.add_argument('--permissions',nargs='+',choices=sorted(PERMISSIONS),required=True);grant.add_argument('--apply',action='store_true')
    grant.add_argument('--new-client',action='store_true',help='Client without agents yet (first operator of a new server)')
    revoke=sub.add_parser('revoke-read');revoke.add_argument('--operator-id',required=True);revoke.add_argument('--client-id',required=True)
    revoke.add_argument('--permissions',nargs='+',choices=sorted(PERMISSIONS),required=True);revoke.add_argument('--apply',action='store_true')
    off=sub.add_parser('disable-operator');off.add_argument('--operator-id',required=True);off.add_argument('--apply',action='store_true')
    sub.add_parser('list-operators')
    backup=sub.add_parser('backup');backup.add_argument('--output',type=Path,required=True)
    sub.add_parser('verify')
    sub.add_parser('compact',help='Rebuild the database file (VACUUM) so no deleted data stays in free or index pages')
    purge=sub.add_parser('purge');purge.add_argument('--retention-days',type=int,default=DEFAULT_RETENTION_DAYS);purge.add_argument('--apply',action='store_true')
    alerts=sub.add_parser('alerts');alerts.add_argument('--config',type=Path,required=True);alerts.add_argument('--apply',action='store_true')
    maintenance=sub.add_parser('maintenance',help='Retention purge plus alerts, for a periodic timer')
    maintenance.add_argument('--config',type=Path,required=True);maintenance.add_argument('--apply',action='store_true')
    erase=sub.add_parser('erase-endpoint',help="Delete all data of disabled endpoints, the newest snapshot too")
    erase.add_argument('--client-id',required=True);target=erase.add_mutually_exclusive_group(required=True)
    target.add_argument('--endpoint-id');target.add_argument('--all-endpoints',action='store_true')
    erase.add_argument('--audit-log',type=Path,help='Default: admin-audit.jsonl next to the database')
    erase.add_argument('--confirm',help='Repeat the endpoint id (or the client id with --all-endpoints) to apply')
    erase.add_argument('--apply',action='store_true')
    restore=sub.add_parser('restore');restore.add_argument('--from',dest='source',type=Path,required=True);restore.add_argument('--apply',action='store_true')
    args=p.parse_args(argv)
    try:
        if args.operation=='restore':
            report=verify_database(args.source)  # never create the destination from a bad backup
            if not args.apply:
                print(json.dumps({'status':'preview','changes_applied':False,'backup':report}));return 0
            print(json.dumps({'status':'applied','operation':'restore','database':copy_database(args.source,args.database)}));return 0
        private_file(args.database,read=False)
        repository=SQLiteSnapshotRepository(args.database)
        if args.operation=='status':
            with repository._connection() as db:
                data={key:db.execute(query).fetchone()[0] for key,query in {
                    'active_agents':'SELECT count(*) FROM agents WHERE enabled=1',
                    'active_operators':'SELECT count(*) FROM operators WHERE enabled=1',
                    'authenticated_snapshots':'SELECT count(*) FROM authenticated_snapshots'}.items()}
            print(json.dumps({'schema_version':'admin-status.v1',**data,'analysis_id':CentralRiskAnalyzer(repository).analysis_id}));return 0
        if args.operation=='verify':
            print(json.dumps({'status':'ok','database':verify_database(args.database)}));return 0
        if args.operation=='compact':
            with repository._connection() as db:
                db.execute('VACUUM')
            print(json.dumps({'status':'applied','operation':'compact','database':verify_database(args.database)}));return 0
        if args.operation=='backup':
            print(json.dumps({'status':'applied','operation':'backup','backup':copy_database(args.database,args.output)}));return 0
        if args.operation=='purge':
            print(json.dumps({'status':'applied' if args.apply else 'preview','purge':purge_expired(repository,args.retention_days,apply=args.apply)}));return 0
        if args.operation=='erase-endpoint':
            expected=args.client_id if args.all_endpoints else args.endpoint_id
            if args.apply and args.confirm!=expected:
                print(json.dumps({'status':'failed','error':'confirmation_mismatch'}));return 1
            audit=args.audit_log or args.database.resolve().with_name('admin-audit.jsonl')
            try:
                result=erase_endpoints(repository,args.client_id,None if args.all_endpoints else args.endpoint_id,
                                       apply=args.apply,audit_log=audit)
            except ErasureRefused as refused:
                print(json.dumps({'status':'failed','error':refused.code}));return 1
            print(json.dumps({'status':'applied' if args.apply else 'preview','erase':result}))
            return 0 if not args.apply or result['audit_logged'] else 2
        if args.operation in ('alerts','maintenance'):
            config=load_maintenance_config(args.config)
            result={'status':'applied' if args.apply else 'preview'}
            if args.operation=='maintenance':
                result['purge']=purge_expired(repository,config['retention_days'],apply=args.apply)
            result['alerts']=run_alerts(repository,config,apply=args.apply)
            failed=any(c['status']=='failed' for c in result['alerts']['channels'].values())
            print(json.dumps(result));return 2 if failed else 0
        if args.operation=='list-operators':
            with repository._connection() as db:
                operators=[{'operator_id':row['operator_id'],'issuer':row['issuer'],'enabled':bool(row['enabled']),
                    'grants':[{'client_id':g['client_id'],'permission':g['permission']} for g in db.execute(
                        'SELECT client_id,permission FROM operator_permissions WHERE operator_id=? ORDER BY client_id,permission',(row['operator_id'],))]}
                    for row in db.execute('SELECT operator_id,issuer,enabled FROM operators ORDER BY operator_id').fetchall()]
            print(json.dumps({'schema_version':'admin-operators.v1','operators':operators}));return 0
        if not args.apply:
            print(json.dumps({'status':'preview','changes_applied':False}));return 0
        registry=OperatorRegistry(repository)
        if args.operation=='register-operator':registry.register(args.operator_id,args.issuer,args.subject)
        elif args.operation=='disable-operator':registry.disable(args.operator_id)
        elif args.operation=='revoke-read':
            for permission in sorted(set(args.permissions)):registry.revoke(args.operator_id,args.client_id,permission)
        else:registry.grant(args.operator_id,args.client_id,frozenset(args.permissions),new_client=args.new_client)
        print(json.dumps({'status':'applied','operation':args.operation}));return 0
    except Exception:
        print(json.dumps({'status':'failed','error':'invalid_or_unavailable'}));return 1
if __name__=='__main__':raise SystemExit(main())

