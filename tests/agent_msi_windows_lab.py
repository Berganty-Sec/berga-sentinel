"""Windows agent MSI lab: build, sign, install, enroll, deliver over mTLS, uninstall.

Run on a disposable Windows machine with administrator rights (the CI runner) and WiX Toolset 5.
Everything is throwaway: a code-signing CA, an mTLS CA, a client UUID and a local backend.

It proves, with the real MSI and the real scheduled task running as SYSTEM:
the MSI and the script inside are signed by the pinned Sentinel signing CA; an invalid
property aborts the installation without leaving anything; the task is registered as
SYSTEM; the first run leaves a CNG certificate request in the enrollment folder;
`production_ca sign-agents --requests-dir` and `registry register-signed` enroll it;
the next run installs the mTLS CA and the certificate, collects, and delivers a snapshot
over mTLS to the real ingestion app; inside the 30-day renewal window the task publishes a
request with a new key while still delivering with the current certificate, a second signed
batch is installed by itself, the server accepts the new credential and the old one can be
disabled; uninstalling removes the task and the program files and keeps the identity in ProgramData.
"""
import argparse
import asyncio
import json
import os
from pathlib import Path
import secrets
import shutil
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch
from urllib.parse import quote
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
SYSTEMROOT = Path(os.environ.get('SystemRoot', r'C:\Windows'))
PS = str(SYSTEMROOT / 'System32/WindowsPowerShell/v1.0/powershell.exe')
ENV = {k: v for k, v in os.environ.items() if k.upper() != 'PSMODULEPATH'}
PROGRAM = Path(os.environ.get('ProgramW6432', r'C:\Program Files')) / 'Berga Sentinel'
DATA = Path(os.environ.get('ProgramData', r'C:\ProgramData')) / 'BergaSentinel'
HOST = 'agentes.lab.test'
PORT = 443  # the agent only talks to port 443
PASSWORD = 'FICTITIOUS-MSI-LAB-ROOT-PASSPHRASE'
checks = []


def check(name, condition, detail=''):
    if not condition:
        raise AssertionError(name + ' failed ' + str(detail))
    checks.append(name)
    print('ok', name, flush=True)


def powershell(command, expect=0):
    result = subprocess.run([PS, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', command],
                            capture_output=True, text=True, env=ENV, timeout=300)
    if expect is not None and result.returncode != expect:
        raise AssertionError('PowerShell returned %s\n%s\n%s\n%s' % (result.returncode, command, result.stdout, result.stderr))
    return result.stdout.strip()


def msiexec(*args):
    print(time.strftime('%H:%M:%S'), 'msiexec', args[0], flush=True)
    log = Path(args[args.index('/l*v') + 1])
    try:
        # msiexec wants PROPERTY="value with spaces"; list quoting ("PROPERTY=value with spaces") makes it
        # show its usage dialog and wait forever, so build the command line by hand.
        line = '"%s" %s' % (SYSTEMROOT / 'System32/msiexec.exe', ' '.join(
            a if ' ' not in a else (a.split('=', 1)[0] + '="' + a.split('=', 1)[1] + '"' if '=' in a and not a.startswith(('/', '"')) else '"' + a + '"')
            for a in args))
        code = subprocess.run(line, env=ENV, timeout=600).returncode
    except subprocess.TimeoutExpired:
        code = 'timeout'
    if code not in (0,):
        text = log.read_bytes().decode('utf-16', 'replace') if log.exists() else 'no log'
        interesting = [l for l in text.splitlines() if any(k in l for k in ('CustomAction', 'Return value 3', 'Error', 'ConfigurarAgente', 'RemoverTarefa', 'Berga Sentinel:'))]
        print('\n'.join(interesting[-40:]) or text[-4000:], flush=True)
        print(powershell("Get-CimInstance Win32_Process | Where-Object { $_.Name -in 'powershell.exe','msiexec.exe' } | ForEach-Object { $_.ProcessId.ToString() + ' ' + $_.CommandLine }", expect=None) if code == 'timeout' else '', flush=True)
    if code == 'timeout':
        raise AssertionError('msiexec did not finish in 10 minutes')
    return code


def run_task(new_collection=False):
    print(time.strftime('%H:%M:%S'), 'running the scheduled task', flush=True)
    if new_collection:  # the agent collects once per 15-minute slot; forget the slot to collect now
        (DATA / 'agente/control/schedule.json').unlink(missing_ok=True)
    before = powershell("(Get-ScheduledTaskInfo -TaskName 'Berga Sentinel').LastRunTime.Ticks")
    powershell("Start-ScheduledTask -TaskName 'Berga Sentinel'")
    deadline = time.monotonic() + 600
    info = None
    while time.monotonic() < deadline:
        time.sleep(3)
        info = json.loads(powershell("$i=Get-ScheduledTaskInfo -TaskName 'Berga Sentinel';$t=Get-ScheduledTask -TaskName 'Berga Sentinel';"
                                     "@{state=\"$($t.State)\";ticks=\"$($i.LastRunTime.Ticks)\";result=$i.LastTaskResult}|ConvertTo-Json"))
        if info['state'] == 'Ready' and info['ticks'] != before and info['result'] != 0x41301:  # 0x41301: still running
            return info['result']
    raise AssertionError('Scheduled task did not finish in 10 minutes: %s\n%s' % (info, log_text()))


def deliveries(backend):
    return backend.responses.count(('/v1/snapshots', 201))


def sign_batch(ca_dir, share, batch, *extra):
    from berga_sentinel.backend import production_ca
    with patch('getpass.getpass', return_value=PASSWORD):
        production_ca.main(['sign-agents', '--ca-dir', str(ca_dir), '--requests-dir', str(share / 'pedidos'),
                            '--output', str(share / 'assinados' / batch), *extra])


def register_batch(backend, share, batch):
    from berga_sentinel.backend import registry
    argv = ['registry', '--database', str(backend.database), '--apply', 'register-signed', '--signed-dir', str(share / 'assinados' / batch)]
    with patch.object(sys, 'argv', argv), patch('builtins.input', return_value='APPLY REGISTRY'):
        registry.main()


def log_text():
    path = DATA / 'logs/tarefa.log'
    return path.read_text(encoding='utf-8-sig', errors='replace') if path.exists() else ''


class Backend:
    """TLS endpoint that requires a client certificate, like NGINX, in front of the real ingestion app."""

    def __init__(self, work, ca_dir):
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        from berga_sentinel.backend import production_ca
        from berga_sentinel.backend.api import create_authenticated_app
        from berga_sentinel.backend.authenticated_storage import AuthenticatedSnapshotRepository
        from berga_sentinel.backend.migrations import migrate
        self.database = work / 'backend.sqlite3'
        repository = AuthenticatedSnapshotRepository(self.database)
        repository.initialize()
        migrate(repository)
        from berga_sentinel.backend.processing_storage import initialize_processing
        from berga_sentinel.backend.analysis_storage import initialize_analysis
        from berga_sentinel.backend.worker_storage import initialize_worker
        from berga_sentinel.backend.authenticated_storage import initialize_network
        for initialize in (initialize_processing, initialize_analysis, initialize_worker, initialize_network):
            initialize(repository)
        root, root_key = production_ca.load_root(ca_dir, PASSWORD.encode())
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        csr = (x509.CertificateSigningRequestBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, HOST)]))
               .sign(key, hashes.SHA256()))
        certificate = production_ca.sign_server(root, root_key, csr.public_bytes(serialization.Encoding.PEM), HOST)
        (work / 'server.pem').write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
        (work / 'server.key').write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                            serialization.NoEncryption()))
        self.secret = secrets.token_hex(32)
        self.app = create_authenticated_app(self.database, self.secret, None)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(work / 'server.pem', work / 'server.key')
        context.load_verify_locations(ca_dir / 'ca.pem')
        context.verify_mode = ssl.CERT_REQUIRED
        self.responses = []
        backend = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                import httpx
                body = self.rfile.read(int(self.headers.get('Content-Length', '0')))
                der = self.connection.getpeercert(binary_form=True)
                pem = ssl.DER_cert_to_PEM_cert(der)
                headers = {k: v for k, v in self.headers.items() if k.lower().startswith(('content-', 'x-berga-expected-'))}
                headers.update({'x-berga-proxy-token': backend.secret, 'x-berga-lab-verify': 'SUCCESS',
                                'x-berga-lab-cert': quote(pem, safe='')})

                async def forward():
                    transport = httpx.ASGITransport(app=backend.app, client=None)  # like the Unix socket behind NGINX
                    async with httpx.AsyncClient(transport=transport, base_url='https://' + HOST) as client:
                        return await client.post(self.path, content=body, headers=headers)
                response = asyncio.run(forward())
                backend.responses.append((self.path, response.status_code))
                self.send_response(response.status_code)
                self.send_header('Content-Type', response.headers.get('content-type', 'application/json'))
                self.send_header('Content-Length', str(len(response.content)))
                self.end_headers()
                self.wfile.write(response.content)

        class Server(ThreadingHTTPServer):
            daemon_threads = True

            def get_request(self):
                # Handshake in the handler thread, with a deadline, so a stuck client never blocks accept.
                sock, address = self.socket.accept()
                sock.settimeout(30)
                return context.wrap_socket(sock, server_side=True, do_handshake_on_connect=False), address

            def process_request_thread(self, request, client_address):
                try:
                    request.do_handshake()
                except (OSError, ssl.SSLError) as error:
                    backend.responses.append(('handshake', type(error).__name__ + ': ' + str(error)[:200]))
                    self.shutdown_request(request)
                    return
                super().process_request_thread(request, client_address)

        self.server = Server(('127.0.0.1', PORT), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        threading.Thread(target=self.server.shutdown, daemon=True).start()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--lab', action='store_true', required=True)
    p.add_argument('--wix', default='wix')
    args = p.parse_args()
    if os.name != 'nt':
        raise SystemExit('Windows only')
    if PROGRAM.exists() or DATA.exists():
        raise SystemExit('Berga Sentinel already present: use a disposable machine')
    work = Path(tempfile.mkdtemp(prefix='sentinel-msi-'))

    # 1. Throwaway code-signing CA and a signed build.
    rootpw, signpw = work / 'root.pw', work / 'sign.pw'
    rootpw.write_text(secrets.token_urlsafe(32), encoding='ascii')
    signpw.write_text(secrets.token_urlsafe(32), encoding='ascii')
    codesign = work / 'codesign'
    subprocess.run([PS, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', str(ROOT / 'packaging/CodeSigning.ps1'),
                    '-Action', 'NewAuthority', '-OutDir', str(codesign), '-RootPasswordFile', str(rootpw),
                    '-SigningPasswordFile', str(signpw)], check=True, capture_output=True, env=ENV, timeout=300)
    print(time.strftime('%H:%M:%S'), 'signing CA ready', flush=True)
    out = work / 'dist'
    subprocess.run([sys.executable, '-B', str(ROOT / 'packaging/build-agent-msi.py'), '--out', str(out),
                    '--python-base', str(Path(sys.base_prefix)), '--wix', args.wix,
                    '--codesign-pfx', str(codesign / 'sentinel-codesign.pfx'), '--codesign-password-file', str(signpw),
                    '--codesign-root-cer', str(codesign / 'sentinel-codesign-root.cer'),
                    '--codesign-publisher-cer', str(codesign / 'sentinel-codesign-publisher.cer')], check=True, timeout=1500)
    print(time.strftime('%H:%M:%S'), 'MSI built', flush=True)
    msi = next(out.glob('BergaSentinel-Agent-*.msi'))
    check('msi_built', msi.stat().st_size > 5 * 1024 * 1024, msi.stat().st_size)
    for target in (msi, out / 'payload/BergaSentinel.ps1'):
        verify = subprocess.run([PS, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', str(ROOT / 'packaging/CodeSigning.ps1'),
                                 '-Action', 'Verify', '-RootCer', str(codesign / 'sentinel-codesign-root.cer'), '-Path', str(target)],
                                capture_output=True, text=True, env=ENV)
        check('signed_by_pinned_ca_' + target.suffix.lstrip('.'), verify.returncode == 0, verify.stdout + verify.stderr)

    # 2. Throwaway mTLS CA (offline CA in production) and the enrollment folder.
    from berga_sentinel.backend import production_ca, registry
    ca_dir = work / 'mtls-ca'
    production_ca.new_root(ca_dir, PASSWORD.encode())
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    ca_sha = x509.load_pem_x509_certificate((ca_dir / 'ca.pem').read_bytes()).fingerprint(hashes.SHA256()).hex()
    share = work / 'cadastro'
    share.mkdir()
    shutil.copyfile(ca_dir / 'ca.pem', share / 'ca.pem')
    client = str(uuid4())
    common = ['SERVIDOR=' + HOST, 'CLIENTE=' + client, 'CA_SHA256=' + ca_sha, 'PASTA=' + str(share),
              'RESPONSAVEL=Laboratorio CI', 'VALIDADE=' + time.strftime('%Y-%m-%d', time.gmtime(time.time() + 86400 * 30))]

    # 3. An invalid property aborts the installation and leaves nothing behind.
    code = msiexec('/i', str(msi), '/qn', '/l*v', str(work / 'install-invalid.log'), *[c if not c.startswith('CLIENTE=') else 'CLIENTE=nao-e-uuid' for c in common])
    check('invalid_property_rolls_back', code == 1603 and not PROGRAM.exists(), code)
    powershell("if (Get-ScheduledTask -TaskName 'Berga Sentinel' -ErrorAction SilentlyContinue) { exit 9 }")

    # 4. Real install, silent, as an administrator would push it.
    code = msiexec('/i', str(msi), '/qn', '/l*v', str(work / 'install.log'), *common)
    check('msi_installs_silently', code == 0, code)
    check('program_files_payload', (PROGRAM / 'runtime/python.exe').is_file() and (PROGRAM / 'app/berga_sentinel/agent/runner.py').is_file())
    principal = powershell("(Get-ScheduledTask -TaskName 'Berga Sentinel').Principal.UserId")
    check('task_runs_as_system', principal in ('SYSTEM', 'S-1-5-18', 'NT AUTHORITY\\SYSTEM'), principal)
    # Power loss: the task starts with Windows, before anyone logs on, and catches up on missed runs.
    boot = json.loads(powershell("$t=Get-ScheduledTask -TaskName 'Berga Sentinel';"
                                 "@{boot=@($t.Triggers|Where-Object{$_.CimClass.CimClassName -eq 'MSFT_TaskBootTrigger' -and $_.Enabled}).Count;"
                                 "logon=\"$($t.Principal.LogonType)\";catchup=$t.Settings.StartWhenAvailable}|ConvertTo-Json"))
    check('task_starts_with_windows_without_logon', boot['boot'] == 1 and boot['logon'] in ('ServiceAccount', '5') and boot['catchup'] is True, boot)
    organization = json.loads((DATA / 'organizacao.json').read_text(encoding='utf-8-sig'))
    check('organization_written', organization['cliente'] == client and organization['ca_sha256'] == ca_sha, organization)
    acl = powershell("(Get-Acl -LiteralPath '%s').Access | ForEach-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value }" % DATA)
    check('data_folder_only_system_and_admins', sorted(set(acl.split())) == ['S-1-5-18', 'S-1-5-32-544'], acl)
    imports = subprocess.run([str(PROGRAM / 'runtime/python.exe'), '-B', '-c',
                              'import berga_sentinel.agent.runner, berga_sentinel.pipeline, sys; print(sys.flags.isolated or sys.path)'],
                             capture_output=True, text=True, timeout=120)
    check('embedded_runtime_imports_agent_and_auditor', imports.returncode == 0, imports.stderr)

    # 5. First run: CNG key and certificate request in the enrollment folder, nothing collected.
    result = run_task()
    agent_id = (DATA / 'agente/agent-id.txt').read_text(encoding='ascii').strip()
    check('first_run_ok', result == 0, (result, log_text()))
    check('request_published', (share / 'pedidos' / (agent_id + '.csr')).is_file() and (share / 'pedidos' / (agent_id + '.json')).is_file(), log_text())
    check('waits_for_certificate', 'aguardando o certificado' in log_text() and not (DATA / 'agente/agent.json').exists())
    result = run_task()
    check('request_not_duplicated', result == 0 and len(list((share / 'pedidos').glob('*.json'))) == 1)

    # 6. Offline CA signs the folder; the server registers the signed folder.
    # 20 days: already inside the 30-day renewal window, so step 8 can prove the renewal.
    sign_batch(ca_dir, share, 'lote-1', '--days', '20')
    backend = Backend(work, ca_dir)
    register_batch(backend, share, 'lote-1')
    hosts = SYSTEMROOT / 'System32/drivers/etc/hosts'
    original_hosts = hosts.read_bytes()
    hosts.write_bytes(original_hosts + ('\r\n127.0.0.1 %s\r\n' % HOST).encode('ascii'))
    try:
        # 7. Next run: CA and certificate installed, collection delivered over mTLS. A second run
        # covers a periodic trigger that may have started just before the certificate was signed.
        result = run_task()
        if ('/v1/snapshots', 201) not in backend.responses:
            result = run_task()
        log = log_text()
        if ('/v1/snapshots', 201) not in backend.responses:  # configuration diagnosis (as administrator)
            probe = subprocess.run([str(PROGRAM / 'runtime/python.exe'), '-B', '-c',
                'import sys;from berga_sentinel.agent.runner import load_settings,AgentRunner;AgentRunner(load_settings(sys.argv[1])).gate();print("config ok")',
                str(DATA / 'agente/agent.json')], capture_output=True, text=True, timeout=120)
            print(probe.stdout, probe.stderr[-3000:], flush=True)
        enrollment = json.loads((share / 'assinados/lote-1/enrollment.json').read_text())
        thumbprint = (DATA / 'agente/thumbprint.txt').read_text(encoding='utf-8-sig').strip()
        check('certificate_installed', thumbprint.lower() == enrollment[0]['thumbprint'], (thumbprint, log))
        check('mtls_ca_trusted_by_computer', powershell(
            "[bool](Get-ChildItem Cert:\\LocalMachine\\Root | Where-Object { ([Security.Cryptography.SHA256]::Create().ComputeHash($_.RawData) | ForEach-Object { $_.ToString('x2') }) -join '' -eq '%s' })" % ca_sha) == 'True')
        check('snapshot_delivered_over_mtls', result == 0 and ('/v1/snapshots', 201) in backend.responses, (result, backend.responses, log))
        with sqlite3.connect(backend.database) as db:
            stored = db.execute('SELECT count(*) FROM authenticated_snapshots').fetchone()[0]
        check('snapshot_stored_for_the_enrolled_agent', stored >= 1, stored)

        # 8. Renewal. The certificate ends in 20 days: the next run creates a new CNG key and
        # publishes its request, and still delivers with the current certificate meanwhile.
        old = enrollment[0]
        pending = share / 'pedidos' / (agent_id + '.csr')
        delivered = deliveries(backend)
        result = run_task(new_collection=True)
        log = log_text()
        check('renewal_request_published', result == 0 and pending.is_file() and (share / 'pedidos' / (agent_id + '.json')).is_file(), log)
        renewal_key = x509.load_pem_x509_csr(pending.read_bytes()).public_key().public_numbers()
        old_key = x509.load_pem_x509_certificate((share / 'assinados/lote-1' / (agent_id + '.pem')).read_bytes()).public_key().public_numbers()
        check('renewal_uses_a_new_key', renewal_key != old_key)
        check('current_certificate_still_delivers', deliveries(backend) > delivered, (backend.responses, log))
        result = run_task()
        check('renewal_request_not_duplicated', result == 0 and len(list((share / 'pedidos').glob('*.json'))) == 1, log_text())

        sign_batch(ca_dir, share, 'lote-2')
        register_batch(backend, share, 'lote-2')
        new = json.loads((share / 'assinados/lote-2/enrollment.json').read_text())[0]
        with sqlite3.connect(backend.database) as db:
            credentials = {row[0] for row in db.execute('SELECT fingerprint FROM credentials WHERE agent_id=? AND enabled=1', (agent_id,))}
        check('both_credentials_valid_during_switch', credentials == {old['fingerprint'], new['fingerprint']}, credentials)
        delivered = deliveries(backend)
        result = run_task(new_collection=True)
        log = log_text()
        thumbprint = (DATA / 'agente/thumbprint.txt').read_text(encoding='utf-8-sig').strip()
        check('renewed_certificate_installed', thumbprint.lower() == new['thumbprint'], (thumbprint, log))
        check('renewed_certificate_delivers', result == 0 and deliveries(backend) > delivered, (result, backend.responses, log))
        with sqlite3.connect(backend.database) as db:
            last = db.execute('SELECT credential FROM authenticated_snapshots ORDER BY received_at DESC LIMIT 1').fetchone()[0]
        check('server_saw_the_new_credential', last == new['fingerprint'], last)
        check('local_request_cleared', not (DATA / 'pedido' / (agent_id + '.csr')).exists())

        argv = ['registry', '--database', str(backend.database), '--apply', 'disable', '--fingerprint', old['fingerprint']]
        with patch.object(sys, 'argv', argv), patch('builtins.input', return_value='APPLY REGISTRY'):
            registry.main()
        delivered = deliveries(backend)
        result = run_task(new_collection=True)
        check('delivers_after_old_credential_disabled', result == 0 and deliveries(backend) > delivered, (result, backend.responses, log_text()))
        check('no_new_request_after_renewal', not list((share / 'pedidos').glob('*.json')), log_text())
    finally:
        hosts.write_bytes(original_hosts)
        backend.close()

    # 9. Uninstall: task and program gone, identity kept for a reinstall.
    code = msiexec('/x', str(msi), '/qn', '/l*v', str(work / 'uninstall.log'))
    check('msi_uninstalls', code == 0, code)
    powershell("if (Get-ScheduledTask -TaskName 'Berga Sentinel' -ErrorAction SilentlyContinue) { exit 9 }")
    check('task_removed', True)
    check('program_removed', not (PROGRAM / 'runtime/python.exe').exists())
    check('identity_kept', (DATA / 'agente/agent-id.txt').read_text(encoding='ascii').strip() == agent_id)
    print(json.dumps({'lab': 'agent-msi', 'checks': len(checks), 'names': checks}))


if __name__ == '__main__':
    main()
