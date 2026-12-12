"""Ubuntu server installer lab: deploy/instalar-servidor.sh on a clean Ubuntu 24.04 with systemd.

Run on a disposable Ubuntu 24.04 machine with passwordless sudo (the CI runner), from a
virtualenv with the locked dependencies, after building and extracting the server package.
Everything is throwaway: the mTLS CA, the domain lab.test and the administrator.

It proves, with the real script, NGINX, Keycloak and systemd:
the first run installs everything and stops at the certificate request; the offline CA
signs it; the second run finishes with the six services running; NGINX refuses an agent
without a certificate; an agent enrolled through `sign-agents --requests-dir` and
`registry register-signed` delivers a snapshot over mTLS; the administrator e-mail
logs in to the panel through Keycloak (password change and TOTP on first login) and sees
that computer; the Keycloak console is not published; the backup exists; a third run
changes nothing.
"""
import argparse
import hashlib
import hmac
import html
import html.parser
import http.cookiejar
import json
from pathlib import Path
import re
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from unittest.mock import patch
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
sys.path.insert(0, str(ROOT / 'tests'))
DOMAIN = 'lab.test'
EMAIL = 'admin@lab.test'
AGENTS, PANEL, IDP = 'agentes.' + DOMAIN, 'painel.' + DOMAIN, 'id.' + DOMAIN
PASSWORD = 'FICTITIOUS-SERVER-LAB-ROOT-PASSPHRASE'
INSTALL = '/var/lib/berga/sentinel'
checks = []


def check(name, condition, detail=''):
    if not condition:
        raise AssertionError(name + ' failed ' + str(detail))
    checks.append(name)
    print('ok', name, flush=True)


def sudo(*command, input_text=None, expect=0):
    result = subprocess.run(['sudo', *command], input=input_text, capture_output=True, text=True)
    if expect is not None and result.returncode != expect:
        raise AssertionError('sudo %s returned %s\n%s\n%s' % (' '.join(command), result.returncode, result.stdout, result.stderr))
    return result


def installer(script, *args):
    result = subprocess.run(['sudo', 'bash', str(script), '--sim', *args], capture_output=True, text=True)
    print(result.stdout[-3000:], result.stderr[-3000:], sep='\n', flush=True)
    if result.returncode != 0:
        raise AssertionError('installer returned %s' % result.returncode)
    return result.stdout


def totp(secret, at=None):
    counter = int((at or time.time()) // 30)
    digest = hmac.new(secret, struct.pack('>Q', counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    return '%06d' % ((struct.unpack('>I', digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1000000)


class Browser:
    """Cookies, the Sentinel CA, and forms posted the way a browser does."""

    def __init__(self, ca):
        context = ssl.create_default_context(cafile=str(ca))
        self.cookies = http.cookiejar.CookieJar()
        self.history = []
        browser = self

        class Redirects(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                browser.history.append((code, req.get_method(), req.full_url.split('?')[0], newurl.split('?')[0]))
                return super().redirect_request(req, fp, code, msg, headers, newurl)
        self.opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context), Redirects,
                                                  urllib.request.HTTPCookieProcessor(self.cookies))

    def open(self, url, form=None, headers=None):
        data = urllib.parse.urlencode(form).encode() if form is not None else None
        request = urllib.request.Request(url, data=data, headers=headers or {})
        try:
            with self.opener.open(request, timeout=30) as response:
                return response.status, response.geturl(), response.read().decode('utf-8', 'replace')
        except urllib.error.HTTPError as error:
            return error.code, url, error.read().decode('utf-8', 'replace')


class _Forms(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms, self.text = [], []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == 'form':
            self.forms.append((a.get('action') or '', {}))
        elif tag == 'input' and self.forms and a.get('name'):
            if a.get('type') in ('submit', 'button', 'image') or a.get('type') in ('checkbox', 'radio') and 'checked' not in a:
                return
            self.forms[-1][1][a['name']] = a.get('value') or ''

    def handle_data(self, data):
        if data.strip():
            self.text.append(data.strip())


def form_of(page):
    parser = _Forms()
    parser.feed(page)
    forms = [f for f in parser.forms if f[0]]
    if not forms:
        raise AssertionError('No form in page: ' + ' | '.join(parser.text)[:2000])
    action, fields = max(forms, key=lambda f: len(f[1]))
    return action, fields


def page_text(page):
    parser = _Forms()
    parser.feed(page)
    return ' | '.join(t for t in parser.text if len(t) < 300)[:2000]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--lab', action='store_true', required=True)
    p.add_argument('--kit', type=Path, required=True, help='Extracted package folder (berga-sentinel)')
    args = p.parse_args()
    from berga_sentinel.backend import production_ca
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    work = Path(tempfile.mkdtemp(prefix='sentinel-server-'))
    script = args.kit.resolve() / 'deploy/instalar-servidor.sh'

    # 1. First run: everything up to the certificate request.
    out = installer(script, '--dominio', DOMAIN, '--email', EMAIL)
    check('first_run_stops_at_certificate_request', 'berga-sentinel-servidor.csr' in out)
    check('keycloak_running', sudo('systemctl', 'is-active', 'keycloak', expect=None).stdout.strip() == 'active')
    csr = sudo('cat', '/root/berga-sentinel-servidor.csr').stdout.encode()

    # 2. Offline CA signs the three names; second run finishes.
    ca_dir = work / 'ca'
    production_ca.new_root(ca_dir, PASSWORD.encode(), permitted_dns=[DOMAIN])
    root, root_key = production_ca.load_root(ca_dir, PASSWORD.encode())
    server = production_ca.sign_server(root, root_key, csr, [AGENTS, PANEL, IDP])
    (work / 'server.pem').write_bytes(server.public_bytes(serialization.Encoding.PEM))
    ca = ca_dir / 'ca.pem'
    out = installer(script, '--certificado', str(work / 'server.pem'), '--ca', str(ca))
    check('second_run_completes', 'Servidor Berga Sentinel pronto' in out)
    for unit in ('berga-sentinel-internal-api', 'berga-sentinel-ingestion', 'berga-sentinel-worker',
                 'berga-sentinel-gateway', 'keycloak', 'nginx', 'berga-sentinel-backup.timer', 'berga-sentinel-maintenance.timer'):
        check('active_' + unit, sudo('systemctl', 'is-active', unit, expect=None).stdout.strip() == 'active')
    # Power loss: every unit is enabled, so the boot targets bring all of them back without anyone.
    units = ('berga-sentinel-internal-api', 'berga-sentinel-ingestion', 'berga-sentinel-worker', 'berga-sentinel-gateway',
             'keycloak', 'nginx', 'berga-sentinel-backup.timer', 'berga-sentinel-maintenance.timer')
    for unit in units:
        check('starts_at_boot_' + unit, sudo('systemctl', 'is-enabled', unit, expect=None).stdout.strip() == 'enabled')
    sudo('systemctl', 'stop', *units)
    sudo('systemctl', 'start', 'multi-user.target', 'timers.target')
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline and any(sudo('systemctl', 'is-active', u, expect=None).stdout.strip() != 'active' for u in units):
        time.sleep(3)
    # Keycloak is "active" long before it answers; the gateway must recover by itself once it does.
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline and sudo('curl', '-fs', '-o', '/dev/null', 'http://127.0.0.1:9000/health/ready', expect=None).returncode:
        time.sleep(3)
    check('boot_targets_restart_everything', all(sudo('systemctl', 'is-active', u, expect=None).stdout.strip() == 'active' for u in units),
          {u: sudo('systemctl', 'is-active', u, expect=None).stdout.strip() for u in units})
    client_id = sudo('cat', '/etc/berga-sentinel/cliente-id.txt').stdout.strip()
    check('msi_command_printed', 'CLIENTE=' + client_id in out and 'CA_SHA256=' + root.fingerprint(hashes.SHA256()).hex() in out)
    check('backup_created', bool(sudo('sh', '-c', 'ls %s/backups/backend-*.sqlite3' % INSTALL, expect=None).stdout.strip()))

    # 3. NGINX refuses an agent without a certificate.
    context = ssl.create_default_context(cafile=str(ca))
    try:
        request = urllib.request.Request('https://%s/v1/snapshots' % AGENTS, data=b'{}', headers={'Content-Type': 'application/json'})
        status = urllib.request.urlopen(request, context=context, timeout=15).status
    except urllib.error.HTTPError as error:
        status = error.code
    except (ssl.SSLError, urllib.error.URLError, ConnectionError):
        status = 'handshake_refused'
    check('agent_without_certificate_refused', status in ('handshake_refused', 400), status)

    # 4. Agent enrolled through the request folder, then a snapshot over mTLS.
    from test_backend_end_to_end import EndToEndTests
    item = EndToEndTests.posture()
    agent_id, endpoint_id = item.identity.agent_id.value, str(uuid4())
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    agent_csr = (x509.CertificateSigningRequestBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'pc-lab')]))
                 .sign(key, hashes.SHA256()))
    requests = work / 'pedidos'
    requests.mkdir()
    (requests / (agent_id + '.csr')).write_bytes(agent_csr.public_bytes(serialization.Encoding.PEM))
    (requests / (agent_id + '.json')).write_text(json.dumps({'client_id': client_id, 'endpoint_id': endpoint_id,
        'agent_id': agent_id, 'csr_file': agent_id + '.csr', 'hostname': 'PC-LAB'}))
    signed = work / 'assinados'
    with patch('getpass.getpass', return_value=PASSWORD):
        production_ca.main(['sign-agents', '--ca-dir', str(ca_dir), '--requests-dir', str(requests), '--output', str(signed)])
    sudo('install', '-d', '-o', 'berga', '-g', 'berga', '-m', '0700', '/var/lib/berga/assinados-lab')
    for f in signed.iterdir():
        sudo('install', '-o', 'berga', '-g', 'berga', '-m', '0600', str(f), '/var/lib/berga/assinados-lab/' + f.name)
    registered = sudo('-u', 'berga', '/usr/bin/python3', INSTALL + '/launch.py', 'registry', '--apply', 'register-signed',
                      '--signed-dir', '/var/lib/berga/assinados-lab', input_text='APPLY REGISTRY\n')
    check('agent_registered_from_signed_folder', '"applied"' in registered.stdout, registered.stdout)
    (work / 'agent.pem').write_bytes((signed / (agent_id + '.pem')).read_bytes())
    (work / 'agent.key').write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                       serialization.NoEncryption()))
    context.load_cert_chain(work / 'agent.pem', work / 'agent.key')
    body = item.to_json()
    request = urllib.request.Request('https://%s/v1/snapshots' % AGENTS, data=body if isinstance(body, bytes) else body.encode(),
                                     headers={'Content-Type': 'application/json', 'X-Berga-Expected-Client': client_id,
                                              'X-Berga-Expected-Endpoint': endpoint_id})
    with urllib.request.urlopen(request, context=context, timeout=30) as response:
        status, receipt = response.status, json.loads(response.read())
    check('snapshot_delivered_over_mtls', status == 201 and receipt['agent_id'] == agent_id, (status, receipt))

    # 5. The administrator e-mail logs in (first login: new password and TOTP) and sees the computer.
    temporary = re.search(r'Senha tempor\S+: (\S+)', sudo('cat', '/etc/berga-sentinel/operador-senha-inicial.txt').stdout)[1]
    browser = Browser(ca)
    status, url, page = browser.open('https://%s/' % PANEL)
    check('panel_redirects_to_keycloak', status == 200 and url.startswith('https://%s/realms/sentinel/' % IDP), (status, url))
    action, fields = form_of(page)
    status, url, page = browser.open(action, dict(fields, username=EMAIL, password=temporary, credentialId=''))
    new_password = 'Lab-' + uuid4().hex
    steps = []
    for _ in range(4):  # Keycloak orders the required actions itself
        action, fields = form_of(page)
        if action == 'https://%s/auth/callback' % PANEL:
            break
        if 'totpSecret' in fields:
            steps.append('totp')
            status, url, page = browser.open(action, dict(fields, totp=totp(fields['totpSecret'].encode()), userLabel='lab'))
        elif 'firstName' in fields:
            steps.append('profile')
            status, url, page = browser.open(action, dict(fields, firstName=fields['firstName'] or 'Lab', lastName=fields['lastName'] or 'Lab'))
        elif 'password-new' in page:
            steps.append('password')
            status, url, page = browser.open(action, dict(fields, **{'password-new': new_password, 'password-confirm': new_password}))
        else:
            raise AssertionError('Unexpected Keycloak page: %s %s fields=%s text=%s' % (status, url, sorted(fields), page_text(page)))
    check('first_login_requires_new_password_and_totp', sorted(steps) == ['password', 'totp'], steps)  # no profile page: the installer fills the name
    check('keycloak_returns_to_panel', action == 'https://%s/auth/callback' % PANEL and 'code' in fields, (action, list(fields)))
    browser.history.clear()
    # The page submits itself with form.submit(), which never sends its noscript "continue" button.
    fields = {k: v for k, v in fields.items() if k in ('state', 'code', 'iss', 'session_state')}
    status, url, page = browser.open(action, fields)
    check('panel_session_opened', status == 200 and url == 'https://%s/' % PANEL,
          (status, url, page[:300], sorted(fields), browser.history, [(c.name, c.domain, c.path) for c in browser.cookies]))
    deadline = time.monotonic() + 120
    while True:
        status, _, page = browser.open('https://%s/dashboard/v1/clients/%s/endpoints' % (PANEL, client_id))
        if status == 200 and endpoint_id in page or time.monotonic() > deadline:
            break
        time.sleep(5)
    check('admin_sees_the_enrolled_computer', status == 200 and endpoint_id in page, (status, page[:500]))

    # 6. Keycloak console not published; a third run changes nothing.
    status, _, _ = Browser(ca).open('https://%s/admin/' % IDP)
    check('keycloak_admin_not_published', status == 404, status)
    before = sudo('sha256sum', INSTALL + '/state/gateway.json', '/etc/nginx/conf.d/berga-sentinel.conf',
                  '/etc/berga-sentinel/operador-id.txt', '/etc/berga-sentinel/cliente-id.txt').stdout
    out = installer(script)
    after = sudo('sha256sum', INSTALL + '/state/gateway.json', '/etc/nginx/conf.d/berga-sentinel.conf',
                 '/etc/berga-sentinel/operador-id.txt', '/etc/berga-sentinel/cliente-id.txt').stdout
    check('third_run_is_idempotent', 'Servidor Berga Sentinel pronto' in out and before == after)
    status, _, _ = browser.open('https://%s/dashboard/v1/clients/%s/endpoints' % (PANEL, client_id))
    check('session_survives_rerun', status == 200, status)
    print(json.dumps({'lab': 'server-install', 'checks': len(checks), 'names': checks}))


if __name__ == '__main__':
    main()
