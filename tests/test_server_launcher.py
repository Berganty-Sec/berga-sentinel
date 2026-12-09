"""Ubuntu launcher roles: the systemd units and the administration go through the current release."""
import json
import re
import os
from pathlib import Path
import runpy
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

LAUNCHER = Path(__file__).resolve().parents[1] / 'packaging' / 'launch.py'


@unittest.skipUnless(os.name == 'posix', 'Ubuntu server launcher')
class LauncherTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='berga-launch-fictional-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        shutil.copyfile(LAUNCHER, self.root / 'launch.py')
        (self.root / 'current.json').write_text(json.dumps({'release': 'r2'}))
        for name in ('r1', 'r2'):
            (self.root / 'releases' / name).mkdir(parents=True)
        self.database = str(self.root / 'state' / 'backend.sqlite3')

    def launch(self, *arguments):
        """Run the launcher in-process (the offline harness forbids child processes); capture its exec."""
        calls = []

        def execv(path, argv):
            calls.append((path, argv))
            raise SystemExit(0)
        with patch.object(sys, 'argv', [str(self.root / 'launch.py'), *arguments]), patch('os.execv', execv):
            try:
                runpy.run_path(str(self.root / 'launch.py'), run_name='__main__')
            except SystemExit as stop:
                if not calls:
                    return 1, None
                self.assertIn(stop.code, (0, None))
        path, argv = calls[0]
        release = Path(path).parents[2].name
        self.assertEqual((Path(path), argv[0]), (self.root / 'releases' / release / 'venv' / 'bin' / 'python', str(path)))
        return 0, [release, *argv[1:]]

    def test_maintenance_runs_the_admin_command_of_the_current_release(self):
        self.assertEqual(self.launch('maintenance'), (0, ['r2', '-B', '-m', 'berga_sentinel.backend.admin', '--database',
            self.database, 'maintenance', '--config', str(self.root / 'state' / 'maintenance.json'), '--apply']))

    def test_backup_writes_a_new_private_file_inside_the_installation(self):
        code, lines = self.launch('backup')
        self.assertEqual((code, lines[:7]), (0, ['r2', '-B', '-m', 'berga_sentinel.backend.admin', '--database', self.database, 'backup']))
        output = Path(lines[8])
        self.assertEqual((lines[7], output.parent), ('--output', self.root / 'backups'))
        self.assertRegex(output.name, r'^backend-\d{8}T\d{6}Z\.sqlite3$')
        self.assertEqual((self.root / 'backups').stat().st_mode & 0o777, 0o700)

    def test_admin_and_registry_pass_the_rest_of_the_line_after_the_database(self):
        self.assertEqual(self.launch('admin', 'erase-endpoint', '--client-id', 'X', '--all-endpoints'),
                         (0, ['r2', '-B', '-m', 'berga_sentinel.backend.admin', '--database', self.database,
                              'erase-endpoint', '--client-id', 'X', '--all-endpoints']))
        self.assertEqual(self.launch('registry', '--apply', 'disable', '--agent-id', 'Y'),
                         (0, ['r2', '-B', '-m', 'berga_sentinel.backend.registry', '--database', self.database,
                              '--apply', 'disable', '--agent-id', 'Y']))
        (self.root / 'current.json').write_text(json.dumps({'release': 'r1'}))  # after a rollback
        self.assertEqual(self.launch('admin', 'status')[1][0], 'r1')

    def test_unknown_or_incomplete_roles_are_refused(self):
        for arguments in ((), ('shell',), ('admin',), ('worker', 'extra'), ('backup', '--output', '/tmp/x')):
            with self.subTest(arguments=arguments):
                self.assertEqual(self.launch(*arguments), (1, None))
        (self.root / 'current.json').write_text(json.dumps({'release': '../r1'}))
        self.assertEqual(self.launch('worker'), (1, None))


if __name__ == '__main__':
    unittest.main()


GUIDE = Path(__file__).resolve().parents[1] / 'docs' / 'GUIA_INSTALACAO_SERVIDOR.md'


def _guide_json(marker):
    """The indented JSON block that follows a marker line of the guide."""
    text = GUIDE.read_text(encoding='utf-8')
    after = text[text.index(marker):]
    block = re.search(r'\n\n((?:    .*\n)+)', after).group(1)
    return json.loads(''.join(line[4:] for line in block.splitlines(keepends=True)))


@unittest.skipUnless(os.name == 'posix', 'Ubuntu server guide')
class ServerGuideTests(unittest.TestCase):
    """The customer guide must keep matching the code it tells people to run."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='berga-guide-fictional-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()

    def localize(self, value):
        return value.replace('/var/lib/berga/sentinel', str(self.root)) if isinstance(value, str) else value

    def test_gateway_and_ingestion_configurations_load(self):
        from berga_sentinel.backend.gateway_config import load_config
        from berga_sentinel.backend import ingestion_runtime
        state, run = self.root / 'state', self.root / 'run'
        state.mkdir(mode=0o700)
        run.mkdir(mode=0o700)
        gateway = {k: self.localize(v) for k, v in _guide_json('`$ST/gateway.json`').items()}
        gateway['issuer'] = gateway['issuer'].replace('IDP', 'id.empresa.test')
        gateway['redirect_uri'] = gateway['redirect_uri'].replace('PAINEL', 'painel.empresa.test')
        for index, (key, value) in enumerate(sorted(gateway.items())):
            if key.endswith('_file') or key == 'database':
                Path(value).write_text(f'{index:02x}' * 32 + '\n')  # distinct fictitious secrets
                os.chmod(value, 0o644 if key in ('oidc_ca_file', 'tls_certificate_file') else 0o600)
        path = state / 'gateway.json'
        path.write_text(json.dumps(gateway))
        os.chmod(path, 0o600)
        config, raw = load_config(path)
        self.assertEqual((config.client_id, raw['environment']), ('sentinel-painel', 'production'))
        ingestion = _guide_json('`$ST/ingestion.json`')
        allowed = {'database', 'api_socket', 'proxy_secret_file', 'socket_group'}
        self.assertEqual(set(ingestion), allowed)
        self.assertEqual(ingestion['socket_group'], 'www-data')
        self.assertIn("'socket_group'", Path(ingestion_runtime.__file__).read_text(encoding='utf-8'))

    def test_every_command_and_file_the_guide_names_exists(self):
        text = GUIDE.read_text(encoding='utf-8')
        repository = GUIDE.parents[1]
        sources = {'admin': (repository / 'src/berga_sentinel/backend/admin.py').read_text(encoding='utf-8'),
                   'registry': (repository / 'src/berga_sentinel/backend/registry.py').read_text(encoding='utf-8')}
        used = re.findall(r'launch\.py (admin|registry)(?: --apply)? ([a-z-]+)', text)
        self.assertGreaterEqual(len(used), 8)
        for tool, command in used:
            with self.subTest(command=command):
                self.assertRegex(sources[tool], r"add_parser\(\s*'" + re.escape(command) + "'")
        for option in ('--confirm', '--all-endpoints', '--endpoint-id', '--client-id'):
            self.assertIn("'" + option + "'", sources['admin'])
        for name in re.findall(r'`(deploy/[\w.-]+)`', text) + ['deploy/backup.service.example', 'deploy/backup.timer.example']:
            with self.subTest(file=name):
                self.assertTrue((repository / name).is_file())
        roles = re.findall(r'launch\.py (maintenance|backup|status)\b', text + (repository / 'deploy/maintenance.service.example').read_text()
                           + (repository / 'deploy/backup.service.example').read_text())
        self.assertEqual(set(roles), {'maintenance', 'backup', 'status'})


class NginxTemplateTests(unittest.TestCase):
    """deploy/nginx-sentinel.conf.template: what each public name exposes."""
    TEMPLATE = GUIDE.parents[1] / 'deploy' / 'nginx-sentinel.conf.template'

    def servers(self):
        text = self.TEMPLATE.read_text(encoding='utf-8')
        blocks = re.split(r'\nserver \{\n', text)[1:]
        return {re.search(r'server_name (__\w+__);', b).group(1): b for b in blocks}

    def test_every_server_hides_the_nginx_version(self):
        servers = self.servers()
        self.assertEqual(set(servers), {'__AGENT_NAME__', '__PANEL_NAME__', '__IDP_NAME__'})
        for name, block in servers.items():
            with self.subTest(server=name):
                self.assertIn('server_tokens off;', block)
                self.assertIn('ssl_protocols TLSv1.2 TLSv1.3;', block)

    def test_identity_provider_publishes_only_the_operator_realm(self):
        idp = self.servers()['__IDP_NAME__']
        locations = re.findall(r'location ([^{]+?) \{', idp)
        self.assertEqual(locations, ['/', '/realms/sentinel/', '/resources/'])
        self.assertIn('location / { return 404; }', idp)
        self.assertEqual(idp.count('proxy_pass http://127.0.0.1:8080;'), 2)

    def test_guide_realm_matches_the_published_location(self):
        text = GUIDE.read_text(encoding='utf-8')
        self.assertIn('-s realm=sentinel ', text)
        self.assertIn('"issuer": "https://IDP/realms/sentinel"', text)
