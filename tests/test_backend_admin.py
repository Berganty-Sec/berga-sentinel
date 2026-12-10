"""Local admin CLI: operator access, backup, verification and restore. Temp SQLite only."""
import io
import json
import os
from contextlib import redirect_stdout
from pathlib import Path
import sqlite3
import tempfile
import unittest
from uuid import uuid4

from berga_sentinel.backend.admin import main as admin_main
from berga_sentinel.backend.migrations import migrate
from berga_sentinel.backend.operator_storage import OperatorRegistry, initialize_operators
from berga_sentinel.backend.storage import SQLiteSnapshotRepository

ISSUER = 'https://idp.example.test/realm'


@unittest.skipUnless(os.name == 'posix', 'admin CLI verifies POSIX file permissions')
class AdminCliTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='berga-admin-fictional-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        os.chmod(self.root, 0o700)
        self.database = self.root / 'backend.sqlite3'
        self.repository = SQLiteSnapshotRepository(self.database)
        self.repository.initialize()
        migrate(self.repository)
        initialize_operators(self.repository)
        os.chmod(self.database, 0o600)
        self.client_id, self.operator_id = str(uuid4()), str(uuid4())
        with self.repository._connection() as db:
            db.execute('INSERT INTO agents VALUES (?,?,?,1)', (str(uuid4()), self.client_id, str(uuid4())))

    def test_verify_treats_backup_as_untrusted(self):
        from berga_sentinel.backend.admin import verify_database
        hostile = self.root / 'hostile.sqlite3'
        with sqlite3.connect(self.database) as source, sqlite3.connect(hostile) as target:
            source.backup(target)
        with sqlite3.connect(hostile) as db:
            db.execute('CREATE TABLE "x"" FROM agents; --" (v)')  # identifier that would break naive quoting
            db.execute('INSERT INTO "x"" FROM agents; --" VALUES (1)')
        report = verify_database(hostile)
        self.assertEqual(report['tables']['x" FROM agents; --'], 1)
        self.assertEqual(report['tables']['agents'], 1)
        from berga_sentinel.backend import admin
        db = admin._read_only(hostile)
        try:
            self.assertEqual(db.execute('PRAGMA trusted_schema').fetchone()[0], 0)
            with self.assertRaises(sqlite3.OperationalError):
                db.execute('CREATE TABLE w (v)')  # read-only
        finally:
            db.close()

    def admin(self, *arguments, database=None):
        output = io.StringIO()
        with redirect_stdout(output):
            code = admin_main(['--database', str(database or self.database), *arguments])
        return code, json.loads(output.getvalue().strip().splitlines()[-1])

    def operators(self):
        code, result = self.admin('list-operators')
        self.assertEqual(code, 0)
        return {o['operator_id']: o for o in result['operators']}

    def test_operator_lifecycle_register_grant_list_revoke_disable(self):
        self.assertEqual(self.admin('register-operator', '--operator-id', self.operator_id, '--issuer', ISSUER,
                                    '--subject', 'analyst-1', '--apply')[0], 0)
        self.assertEqual(self.admin('grant-read', '--operator-id', self.operator_id, '--client-id', self.client_id,
                                    '--permissions', 'analyses:read', 'endpoints:read', '--apply')[0], 0)
        listed = self.operators()[self.operator_id]
        self.assertTrue(listed['enabled'])
        self.assertEqual(sorted(g['permission'] for g in listed['grants']), ['analyses:read', 'endpoints:read'])
        self.assertNotIn('subject', listed)  # the IdP subject stays out of routine listings

        code, preview = self.admin('revoke-read', '--operator-id', self.operator_id, '--client-id', self.client_id,
                                   '--permissions', 'analyses:read')
        self.assertEqual((code, preview['changes_applied']), (0, False))
        self.assertEqual(len(self.operators()[self.operator_id]['grants']), 2)
        self.assertEqual(self.admin('revoke-read', '--operator-id', self.operator_id, '--client-id', self.client_id,
                                    '--permissions', 'analyses:read', '--apply')[0], 0)
        self.assertEqual([g['permission'] for g in self.operators()[self.operator_id]['grants']], ['endpoints:read'])

        self.assertEqual(self.admin('disable-operator', '--operator-id', self.operator_id, '--apply')[0], 0)
        self.assertFalse(self.operators()[self.operator_id]['enabled'])
        registry = OperatorRegistry(self.repository)
        with self.assertRaises(ValueError):  # a disabled operator cannot receive new grants
            registry.grant(self.operator_id, self.client_id, frozenset({'analyses:read'}))

    def test_grant_to_a_client_without_agents_needs_new_client(self):
        self.admin('register-operator', '--operator-id', self.operator_id, '--issuer', ISSUER, '--subject', 'admin-1', '--apply')
        fresh = str(uuid4())
        arguments = ('grant-read', '--operator-id', self.operator_id, '--client-id', fresh, '--permissions', 'endpoints:read', '--apply')
        self.assertEqual(self.admin(*arguments)[0], 1)  # a mistyped client is still refused by default
        self.assertEqual(self.admin(*arguments, '--new-client')[0], 0)
        self.assertEqual(self.operators()[self.operator_id]['grants'], [{'client_id': fresh, 'permission': 'endpoints:read'}])

    def test_invalid_operator_input_fails_without_details(self):
        code, result = self.admin('disable-operator', '--operator-id', 'not-a-uuid', '--apply')
        self.assertEqual((code, result), (1, {'status': 'failed', 'error': 'invalid_or_unavailable'}))

    def test_backup_is_consistent_private_and_verifiable(self):
        self.admin('register-operator', '--operator-id', self.operator_id, '--issuer', ISSUER,
                   '--subject', 'analyst-1', '--apply')
        backup = self.root / 'backup-1.sqlite3'
        code, result = self.admin('backup', '--output', str(backup))
        self.assertEqual(code, 0)
        self.assertEqual(backup.stat().st_mode & 0o777, 0o600)
        self.assertEqual(result['backup']['tables']['agents'], 1)
        self.assertEqual(result['backup']['tables']['operators'], 1)
        self.assertEqual(result['backup']['sha256'], __import__('hashlib').sha256(backup.read_bytes()).hexdigest())
        code, verified = self.admin('verify', database=backup)
        self.assertEqual((code, verified['database']['tables']), (0, result['backup']['tables']))
        code, _ = self.admin('backup', '--output', str(backup))  # never overwrites
        self.assertEqual(code, 1)
        self.assertEqual(self.admin('verify', database=backup)[1]['database']['sha256'], result['backup']['sha256'])
        code, _ = self.admin('backup', '--output', 'relative.sqlite3')
        self.assertEqual(code, 1)

    def test_backup_while_another_connection_holds_a_write_transaction(self):
        writer = sqlite3.connect(self.database, isolation_level=None)
        self.addCleanup(writer.close)
        writer.execute('BEGIN IMMEDIATE')
        writer.execute('INSERT INTO agents VALUES (?,?,?,1)', (str(uuid4()), self.client_id, str(uuid4())))
        code, result = self.admin('backup', '--output', str(self.root / 'during-write.sqlite3'))
        self.assertEqual(code, 0)
        self.assertEqual(result['backup']['tables']['agents'], 1)  # only committed data
        writer.execute('COMMIT')

    def test_restore_previews_then_creates_a_new_database_only(self):
        backup = self.root / 'backup.sqlite3'
        _, made = self.admin('backup', '--output', str(backup))
        target = self.root / 'restored.sqlite3'
        code, preview = self.admin('restore', '--from', str(backup), database=target)
        self.assertEqual((code, preview['changes_applied']), (0, False))
        self.assertFalse(target.exists())
        code, applied = self.admin('restore', '--from', str(backup), '--apply', database=target)
        self.assertEqual(code, 0)
        self.assertEqual(applied['database']['tables'], made['backup']['tables'])
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.admin('status', database=target)[1]['active_agents'], 1)
        code, _ = self.admin('restore', '--from', str(backup), '--apply')  # existing database is never replaced
        self.assertEqual(code, 1)

    def test_corrupt_or_foreign_backup_is_refused(self):
        corrupt = self.root / 'corrupt.sqlite3'
        _, made = self.admin('backup', '--output', str(corrupt))
        data = bytearray(corrupt.read_bytes())
        data[len(data) // 2:len(data) // 2 + 64] = b'\xff' * 64
        corrupt.write_bytes(bytes(data))
        foreign = self.root / 'foreign.sqlite3'
        sqlite3.connect(foreign).execute('CREATE TABLE notes (x)').connection.close()
        for source in (corrupt, foreign, self.root / 'missing.sqlite3'):
            with self.subTest(source.name):
                target = self.root / ('restored-' + source.name)
                code, result = self.admin('restore', '--from', str(source), '--apply', database=target)
                self.assertEqual((code, result['status']), (1, 'failed'))
                self.assertFalse(target.exists())


if __name__ == '__main__':
    unittest.main()
