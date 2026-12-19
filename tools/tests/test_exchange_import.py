"""Exercise captured-exchange import using disposable vaults."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class ExchangeImportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        shutil.copytree(Path(__file__).resolve().parents[1] / 'scripts', self.root / 'tools/scripts')
        self.vault = self.root / 'programs/example.test/vulns/poc/demo'
        self.vault.mkdir(parents=True)
        (self.vault / 'metadata.json').write_text('{"evidence": []}')
        self.source = self.root / 'exchange.json'
        self.source.write_text(json.dumps({'exchange': {'request_line': 'GET https://example.test/?token=privatevalue',
            'status': 200, 'location': '', 'final_url': 'https://example.test/?token=privatevalue',
            'response_headers': {'Set-Cookie': 'session=privatevalue'}, 'body_excerpt': 'token=privatevalue',
            'truncated': False, 'replayed': True}}))

    def command(self):
        return subprocess.run([sys.executable, '-B', str(self.root / 'tools/scripts/evidence-vault.py'),
                               'import-exchange', 'example.test', 'demo', '--file', str(self.source)],
                              capture_output=True, text=True, env={**os.environ, 'PYTHONDONTWRITEBYTECODE': '1'})

    def test_import_redacts_and_records(self):
        before = self.source.read_bytes()
        result = self.command()
        self.assertEqual((result.returncode, result.stderr), (0, ''))
        metadata = json.loads((self.vault / 'metadata.json').read_text())
        artifact = self.vault / metadata['evidence'][0]['path']
        self.assertNotIn('privatevalue', artifact.read_text())
        self.assertNotIn('privatevalue', result.stdout)
        self.assertIn('incomplete', result.stdout.lower())
        self.assertEqual(self.source.read_bytes(), before)

    def test_colon_and_header_credentials_are_redacted(self):
        self.source.write_text(json.dumps({'exchange': {
            'request_line': 'GET https://example.test/ HTTP/1.1', 'status': 200,
            'final_url': 'https://example.test/', 'response_headers': {
                'X-CSRF-Token': 'csrfvalue-abcdef123456', 'Content-Type': 'application/json'},
            'body_excerpt': '{"password":"hunter2secret","access_token":"tok-abc123"}'}}))
        result = self.command()
        self.assertEqual((result.returncode, result.stderr), (0, ''))
        metadata = json.loads((self.vault / 'metadata.json').read_text())
        artifact = (self.vault / metadata['evidence'][0]['path']).read_text()
        self.assertNotIn('hunter2secret', artifact)
        self.assertNotIn('tok-abc123', artifact)
        self.assertNotIn('csrfvalue-abcdef123456', artifact)
        self.assertIn('Content-Type', artifact)

    def test_json_credentials_keep_structure_and_hide_values(self):
        body = json.dumps({'password': 'multi word secret', 'clientSecret': 'cs-1',
                           'refresh_token': 'rt-2', 'private_key': 'pk-3', 'passwd': 'pw-4',
                           'auth_token': 'at-5', 'jwt': 'jwt-6', 'code': 'code-7'})
        self.source.write_text(json.dumps({'exchange': {
            'request_line': 'GET https://example.test/ HTTP/1.1', 'status': 200,
            'final_url': 'https://example.test/', 'response_headers': {
                'Password': 'headerpass-value-1', 'Passwd': 'headerpasswd-value-2',
                'X-Password': 'headerxpass-value-3'},
            'body_excerpt': body}}))
        result = self.command()
        self.assertEqual((result.returncode, result.stderr), (0, ''))
        metadata = json.loads((self.vault / 'metadata.json').read_text())
        artifact = (self.vault / metadata['evidence'][0]['path']).read_text()
        stored = json.loads(json.loads(artifact)['exchange']['body_excerpt'])
        for secret in ['multi word secret', 'cs-1', 'rt-2', 'pk-3', 'pw-4', 'at-5', 'jwt-6', 'code-7',
                       'headerpass-value-1', 'headerpasswd-value-2', 'headerxpass-value-3']:
            self.assertNotIn(secret, artifact)
        self.assertEqual(sorted(stored), sorted(['password', 'clientSecret', 'refresh_token',
                                                'private_key', 'passwd', 'auth_token', 'jwt', 'code']))
        self.assertTrue(all(value == '[REDACTED]' for value in stored.values()), stored)

    def test_json_credential_value_with_quote_characters_is_redacted(self):
        body = '{"password":"it\'s a secret","token":"a\\"b secret"}'
        self.source.write_text(json.dumps({'exchange': {
            'request_line': 'GET https://example.test/ HTTP/1.1', 'status': 200,
            'final_url': 'https://example.test/', 'response_headers': {},
            'body_excerpt': body}}))
        result = self.command()
        self.assertEqual((result.returncode, result.stderr), (0, ''))
        metadata = json.loads((self.vault / 'metadata.json').read_text())
        artifact = (self.vault / metadata['evidence'][0]['path']).read_text()
        self.assertNotIn('secret', artifact)
        stored = json.loads(json.loads(artifact)['exchange']['body_excerpt'])
        self.assertEqual(stored, {'password': '[REDACTED]', 'token': '[REDACTED]'})

    def test_non_string_json_credential_values_are_redacted(self):
        self.source.write_text(json.dumps({'exchange': {
            'request_line': 'GET https://example.test/ HTTP/1.1', 'status': 200,
            'final_url': 'https://example.test/', 'response_headers': {},
            'body_excerpt': '{"password":123456,"token":true,"secret":{"inner":"deepvalue"}}'}}))
        result = self.command()
        self.assertEqual((result.returncode, result.stderr), (0, ''))
        metadata = json.loads((self.vault / 'metadata.json').read_text())
        artifact = (self.vault / metadata['evidence'][0]['path']).read_text()
        self.assertNotIn('123456', artifact)
        self.assertNotIn('deepvalue', artifact)
        stored = json.loads(json.loads(artifact)['exchange']['body_excerpt'])
        self.assertEqual(stored, {'password': '[REDACTED]', 'token': '[REDACTED]', 'secret': '[REDACTED]'})

    def test_invalid_exchange_is_rejected_without_evidence(self):
        cases = [{'exchange': {'skipped': 'out-of-scope'}},
                 {'exchange': {'request_line': 'GET /', 'status': 200, 'final_url': 'https://a.test/',
                               'response_headers': {}, 'body_excerpt': '', 'unexpected': 1}},
                 {'exchange': {'request_line': 'GET /', 'status': 'ok', 'final_url': 'https://a.test/',
                               'response_headers': {}, 'body_excerpt': ''}}]
        for document in cases:
            with self.subTest(document=document):
                self.source.write_text(json.dumps(document))
                before = {p.name: p.read_bytes() for p in self.vault.iterdir()}
                result = self.command()
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, '')
                self.assertEqual({p.name: p.read_bytes() for p in self.vault.iterdir()}, before)

    def test_invalid_metadata_does_not_create_evidence(self):
        (self.vault / 'metadata.json').write_text('{"evidence": null}')
        before = {p.name: p.read_bytes() for p in self.vault.iterdir()}
        result = self.command()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, '')
        self.assertEqual({p.name: p.read_bytes() for p in self.vault.iterdir()}, before)


if __name__ == '__main__':
    unittest.main()
