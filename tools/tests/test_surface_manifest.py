"""Public CLI tests for the offline source manifest viewer."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'surface_manifest.py'


def manifest():
    return {'schema_version': '1.0', 'target': 'example.test',
            'generated_at': '2025-01-01T00:00:00+00:00', 'producers': ['cbh-recon/2.1.0'],
            'counts': {'subdomains': 3, 'resolved': 2, 'live': 2}, 'assets': [],
            'ranked_surface': [
                {'url': None, 'host': 'cdn.example.test', 'bug_classes': [], 'priority': 'KILL', 'rationale': 'static'},
                {'url': 'https://api.example.test/', 'host': 'api.example.test', 'bug_classes': ['idor'], 'priority': 'P1', 'rationale': 'api'},
                {'url': 'https://admin.example.test/', 'host': 'admin.example.test', 'bug_classes': [], 'priority': 'P1', 'rationale': 'admin'},
                {'url': 'https://www.example.test/', 'host': 'www.example.test', 'bug_classes': [], 'priority': 'P2', 'rationale': 'web'}],
            'secrets': [{'value': 'PRIVATE_SECRET_VALUE'}], 'identity_fabric': {'tenant': 'PRIVATE_TENANT_VALUE'}}


class SurfaceManifestTests(unittest.TestCase):
    def invoke(self, content):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'manifest.json'
            other = root / 'scope.json'
            source.write_text(content, encoding='utf-8')
            other.write_text('unchanged', encoding='utf-8')
            before = {p.name: p.read_bytes() for p in root.iterdir()}
            result = subprocess.run([sys.executable, '-B', str(SCRIPT), str(source)], cwd=root,
                                    capture_output=True, text=True, timeout=10)
            self.assertEqual({p.name: p.read_bytes() for p in root.iterdir()}, before)
            return result

    def test_source_shape_and_priority_order(self):
        data = manifest()
        result = self.invoke(json.dumps(data))
        self.assertEqual((result.returncode, result.stderr), (0, ''))
        output = json.loads(result.stdout)
        self.assertEqual(output['target'], data['target'])
        self.assertEqual(output['counts'], data['counts'])
        self.assertNotIn('counts_context', output)
        self.assertEqual(output['ranked_surface'], [data['ranked_surface'][i] for i in (1, 2, 3, 0)])
        self.assertIn('unverified', output['notice'].lower())
        self.assertNotIn('PRIVATE_SECRET_VALUE', result.stdout)
        self.assertNotIn('PRIVATE_TENANT_VALUE', result.stdout)
        self.assertEqual(result.stdout, self.invoke(json.dumps(data)).stdout)

    def test_counts_allow_omitted_resolved_and_preserve_included_value(self):
        for counts in ({'subdomains': 3, 'live': 2},
                       {'subdomains': 3, 'resolved': 2, 'live': 2}):
            with self.subTest(counts=counts):
                data = manifest()
                data['counts'] = counts
                result = self.invoke(json.dumps(data))
                self.assertEqual((result.returncode, result.stderr), (0, ''))
                output = json.loads(result.stdout)
                self.assertEqual(output['counts'], counts)

    def test_description_is_redacted_counts_context(self):
        data = manifest()
        data['description'] = 'Partial endpoint hosts; token=hidden Bearer abc123'
        result = self.invoke(json.dumps(data))
        self.assertEqual((result.returncode, result.stderr), (0, ''))
        output = json.loads(result.stdout)
        self.assertEqual(output['counts_context'], 'Partial endpoint hosts; token=[REDACTED] Bearer [REDACTED]')
        self.assertEqual(output['counts'], data['counts'])
        self.assertNotIn('hidden', result.stdout)
        self.assertNotIn('abc123', result.stdout)

    def test_non_string_description_is_rejected(self):
        for value in (None, 1, True, [], {}):
            with self.subTest(value=value):
                data = manifest()
                data['description'] = value
                result = self.invoke(json.dumps(data))
                self.assertEqual((result.returncode, result.stdout, result.stderr),
                                 (1, '', 'Invalid or unreadable surface manifest.\n'))

    def test_invalid_counts_are_rejected(self):
        for counts in ({'subdomains': 1}, {'live': 1},
                       {'subdomains': -1, 'live': 1}, {'subdomains': 1, 'live': True},
                       {'subdomains': 1, 'live': 1, 'resolved': -1},
                       {'subdomains': 1, 'live': 1, 'resolved': None},
                       {'subdomains': 1, 'live': 1, 'extra': 0}):
            with self.subTest(counts=counts):
                data = manifest()
                data['counts'] = counts
                result = self.invoke(json.dumps(data))
                self.assertEqual((result.returncode, result.stdout, result.stderr),
                                 (1, '', 'Invalid or unreadable surface manifest.\n'))

    def test_redacts_recognizable_credentials(self):
        data = manifest()
        data['ranked_surface'][0].update(
            url='https://alice:password@example.test/path?TOKEN=abc&search=ok&api_key=xyz',
            rationale='Bearer abc123 password=hunter2 key=secret-value safe=yes',
            bug_classes=['authorization=private'])
        result = self.invoke(json.dumps(data))
        self.assertEqual((result.returncode, result.stderr), (0, ''))
        output = json.loads(result.stdout)
        row = output['ranked_surface'][-1]
        self.assertEqual(row['url'], 'https://[REDACTED]@example.test/path?TOKEN=[REDACTED]&search=ok&api_key=[REDACTED]')
        self.assertEqual(row['rationale'], 'Bearer [REDACTED] password=[REDACTED] key=[REDACTED] safe=yes')
        self.assertEqual(row['bug_classes'], ['authorization=[REDACTED]'])
        self.assertIn('cannot guarantee', output['notice'].lower())
        for secret in ('alice', 'abc123', 'hunter2', 'secret-value', 'private', 'xyz'):
            self.assertNotIn(secret, result.stdout)

    def test_encoded_credential_keys_in_all_displayed_text(self):
        data = manifest()
        value = 'https://example.test/?%74oken=hidden&view=ok#%61pi_key=private&tab=overview'
        expected = 'https://example.test/?%74oken=[REDACTED]&view=ok#%61pi_key=[REDACTED]&tab=overview'
        data['target'] = value
        data['ranked_surface'][0].update(host=value, url=value, rationale=value, bug_classes=[value])
        result = self.invoke(json.dumps(data))
        self.assertEqual((result.returncode, result.stderr), (0, ''))
        output = json.loads(result.stdout)
        row = output['ranked_surface'][-1]
        self.assertEqual(output['target'], expected)
        for field in ('host', 'url', 'rationale'):
            self.assertEqual(row[field], expected)
        self.assertEqual(row['bug_classes'], [expected])
        self.assertNotIn('hidden', result.stdout)
        self.assertNotIn('private', result.stdout)
        self.assertIn('cannot guarantee', output['notice'].lower())

    def test_empty_surface(self):
        data = manifest()
        data['ranked_surface'] = []
        result = self.invoke(json.dumps(data))
        self.assertEqual((result.returncode, result.stderr), (0, ''))
        self.assertEqual(json.loads(result.stdout)['ranked_surface'], [])

    def test_invalid_input_is_rejected_without_partial_output(self):
        invalid = ['{', '{"schema_version":"1.0","schema_version":"1.0"}']
        for mutate in (
            lambda d: d.update(schema_version='2.0'),
            lambda d: d.update(target=None),
            lambda d: d.update(counts={'live': 1}),
            lambda d: d.update(counts={'subdomains': True, 'resolved': 2, 'live': 2}),
            lambda d: d.update(ranked_surface={}),
            lambda d: d['ranked_surface'].append({'priority': 'P3', 'host': 'later'}),
            lambda d: d['ranked_surface'].append(None),
            lambda d: d['ranked_surface'].append({'priority': 'P1', 'host': 5}),
            lambda d: d['ranked_surface'].append({'priority': 'P1', 'host': 'later', 'bug_classes': 'idor'}),
        ):
            data = manifest()
            mutate(data)
            invalid.append(json.dumps(data))
        for content in invalid:
            with self.subTest(content=content):
                result = self.invoke(content)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, '')
                self.assertTrue(result.stderr)
                self.assertNotIn('PRIVATE_SECRET_VALUE', result.stderr)


if __name__ == '__main__':
    unittest.main()
