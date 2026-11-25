"""Public CLI checks for the offline endpoints manifest generator."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'
GENERATOR = SCRIPTS / 'generate_surface_manifest.py'
VIEWER = SCRIPTS / 'surface_manifest.py'


def generate(content, target='example.test'):
    return subprocess.run([sys.executable, '-B', str(GENERATOR), target, '/dev/stdin'],
                          input=content, capture_output=True, text=True, timeout=10)


class GenerateSurfaceManifestTests(unittest.TestCase):
    def test_empty(self):
        result = generate('')
        self.assertEqual((result.returncode, result.stderr), (0, ''))
        data = json.loads(result.stdout)
        self.assertEqual(data['counts'], {'subdomains': 0, 'live': 0})
        self.assertEqual(data['ranked_surface'], [])
        self.assertIn('not complete', data['description'].lower())
        self.assertIn('not', data['description'].lower())

    def test_deterministic_grouping_and_ranking(self):
        content = ('200 https://www.example.test/a\n'
                   '403 https://api.example.test/first?token=secret\n'
                   '201 https://API.example.test/second\n'
                   '302 https://cdn.example.test/\n')
        first = generate(content)
        self.assertEqual((first.returncode, first.stderr), (0, ''))
        self.assertEqual(first.stdout, generate(content).stdout)
        data = json.loads(first.stdout)
        self.assertEqual(data['counts'], {'subdomains': 3, 'live': 3})
        rows = data['ranked_surface']
        self.assertEqual([(r['host'], r['priority']) for r in rows],
                         [('api.example.test', 'P1'), ('www.example.test', 'P2'),
                          ('cdn.example.test', 'KILL')])
        self.assertEqual(rows[0]['url'], 'https://api.example.test/first?token=secret')
        self.assertNotIn('secrets', data)
        self.assertNotIn('identity_fabric', data)

    def test_invalid_later_line_has_no_partial_output(self):
        for later in ('broken', '200 not-a-url', '999 https://example.test/',
                      '200 https://example.test/ extra', '200 https://example.test:bad/'):
            with self.subTest(later=later):
                result = generate('200 https://example.test/\n' + later + '\n')
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, '')
                self.assertTrue(result.stderr)

    def test_viewer_interoperability_and_redaction(self):
        generated = generate('200 https://alice:password@api.example.test/?token=secret\n')
        self.assertEqual(generated.returncode, 0)
        viewed = subprocess.run([sys.executable, '-B', str(VIEWER), '/dev/stdin'],
                                input=generated.stdout, capture_output=True, text=True, timeout=10)
        self.assertEqual((viewed.returncode, viewed.stderr), (0, ''))
        data = json.loads(viewed.stdout)
        self.assertEqual(data['counts'], {'subdomains': 1, 'live': 1})
        self.assertIn('[REDACTED]', data['ranked_surface'][0]['url'])
        self.assertNotIn('secret', data['ranked_surface'][0]['url'])
        self.assertNotIn('alice', viewed.stdout)


if __name__ == '__main__':
    unittest.main()
