"""Public CLI coverage for the offline manifest-to-skill advisory."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'arsenal_map.py'


def manifest():
    return {'schema_version': '1.0', 'target': 'example.test',
            'counts': {'subdomains': 2, 'live': 2}, 'ranked_surface': [
                {'priority': 'P2', 'host': 'later', 'bug_classes': []},
                {'priority': 'P1', 'host': 'api', 'url': 'https://api.test/?token=hidden',
                 'bug_classes': [' XSS ', 'xss', 'unknown', 'token=private']},
                {'priority': 'P1', 'host': 'missing'},
                {'priority': 'KILL', 'host': 'static', 'bug_classes': ['sqli']}]}


class ArsenalMapTests(unittest.TestCase):
    def invoke(self, content):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'manifest.json'
            source.write_text(content, encoding='utf-8')
            sentinel = root / 'other.txt'
            sentinel.write_text('unchanged', encoding='utf-8')
            before = {p.name: p.read_bytes() for p in root.iterdir()}
            result = subprocess.run([sys.executable, '-B', str(SCRIPT), str(source)],
                                    cwd=root, capture_output=True, text=True, timeout=10)
            self.assertEqual(before, {p.name: p.read_bytes() for p in root.iterdir()})
            return result

    def test_order_duplicates_distinctions_and_redaction(self):
        content = json.dumps(manifest())
        result = self.invoke(content)
        self.assertEqual((result.returncode, result.stderr), (0, ''))
        self.assertEqual(result.stdout, self.invoke(content).stdout)
        output = json.loads(result.stdout)
        self.assertIn('cannot guarantee', output['notice'].lower())
        rows = output['ranked_surface']
        self.assertEqual([row['host'] for row in rows], ['api', 'missing', 'later', 'static'])
        self.assertEqual(rows[0]['url'], 'https://api.test/?token=[REDACTED]')
        maps = rows[0]['class_mappings']
        self.assertEqual([item['input'] for item in maps], ['xss', 'unknown', 'token=[REDACTED]'])
        self.assertIn(maps[0]['status'], ('mapped', 'mapped-but-unavailable'))
        self.assertEqual(maps[1]['status'], 'unmapped')
        self.assertEqual(maps[2]['status'], 'unmapped')
        self.assertIsNone(rows[1]['class_mappings'])
        self.assertEqual(rows[2]['class_mappings'], [])
        self.assertEqual(rows[3]['class_mappings'][0]['status'], 'mapped-but-unavailable')
        self.assertNotIn('hidden', result.stdout)
        self.assertNotIn('private', result.stdout)

    def test_rejects_invalid_input_without_output(self):
        contents = ['{', '{"schema_version":"1.0","schema_version":"1.0"}',
                    json.dumps(manifest()).replace('"subdomains": 2', '"subdomains": NaN')]
        for bad in (None, {'priority': 'P3', 'host': 'late'},
                    {'priority': 'P1', 'host': 'late', 'bug_classes': 'xss'}):
            data = manifest()
            data['ranked_surface'].append(bad)
            contents.append(json.dumps(data))
        for content in contents:
            with self.subTest(content=content):
                result = self.invoke(content)
                self.assertEqual((result.returncode, result.stdout, result.stderr),
                                 (1, '', 'Invalid or unreadable surface manifest.\n'))


if __name__ == '__main__':
    unittest.main()
