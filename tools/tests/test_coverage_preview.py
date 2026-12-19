import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'coverage_preview.py'


class CoveragePreviewTests(unittest.TestCase):
    def run_state(self, text):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'state.json'
            path.write_text(text, encoding='utf-8')
            result = subprocess.run([sys.executable, '-B', str(SCRIPT), str(path)], capture_output=True, text=True)
            self.assertEqual(path.read_text(encoding='utf-8'), text)
            return result

    def test_verdicts_and_ambiguous_legacy(self):
        surface = [{'url': 'https://a.test/' + str(i), 'vuln_class': 'xss', 'param': str(i)} for i in range(6)]
        records = {f'https://a.test/{i}|{i}|xss': {'verdict': verdict} for i, verdict in enumerate(
            ('clean', 'finding', 'not_applicable', 'out_of_scope', 'blocked'))}
        data = {'surface': surface, 'coverage_by_item': records, 'coverage': {'a.test|xss': {'verdict': 'clean'}}}
        result = self.run_state(json.dumps(data))
        self.assertEqual((result.returncode, result.stderr), (0, ''))
        output = json.loads(result.stdout)
        self.assertEqual((output['blocked'], output['unassessed']), (1, 1))
        self.assertNotIn('https://', result.stdout)

    def test_unique_legacy_and_empty(self):
        data = {'surface': [{'url': 'https://a.test/', 'vuln_class': 'xss'}],
                'coverage': {'a.test|xss': {'verdict': 'clean'}}}
        for state in (data, {'surface': []}):
            result = self.run_state(json.dumps(state))
            self.assertEqual(result.returncode, 0)
            self.assertEqual(json.loads(result.stdout)['unassessed'], 0)
            self.assertIn('not proof', json.loads(result.stdout)['notice'])

    def test_invalid_state_is_rejected(self):
        for text in ('{}', '{"surface":[],"surface":[]}',
                     json.dumps({'surface': [{'url': 'a', 'vuln_class': 'x'}],
                                 'coverage_by_item': {'a||x': {'verdict': 'unknown'}}})):
            with self.subTest(text=text):
                result = self.run_state(text)
                self.assertEqual((result.returncode, result.stdout, result.stderr),
                                 (1, '', 'Invalid or unreadable coverage state.\n'))


if __name__ == '__main__':
    unittest.main()
