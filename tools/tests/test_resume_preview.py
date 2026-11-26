import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'resume_preview.py'


class ResumePreviewTests(unittest.TestCase):
    def run_state(self, text):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'state.json'
            path.write_text(text, encoding='utf-8')
            result = subprocess.run([sys.executable, '-B', str(SCRIPT), str(path)], capture_output=True, text=True)
            self.assertEqual(path.read_text(encoding='utf-8'), text)
            return result

    def test_pending_order_and_redaction(self):
        data = {'phase': 'hunt', 'tested': ['https://example.test/a|id|xss'], 'surface': [
            {'url': 'https://example.test/a', 'param': 'id', 'vuln_class': 'xss', 'priority': 7},
            {'url': 'https://example.test/b?token=privatevalue', 'param': 'q', 'vuln_class': 'sqli', 'priority': 1},
            {'url': 'https://example.test/c', 'priority': 9}]}
        result = self.run_state(json.dumps(data))
        self.assertEqual((result.returncode, result.stderr), (0, ''))
        output = json.loads(result.stdout)
        self.assertEqual((output['recorded_tested'], output['remaining_count']), (1, 2))
        self.assertEqual([item['priority'] for item in output['remaining']], [9, 1])
        self.assertNotIn('privatevalue', result.stdout)
        self.assertIn('not authorization', output['notice'])

    def test_invalid_state_has_no_partial_output(self):
        for text in ('{}', '{"surface":[],"surface":[],"tested":[],"phase":"x"}',
                     json.dumps({'phase': 'x', 'tested': [], 'surface': [{'url': 'a', 'priority': 'bad'}]}),
                     json.dumps({'phase': 'x', 'tested': ['malformed'], 'surface': []}),
                     json.dumps({'phase': 'x', 'tested': ['a||', 'a||'], 'surface': []})):
            with self.subTest(text=text):
                result = self.run_state(text)
                self.assertEqual((result.returncode, result.stdout, result.stderr),
                                 (1, '', 'Invalid or unreadable engagement state.\n'))

    def test_empty_worklist(self):
        result = self.run_state(json.dumps({'phase': 'init', 'tested': [], 'surface': []}))
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout)['remaining'], [])


if __name__ == '__main__':
    unittest.main()
