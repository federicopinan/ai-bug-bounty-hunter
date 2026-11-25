import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "triage_signals.py"


def run(content):
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / 'finding.md'
        path.write_bytes(content)
        result = subprocess.run([sys.executable, str(SCRIPT), str(path)], capture_output=True)
        assert path.read_bytes() == content
        return result


class TriageSignalsTests(unittest.TestCase):
    def check(self, content):
        result = run(content.encode())
        self.assertEqual(result.returncode, 0, result.stderr)
        return {item['id']: item for item in json.loads(result.stdout)['questions']}

    def test_source_example_and_unchanged_input(self):
        content = b'# Test Finding\n- Target: http://example.com (in scope)\n- Severity: high\n- Attacker: low-priv session\n- Not duplicate: novel report\n- Proof: GET /api/v1/data HTTP/1.1\n- Evidence: leaked credential\n'
        path = Path(__file__)
        before = path.read_bytes()
        result = run(content)
        self.assertEqual(result.returncode, 0, result.stderr)
        questions = json.loads(result.stdout)['questions']
        self.assertEqual([q['id'] for q in questions], [f'Q{i}' for i in range(1, 8)])
        self.assertTrue(all(q['detected'] for q in questions[:6]))
        self.assertFalse(questions[6]['detected'])
        local = subprocess.run([sys.executable, str(SCRIPT), str(path)], capture_output=True)
        self.assertEqual(local.returncode, 0, local.stderr)
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(result.stdout, run(content).stdout)

    def test_markdown_requests_and_prose(self):
        for proof in ('`GET /api/v1/x`', '**GET** /api/v1/x', 'GET `/api/v1/x`', 'get /api/v1/data?user=7', 'curl http://example.com', 'POST /x'):
            with self.subTest(proof=proof):
                self.assertTrue(self.check(proof)['Q1']['detected'])
        self.assertFalse(self.check('target application input validation')['Q1']['detected'])

    def test_scope_negations_and_unrelated_uncertainty(self):
        for text in ('Scope: not verified, possibly out of scope', '- Asset: staging (out-of-scope)', 'this asset is excluded from scope'):
            with self.subTest(text=text):
                q = self.check(text)['Q3']
                self.assertTrue(q['scope_negated'])
                self.assertFalse(q['detected'])
        self.assertTrue(self.check('- Target: example (in scope)\n- Impact: unclear scope of data exposure\n- Not duplicate: previously unknown')['Q3']['detected'])

    def test_never_submit_signal_is_only_a_keyword(self):
        for term in ('clickjacking', 'click-jacking', 'missing security headers'):
            q = self.check('Not a finding of ' + term)['Q7']
            self.assertTrue(q['detected'])
        output = json.loads(run(b'No leaked credential; no impact: high.').stdout)
        self.assertIn('heuristic', output['notice'].lower())
        self.assertTrue(output['questions'][1]['detected'])
        self.assertTrue(output['questions'][5]['detected'])

    def test_missing_and_malformed_input_no_partial_stdout(self):
        result = subprocess.run([sys.executable, str(SCRIPT), '/definitely/missing/finding.md'], capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b'')
        result = run(b'\xff')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b'')


if __name__ == '__main__':
    unittest.main()
