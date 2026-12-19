import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class ReportTriageTests(unittest.TestCase):
    def test_opt_in_and_rejected_input_preserves_report(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            shutil.copytree(Path(__file__).resolve().parents[1] / 'scripts', root / 'tools/scripts')
            vault = root / 'programs/example.test/vulns/poc/demo'
            vault.mkdir(parents=True)
            (vault / 'metadata.json').write_text('{}')
            finding = root / 'finding.md'
            finding.write_text('Impact: high\nOut of scope\nprivatevalue')
            cmd = [sys.executable, '-B', str(root / 'tools/scripts/build-report.py'), 'example.test', 'demo']
            def run(*args):
                return subprocess.run(cmd + list(args), capture_output=True, text=True,
                                      env={**os.environ, 'PYTHONDONTWRITEBYTECODE': '1'})
            baseline = run('--stdout')
            self.assertEqual((baseline.returncode, baseline.stderr), (0, ''))
            self.assertNotIn('Triage signals', baseline.stdout)
            result = run('--stdout', '--triage-finding', str(finding))
            self.assertEqual((result.returncode, result.stderr), (0, ''))
            self.assertIn('Triage signals', result.stdout)
            self.assertIn('Q3: not detected', result.stdout)
            self.assertNotIn('privatevalue', result.stdout)
            report = root / 'reports/example.test-demo.md'
            report.parent.mkdir()
            report.write_text('preserve me')
            result = run('--triage-finding', '')
            self.assertEqual((result.returncode, result.stdout), (1, ''))
            self.assertEqual(json.loads(result.stderr)['error'], 'Invalid or unreadable triage finding.')
            self.assertEqual(report.read_text(), 'preserve me')


if __name__ == '__main__':
    unittest.main()
