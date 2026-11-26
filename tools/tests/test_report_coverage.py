import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class ReportCoverageTests(unittest.TestCase):
    def test_optional_coverage_and_invalid_preserves_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            shutil.copytree(Path(__file__).resolve().parents[1] / 'scripts', root / 'tools/scripts')
            vault = root / 'programs/example.test/vulns/poc/demo'
            vault.mkdir(parents=True)
            (vault / 'metadata.json').write_text('{}')
            state = root / 'state.json'
            state.write_text(json.dumps({'surface': [{'url': 'https://a.test/', 'vuln_class': 'xss'}]}))
            cmd = [sys.executable, '-B', str(root / 'tools/scripts/build-report.py'), 'example.test', 'demo']
            def run(*args):
                return subprocess.run(cmd + list(args), capture_output=True, text=True,
                                      env={**os.environ, 'PYTHONDONTWRITEBYTECODE': '1'})
            original = run('--stdout')
            self.assertEqual((original.returncode, original.stderr), (0, ''))
            self.assertNotIn('Engagement coverage', original.stdout)
            result = run('--stdout', '--coverage-state', str(state))
            self.assertEqual((result.returncode, result.stderr), (0, ''))
            self.assertIn('Engagement coverage', result.stdout)
            self.assertIn('Unassessed classified items: 1', result.stdout)
            self.assertNotIn('https://a.test/', result.stdout)
            report = root / 'reports/example.test-demo.md'
            report.parent.mkdir()
            report.write_text('preserve me')
            state.write_text('{}')
            result = run('--coverage-state', str(state))
            self.assertEqual((result.returncode, result.stdout), (1, ''))
            self.assertEqual(json.loads(result.stderr)['error'], 'Invalid or unreadable coverage state.')
            self.assertEqual(report.read_text(), 'preserve me')
            result = run('--coverage-state', '')
            self.assertEqual((result.returncode, result.stdout), (1, ''))
            self.assertEqual(json.loads(result.stderr)['error'], 'Invalid or unreadable coverage state.')
            self.assertEqual(report.read_text(), 'preserve me')


if __name__ == '__main__':
    unittest.main()
