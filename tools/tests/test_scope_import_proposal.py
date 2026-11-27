"""Public CLI checks for the offline HackerOne proposal."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'scope-import-proposal.py'
WARNING = 'Proposal only; not executable permission or a scope policy.'


class ScopeImportProposalTests(unittest.TestCase):
    def invoke(self, content):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'source.json'
            policy = root / 'scope.json'
            source.write_text(content, encoding='utf-8')
            policy.write_text('unchanged', encoding='utf-8')
            before = {p.name: p.read_bytes() for p in root.iterdir()}
            result = subprocess.run([sys.executable, '-B', str(SCRIPT), str(source)], cwd=root,
                                    capture_output=True, text=True, timeout=10)
            self.assertEqual({p.name: p.read_bytes() for p in root.iterdir()}, before)
            return result

    def test_records_are_preserved_and_classified(self):
        records = [
            {'asset_identifier': 'App.Example.com', 'asset_type': 'URL', 'eligible_for_submission': True},
            {'asset_identifier': '*.example.com', 'asset_type': 'WILDCARD', 'eligible_for_submission': False},
            {'asset_identifier': 'https://example.com/path', 'asset_type': 'URL', 'eligible_for_submission': True},
            {'asset_identifier': 'app.id', 'asset_type': 'APPLE_STORE_APP_ID', 'eligible_for_submission': True},
            {'asset_identifier': 'unknown.example.com', 'asset_type': 'URL'},
        ]
        result = self.invoke(json.dumps({'in_scope': records, 'out_of_scope': []}))
        expected = {'notice': WARNING, 'items': [
            {'classification': 'manual review', 'source': 'in_scope', 'record': records[0]},
            {'classification': 'manual review', 'source': 'in_scope', 'record': records[1]},
            {'classification': 'manual review', 'source': 'in_scope', 'record': records[2]},
            {'classification': 'manual review', 'source': 'in_scope', 'record': records[3]},
            {'classification': 'manual review', 'source': 'in_scope', 'record': records[4]},
        ]}
        self.assertEqual((result.returncode, result.stdout, result.stderr),
                         (0, json.dumps(expected, indent=2, sort_keys=True) + '\n', ''))

    def test_inclusion_requires_unambiguous_scope(self):
        inclusion = {'asset_identifier': 'app.example.com', 'asset_type': 'URL', 'eligible_for_submission': True}
        exclusion = {'asset_identifier': 'app.example.com', 'asset_type': 'URL'}
        for out_of_scope, classification in [([], 'eligible inclusion'), ([exclusion], 'manual review')]:
            with self.subTest(out_of_scope=out_of_scope):
                result = self.invoke(json.dumps({'in_scope': [inclusion], 'out_of_scope': out_of_scope}))
                expected = {'notice': WARNING, 'items': [
                    {'classification': classification, 'source': 'in_scope', 'record': inclusion},
                    *[{'classification': 'exclusion', 'source': 'out_of_scope', 'record': record}
                      for record in out_of_scope],
                ]}
                self.assertEqual((result.returncode, result.stdout, result.stderr),
                                 (0, json.dumps(expected, indent=2, sort_keys=True) + '\n', ''))

    def test_out_of_scope_and_conflicting_eligibility(self):
        records = [{'asset_identifier': 'blocked.example.com', 'asset_type': 'URL'},
                   {'asset_identifier': 'conflict.example.com', 'asset_type': 'URL', 'eligible_for_submission': True}]
        result = self.invoke(json.dumps({'in_scope': [], 'out_of_scope': records}))
        expected = {'notice': WARNING, 'items': [
            {'classification': 'exclusion', 'source': 'out_of_scope', 'record': records[0]},
            {'classification': 'manual review', 'source': 'out_of_scope', 'record': records[1]},
        ]}
        self.assertEqual((result.returncode, result.stdout, result.stderr),
                         (0, json.dumps(expected, indent=2, sort_keys=True) + '\n', ''))

    def test_nested_scope_preserves_program_metadata_and_exclusions(self):
        inclusion = {'asset_identifier': 'app.example.com', 'asset_type': 'URL',
                     'eligible_for_submission': True, 'note': 'original'}
        exclusion = {'asset_identifier': 'blocked.example.com', 'asset_type': 'URL'}
        metadata = {'handle': 'acme', 'policy': 'No automated scanning', 'restrictions': ['no testing on Fridays']}
        for exclusions, classification in [([], 'eligible inclusion'), ([exclusion], 'manual review')]:
            with self.subTest(exclusions=exclusions):
                source = {**metadata, 'targets': {'in_scope': [inclusion], 'out_of_scope': exclusions,
                                                  'restriction': 'no production tests'}}
                result = self.invoke(json.dumps(source))
                expected = {'notice': WARNING, 'metadata': {**metadata, 'targets': {'restriction': 'no production tests'}}, 'items': [
                    {'classification': classification, 'source': 'in_scope', 'record': inclusion},
                    *[{'classification': 'exclusion', 'source': 'out_of_scope', 'record': record}
                      for record in exclusions],
                ]}
                self.assertEqual((result.returncode, result.stdout, result.stderr),
                                 (0, json.dumps(expected, indent=2, sort_keys=True) + '\n', ''))

    def test_legacy_scope_preserves_program_metadata(self):
        source = {'in_scope': [], 'out_of_scope': [], 'handle': 'acme', 'policy': 'No scanning'}
        result = self.invoke(json.dumps(source))
        expected = {'notice': WARNING, 'items': [], 'metadata': {'handle': 'acme', 'policy': 'No scanning'}}
        self.assertEqual((result.returncode, result.stdout, result.stderr),
                         (0, json.dumps(expected, indent=2, sort_keys=True) + '\n', ''))

    def test_malformed_or_conflicting_nested_scope_is_rejected(self):
        cases = [
            ({'targets': []}, 'expected targets object with in_scope and out_of_scope arrays'),
            ({'targets': {'in_scope': [], 'out_of_scope': {}}}, 'expected targets object with in_scope and out_of_scope arrays'),
            ({'in_scope': [], 'out_of_scope': [], 'targets': {'in_scope': [], 'out_of_scope': []}},
             'top-level and nested scope cannot be combined'),
            ({'in_scope': [], 'targets': {'in_scope': [], 'out_of_scope': []}},
             'top-level and nested scope cannot be combined'),
            ({'targets': {'in_scope': [None], 'out_of_scope': []}}, 'in_scope[0]: expected an object'),
        ]
        for source, error in cases:
            with self.subTest(source=source):
                result = self.invoke(json.dumps(source))
                self.assertEqual((result.returncode, result.stdout, result.stderr), (2, '', f'error: {error}\n'))

    def test_malformed_input_is_rejected(self):
        cases = [('{', 'invalid JSON'), ('{"in_scope": [], "in_scope": [], "out_of_scope": []}', 'invalid JSON'),
                 ('[]', 'expected an object with in_scope and out_of_scope arrays'),
                 ('{}', 'expected an object with in_scope and out_of_scope arrays'),
                 ('{"in_scope": [null], "out_of_scope": []}', 'in_scope[0]: expected an object'),
                 ('{"in_scope": [{"asset_identifier": "", "asset_type": "URL"}], "out_of_scope": []}', 'in_scope[0]: asset_identifier must be a nonempty string'),
                 ('{"in_scope": [{"asset_identifier": "x"}], "out_of_scope": []}', 'in_scope[0]: asset_type must be a nonempty string'),
                 ('{"in_scope": [{"asset_identifier": "x", "asset_type": "URL", "eligible_for_submission": "false"}], "out_of_scope": []}', 'in_scope[0]: eligible_for_submission must be boolean or null')]
        for content, error in cases:
            with self.subTest(content=content):
                result = self.invoke(content)
                self.assertEqual((result.returncode, result.stdout, result.stderr), (2, '', f'error: {error}\n'))


if __name__ == '__main__':
    unittest.main()
