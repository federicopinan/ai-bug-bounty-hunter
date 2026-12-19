import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "bugcrowd-scope-proposal.py"


class ProposalTests(unittest.TestCase):
    def run_proposal(self, value):
        return self.run_proposal_content(json.dumps(value))

    def run_proposal_content(self, content):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "scope-input.json"
            path.write_text(content, encoding="utf-8")
            return subprocess.run([sys.executable, "-B", str(SCRIPT), str(path)],
                                  text=True, capture_output=True)

    def test_preserves_records_metadata_and_sides_for_manual_review(self):
        program = {"name": "Acme", "policy": {"note": "ask first"}, "targets": {
            "extra": {"note": "metadata"},
            "in_scope": [{"type": "website", "target": "https://www.example.com/", "uri": "", "name": "Website", "ipAddress": ""},
                         {"type": "api", "target": "api.example.com (REST)", "uri": "https://other.example.com/"},
                         {"type": "android", "uri": "com.example.app"}],
            "out_of_scope": [{"type": "other", "target": "Any third-party service"}]}}
        result = self.run_proposal(program)
        self.assertEqual(result.returncode, 0, result.stderr)
        output = json.loads(result.stdout)
        self.assertEqual(output["program"], program)
        self.assertEqual(output["records"], [
            {"source_side": side, "classification": "manual_review", "record": record}
            for side in ("in_scope", "out_of_scope") for record in program["targets"][side]])

    def test_rejects_malformed_input_without_partial_output(self):
        valid = {"type": "website", "target": "example.com"}
        for bad in (None, [], {}, {"targets": {}},
                    {"targets": {"in_scope": [valid], "out_of_scope": {}}},
                    *({"targets": {"in_scope": [valid, record], "out_of_scope": []}}
                      for record in (None, {}, {"type": "", "target": "x"},
                                     {"type": "website", "target": "", "uri": ""},
                                     {"type": "website", "target": 1, "uri": "x"}))):
            with self.subTest(bad=bad):
                result = self.run_proposal(bad)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")
                self.assertTrue(result.stderr)

    def test_rejects_duplicate_keys_without_changing_input(self):
        cases = (
            ('{"targets":{"in_scope":[],"out_of_scope":[{"type":"other","target":"excluded"}],"out_of_scope":[]}}', 'out_of_scope'),
            ('{"targets":{"in_scope":[{"type":"website","target":"first","target":"second"}],"out_of_scope":[]}}', 'target'),
        )
        for content, key in cases:
            with self.subTest(key=key):
                data = content.encode()
                with tempfile.TemporaryDirectory() as directory:
                    path = Path(directory) / "scope-input.json"
                    path.write_bytes(data)
                    result = subprocess.run([sys.executable, "-B", str(SCRIPT), str(path)],
                                            text=True, capture_output=True)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(result.stdout, "")
                    self.assertEqual(result.stderr, f"error: duplicate JSON key: {key}\n")
                    self.assertEqual(path.read_bytes(), data)

    def test_invalid_json_and_no_writes(self):
        before = set(SCRIPT.parent.iterdir())
        cwd_before = set(Path.cwd().iterdir())
        valid = self.run_proposal({"targets": {"in_scope": [], "out_of_scope": []}})
        self.assertEqual(valid.returncode, 0, valid.stderr)
        result = self.run_proposal_content("{")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertEqual(before, set(SCRIPT.parent.iterdir()))
        self.assertEqual(cwd_before, set(Path.cwd().iterdir()))


if __name__ == "__main__":
    unittest.main()
