"""Offline public-CLI tests for malformed exclusion rules."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


class ScopePolicyIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory(prefix="hunter-scope-")
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name) / "repo"
        self.scripts = self.root / "tools/scripts"
        self.scripts.mkdir(parents=True)
        source = Path(__file__).resolve().parents[1] / "scripts/scope-guard.py"
        shutil.copy2(source, self.scripts / source.name)
        self.scope = self.root / "programs/example.test/scope.json"
        self.scope.parent.mkdir(parents=True)

    def run_guard(self, config, host="admin.example.test", action="scan"):
        self.scope.write_text(json.dumps(config), encoding="utf-8")
        before = hashlib.sha256(self.scope.read_bytes()).digest()
        result = subprocess.run(
            [sys.executable, str(self.scripts / "scope-guard.py"), "example.test",
             "--host", host, "--action", action],
            capture_output=True, text=True, cwd=self.root, timeout=10,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        )
        self.assertEqual(hashlib.sha256(self.scope.read_bytes()).digest(), before)
        self.assertEqual(result.stderr, "")
        return result, json.loads(result.stdout)

    def config(self, exclusion):
        return {"inScope": [{"type": "host", "pattern": "*.example.test", "actions": ["scan"]}],
                "outOfScope": [exclusion]}

    def test_invalid_exclusion_fields_deny_the_entire_policy(self):
        for exclusion in (
            {"type": "host", "pattern": "admin.example.test", "actions": "scan"},
            {"type": "host", "pattern": "admin.example.test", "actions": ["scna"]},
            {"type": "hosts", "pattern": "admin.example.test"},
            {"type": "host", "pattern": ""},
            "admin.example.test",
        ):
            with self.subTest(exclusion=exclusion):
                result, body = self.run_guard(self.config(exclusion))
                self.assertEqual(result.returncode, 1)
                self.assertFalse(body["allowed"])
                self.assertIn("invalid outOfScope", body["reason"])

    def test_valid_scoped_and_unscoped_exclusion_behavior_is_preserved(self):
        config = self.config({"type": "host", "pattern": "admin.example.test", "actions": ["scan"]})
        denied, denial = self.run_guard(config)
        self.assertEqual(denied.returncode, 1)
        self.assertEqual(denial["reason"], "matched out-of-scope rule")
        allowed, permit = self.run_guard(config, host="api.example.test")
        self.assertEqual(allowed.returncode, 0)
        self.assertTrue(permit["allowed"])
        config["outOfScope"][0].pop("actions")
        denied, denial = self.run_guard(config)
        self.assertEqual(denied.returncode, 1)
        self.assertEqual(denial["reason"], "matched out-of-scope rule")

    def test_malformed_exclusions_have_controlled_exact_errors(self):
        cases = [
            (None, "invalid outOfScope: must be an array"),
            ([None], "invalid outOfScope rule 0: must be an object"),
            ([{"type": [], "pattern": "x"}], "invalid outOfScope rule 0: unsupported type"),
            ([{"type": {}, "pattern": "x"}], "invalid outOfScope rule 0: unsupported type"),
            ([{"pattern": {}}], "invalid outOfScope rule 0: pattern must be a nonempty string"),
            ([{"pattern": "x", "actions": ["scan", None]}],
             "invalid outOfScope rule 0: actions must be an array of supported actions"),
            ([{"pattern": "x", "actions": ["scan", "scna"]}],
             "invalid outOfScope rule 0: actions must be an array of supported actions"),
        ]
        for exclusions, reason in cases:
            with self.subTest(exclusions=exclusions):
                config = self.config({"pattern": "unused"})
                config["outOfScope"] = exclusions
                result, body = self.run_guard(config)
                self.assertEqual(result.returncode, 1)
                self.assertFalse(body["allowed"])
                self.assertEqual(body["reason"], reason)


if __name__ == "__main__":
    unittest.main()
