"""Offline regression tests for the destination scope guard's public CLI."""

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class IntegrationScopeContractTests(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory(prefix="hunter-scope-contract-")
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name)
        scripts = self.root / "tools" / "scripts"
        scripts.mkdir(parents=True)
        self.guard = scripts / "scope-guard.py"
        shutil.copyfile(Path(__file__).resolve().parents[1] / "scripts" / "scope-guard.py", self.guard)
        self.scope = self.root / "programs" / "example.test" / "scope.json"
        self.scope.parent.mkdir(parents=True)

    def check_decision(self, config, candidate, action, allowed, reason, matched_rule):
        policy = json.dumps(config)
        self.scope.write_text(policy, encoding="utf-8")
        kind, value = candidate
        result = subprocess.run(
            [sys.executable, "-B", str(self.guard), "example.test", kind, value,
             "--action", action, "--json"],
            cwd=self.root, capture_output=True, text=True, timeout=10,
        )
        host = value.lower().rstrip(".") if kind == "--host" else "api.example.test"
        expected = {
            "action": action, "allowed": allowed, "host": host,
            "matchedRule": matched_rule, "reason": reason, "target": "example.test",
            "url": value if kind == "--url" else None,
        }
        self.assertEqual(result.returncode, 0 if allowed else 1)
        self.assertEqual(result.stdout, json.dumps(expected, indent=2, sort_keys=True) + "\n")
        self.assertEqual(result.stderr, "")
        self.assertEqual(self.scope.read_text(encoding="utf-8"), policy)

    def test_exact_host_wildcards_and_action_fallback(self):
        exact = {"type": "host", "pattern": "example.test", "actions": ["recon"]}
        wildcard = {"type": "host", "pattern": "*.example.test"}
        config = {"defaultActions": ["scan"], "inScope": [exact, wildcard]}
        cases = [
            ("EXAMPLE.TEST.", "recon", True, "matched in-scope rule", {**exact, "index": 0}),
            ("example.test", "scan", False, "no matching in-scope rule for host/url/action", None),
            ("API.EXAMPLE.TEST", "scan", True, "matched in-scope rule", {**wildcard, "index": 1}),
            ("deep.api.example.test", "scan", True, "matched in-scope rule", {**wildcard, "index": 1}),
            ("other.test", "scan", False, "no matching in-scope rule for host/url/action", None),
            ("api.example.test", "exploit", False, "no matching in-scope rule for host/url/action", None),
        ]
        for host, action, allowed, reason, rule in cases:
            with self.subTest(host=host, action=action):
                self.check_decision(config, ("--host", host), action, allowed, reason, rule)

    def test_exclusions_paths_and_action_specific_rules(self):
        inclusion = {"type": "host", "pattern": "*.example.test", "actions": ["scan", "recon"]}
        exclusion = {"type": "path", "pattern": "/private/*", "actions": ["scan"]}
        config = {"inScope": [inclusion], "outOfScope": [exclusion]}
        cases = [
            ("https://api.example.test/private/item", "scan", False, "matched out-of-scope rule", {**exclusion, "index": 0}),
            ("https://api.example.test/private/item", "recon", True, "matched in-scope rule", {**inclusion, "index": 0}),
            ("https://api.example.test/public/item", "scan", True, "matched in-scope rule", {**inclusion, "index": 0}),
        ]
        for url, action, allowed, reason, rule in cases:
            with self.subTest(url=url, action=action):
                self.check_decision(config, ("--url", url), action, allowed, reason, rule)
        exclusion.pop("actions")
        self.check_decision(config, ("--url", "https://api.example.test/private/item"), "recon",
                            False, "matched out-of-scope rule", {**exclusion, "index": 0})

    def test_path_and_url_inclusions_and_host_exclusion(self):
        path_rule = {"type": "path", "pattern": "/public/*", "actions": ["scan"]}
        url_rule = {"type": "url", "pattern": "https://api.example.test/special/*", "actions": ["recon"]}
        host_exclusion = {"type": "host", "pattern": "blocked.example.test"}
        config = {"inScope": [path_rule, url_rule], "outOfScope": [host_exclusion]}
        self.check_decision(config, ("--url", "https://api.example.test/public/item"), "scan",
                            True, "matched in-scope rule", {**path_rule, "index": 0})
        self.check_decision(config, ("--url", "https://api.example.test/special/item"), "recon",
                            True, "matched in-scope rule", {**url_rule, "index": 1})
        self.check_decision(config, ("--host", "blocked.example.test"), "scan",
                            False, "matched out-of-scope rule", {**host_exclusion, "index": 0})
        self.check_decision(config, ("--host", "api.example.test"), "scan",
                            False, "no matching in-scope rule for host/url/action", None)


if __name__ == "__main__":
    unittest.main()
