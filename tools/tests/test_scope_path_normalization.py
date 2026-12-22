"""TDD tests for URL path canonicalization in scope-guard (PLAN.md contract)."""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "scope-guard.py"

BYPASS_CONFIG = {
    "inScope": [{"type": "host", "pattern": "*.example.test", "actions": ["scan"]}],
    "outOfScope": [
        {"type": "path", "pattern": "/admin", "actions": ["scan"]},
        {"type": "path", "pattern": "/admin/*", "actions": ["scan"]},
    ],
}

BYPASS_CONFIG_ADMIN_ONLY = {
    "inScope": [{"type": "host", "pattern": "*.example.test", "actions": ["scan"]}],
    "outOfScope": [{"type": "path", "pattern": "/admin", "actions": ["scan"]}],
}

IN_SCOPE_GLOB_CONFIG = {
    "inScope": [{"type": "path", "pattern": "/public/*", "actions": ["scan"]}],
    "outOfScope": [{"type": "path", "pattern": "/public/secret", "actions": ["scan"]}],
}

ACTION_ISOLATION_CONFIG = {
    "inScope": [{"type": "host", "pattern": "*.example.test", "actions": ["scan", "recon"]}],
    "outOfScope": [{"type": "path", "pattern": "/admin", "actions": ["scan"]}],
}

IN_SCOPE_EXACT_ADMIN_CONFIG = {
    "inScope": [{"type": "path", "pattern": "/admin", "actions": ["scan"]}],
    "outOfScope": [],
}


def load_module():
    spec = importlib.util.spec_from_file_location("scope_guard", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _nested_percent_encoding(text: str, rounds: int) -> str:
    encoded = text
    for _ in range(rounds):
        encoded = "".join(f"%{ord(char):02x}" for char in encoded)
    return encoded


class CanonicalizerUnitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_module()

    def test_canonicalize_url_path_table(self):
        cases = [
            ("/ADMIN", "/admin"),
            ("//admin", "/admin"),
            ("/%61dmin", "/admin"),
            ("/%2561dmin", "/admin"),
            ("/foo/../admin", "/admin"),
            ("/./admin", "/admin"),
            ("/\\admin", "/admin"),
            ("/%2fadmin", "/admin"),
            ("/%5cadmin", "/admin"),
            ("/foo/%2e%2e/admin", "/admin"),
            ("/admin/", "/admin/"),
            ("/admin", "/admin"),
            ("", "/"),
            ("/public/item", "/public/item"),
        ]
        for raw, expected in cases:
            with self.subTest(raw=raw):
                self.assertEqual(self.mod.canonicalize_url_path(raw), expected)

    def test_canonicalize_url_path_rejects_malformed_percent(self):
        for raw in ("%", "%2", "%GG", "%2G"):
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    self.mod.canonicalize_url_path(raw)

    def test_canonicalize_url_path_rejects_invalid_utf8(self):
        for raw in ("%c0%af", "%ff"):
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    self.mod.canonicalize_url_path(raw)

    def test_canonicalize_url_path_rejects_nul_and_controls(self):
        for raw in ("%00", "%0a", "%0d", "/admin\x00", "\x0a/admin"):
            with self.subTest(raw=repr(raw)):
                with self.assertRaises(ValueError):
                    self.mod.canonicalize_url_path(raw)

    def test_canonicalize_url_path_rejects_over_decode_limit(self):
        # Six nested percent-encodings of 'a' exceed MAX_PERCENT_DECODE_ROUNDS (5).
        over_encoded_a = _nested_percent_encoding("a", 6)
        with self.assertRaises(ValueError):
            self.mod.canonicalize_url_path(f"/{over_encoded_a}dmin")

    def test_canonicalize_path_pattern_preserves_globs(self):
        cases = [
            ("/Admin/*", "/admin/*"),
            ("/admin/?", "/admin/?"),
            ("/admin/[xy]", "/admin/[xy]"),
        ]
        for raw, expected in cases:
            with self.subTest(raw=raw):
                self.assertEqual(self.mod.canonicalize_path_pattern(raw), expected)

    def test_canonicalize_path_pattern_rejects_decoded_glob_injection(self):
        with self.assertRaises(ValueError):
            self.mod.canonicalize_path_pattern("/foo/%2a")
        with self.assertRaises(ValueError):
            self.mod.canonicalize_path_pattern("/public/%2a*")

    def test_canonicalize_url_path_semicolon_matrix_hardening(self):
        self.assertEqual(self.mod.canonicalize_url_path("/admin;foo%2fbar"), "/admin")
        self.assertEqual(self.mod.canonicalize_url_path("/public/a/;/.."), "/public")
        self.assertEqual(self.mod.canonicalize_url_path("/..;%2fadmin"), "/admin")
        self.assertEqual(self.mod.canonicalize_url_path("/admin;%2f../secret"), "/admin")
        self.assertEqual(self.mod.canonicalize_url_path("/admin%3b%2f../public"), "/admin")

    def test_canonicalize_path_pattern_preserves_glob_with_dotdot(self):
        self.assertEqual(
            self.mod.canonicalize_path_pattern("/api/*/../admin"),
            "/api/*/../admin",
        )

    def test_canonicalize_path_pattern_resolves_dots_and_slashes(self):
        self.assertEqual(
            self.mod.canonicalize_path_pattern("/foo/../Admin/*"),
            "/admin/*",
        )

    def test_canonicalize_url_path_strips_semicolon_params(self):
        cases = [
            ("/x/..;/admin", "/admin"),
            ("/..;/admin", "/admin"),
            ("/admin;a/b", "/admin/b"),
            ("/admin;/x", "/admin/x"),
            ("/admin%3bjsessionid=x", "/admin"),
            ("/admin%3BJSESSIONID=x", "/admin"),
            ("/;/admin", "/admin"),
            ("/x/..%3b/admin", "/admin"),
            ("/admin/;x", "/admin/"),
            ("/admin/;foo", "/admin/"),
            ("/public/..;/admin", "/admin"),
            ("/public/x/..;/../admin", "/admin"),
            ("/%2e%2e;%2fadmin", "/admin"),
            ("/foo/%2e%2e;%2fadmin", "/admin"),
            ("/..;%2fadmin", "/admin"),
        ]
        for raw, expected in cases:
            with self.subTest(raw=raw):
                self.assertEqual(self.mod.canonicalize_url_path(raw), expected)

    def test_canonicalize_path_pattern_strips_semicolon_params(self):
        self.assertEqual(self.mod.canonicalize_path_pattern("/admin;foo/*"), "/admin/*")

    def test_ascii_case_folding_does_not_fold_unicode_kelvin_sign(self):
        kelvin_admin = "/\u212a/admin"  # U+212A (K) must not become /k/admin
        self.assertEqual(self.mod.canonicalize_url_path(kelvin_admin), kelvin_admin)
        self.assertEqual(self.mod.canonicalize_url_path("/ADMIN"), "/admin")

    def test_path_pattern_star_only_glob_treats_question_and_brackets_as_literal(self):
        mod = self.mod
        self.assertTrue(mod.path_pattern_matches("/admin/?", "/admin/?", exact_trailing_slash_equivalence=False))
        self.assertFalse(mod.path_pattern_matches("/admin/x", "/admin/?", exact_trailing_slash_equivalence=False))
        self.assertTrue(mod.path_pattern_matches("/admin/[xy]", "/admin/[xy]", exact_trailing_slash_equivalence=False))
        self.assertFalse(mod.path_pattern_matches("/admin/a", "/admin/[xy]", exact_trailing_slash_equivalence=False))
        self.assertTrue(mod.path_pattern_matches("/public/item", "/public/*", exact_trailing_slash_equivalence=False))


class ScopePathNormalizationCliTests(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory(prefix="hunter-scope-path-norm-")
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name)
        scripts = self.root / "tools" / "scripts"
        scripts.mkdir(parents=True)
        self.guard = scripts / "scope-guard.py"
        shutil.copyfile(SCRIPT, self.guard)
        self.scope = self.root / "programs" / "example.test" / "scope.json"
        self.scope.parent.mkdir(parents=True)

    def run_guard(self, config, url=None, host=None, action="scan"):
        self.scope.write_text(json.dumps(config), encoding="utf-8")
        policy = self.scope.read_text(encoding="utf-8")
        cmd = [sys.executable, "-B", str(self.guard), "example.test", "--action", action, "--json"]
        if url:
            cmd.extend(["--url", url])
        elif host:
            cmd.extend(["--host", host])
        else:
            raise ValueError("url or host required")
        result = subprocess.run(
            cmd,
            cwd=self.root,
            capture_output=True,
            text=True,
            timeout=10,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        )
        body = json.loads(result.stdout)
        self.assertEqual(self.scope.read_text(encoding="utf-8"), policy)
        self.assertEqual(result.stderr, "")
        return result, body

    def assert_denied_out_of_scope(self, url, config=BYPASS_CONFIG):
        result, body = self.run_guard(config, url=url)
        self.assertEqual(result.returncode, 1, msg=body)
        self.assertFalse(body["allowed"])
        self.assertEqual(body["reason"], "matched out-of-scope rule")

    def assert_denied_malformed_path(self, url, config=BYPASS_CONFIG):
        result, body = self.run_guard(config, url=url)
        self.assertEqual(result.returncode, 1, msg=body)
        self.assertFalse(body["allowed"])
        self.assertEqual(body["reason"], "malformed url path")

    def test_canonical_admin_still_denied(self):
        self.assert_denied_out_of_scope("https://api.example.test/admin")

    def test_glob_child_still_denied(self):
        self.assert_denied_out_of_scope("https://api.example.test/admin/x")

    def test_case_bypass_denied(self):
        for url in (
            "https://api.example.test/ADMIN",
            "https://api.example.test/Admin",
        ):
            with self.subTest(url=url):
                self.assert_denied_out_of_scope(url)

    def test_double_slash_bypass_denied(self):
        for url in (
            "https://api.example.test//admin",
            "https://api.example.test///admin",
        ):
            with self.subTest(url=url):
                self.assert_denied_out_of_scope(url)

    def test_single_percent_encoding_bypass_denied(self):
        self.assert_denied_out_of_scope("https://api.example.test/%61dmin")

    def test_double_percent_encoding_bypass_denied(self):
        self.assert_denied_out_of_scope("https://api.example.test/%2561dmin")

    def test_triple_percent_encoding_bypass_denied(self):
        self.assert_denied_out_of_scope("https://api.example.test/%252561dmin")

    def test_dot_segment_bypass_denied(self):
        for url in (
            "https://api.example.test/foo/../admin",
            "https://api.example.test/./admin",
            "https://api.example.test/./../admin",
        ):
            with self.subTest(url=url):
                self.assert_denied_out_of_scope(url)

    def test_dotdot_segment_bypass_denied(self):
        self.assert_denied_out_of_scope("https://api.example.test/foo/%2e%2e/admin")

    def test_backslash_bypass_denied(self):
        self.assert_denied_out_of_scope("https://api.example.test/\\admin")

    def test_encoded_slash_bypass_denied(self):
        for url in (
            "https://api.example.test/%2fadmin",
            "https://api.example.test/%2Fadmin",
        ):
            with self.subTest(url=url):
                self.assert_denied_out_of_scope(url)

    def test_encoded_backslash_bypass_denied(self):
        for url in (
            "https://api.example.test/%5cadmin",
            "https://api.example.test/%5Cadmin",
        ):
            with self.subTest(url=url):
                self.assert_denied_out_of_scope(url)

    def test_encoded_dot_segments_bypass_denied(self):
        # Encoded "." segment at the path root resolves to /admin (bypass vector).
        self.assert_denied_out_of_scope("https://api.example.test/%2e/admin")
        # PLAN also lists foo/%2e/admin; that spelling canonicalizes to /foo/admin
        # (allowed under host in-scope) and is covered indirectly via dot-segment tests.

    def test_trailing_slash_denied_by_exact_admin_exclusion(self):
        self.assert_denied_out_of_scope("https://api.example.test/admin/", BYPASS_CONFIG)
        self.assert_denied_out_of_scope(
            "https://api.example.test/admin/",
            BYPASS_CONFIG_ADMIN_ONLY,
        )

    def test_malformed_percent_denied(self):
        for url in (
            "https://api.example.test/%",
            "https://api.example.test/%2",
            "https://api.example.test/%GG",
        ):
            with self.subTest(url=url):
                self.assert_denied_malformed_path(url)

    def test_nul_and_control_bytes_denied(self):
        for url in (
            "https://api.example.test/admin%00",
            "https://api.example.test/%00admin",
            "https://api.example.test/admin%0a",
        ):
            with self.subTest(url=url):
                self.assert_denied_malformed_path(url)

    def test_over_limit_percent_encoding_denied(self):
        # Over-encoded spelling of /admin (six encode rounds per letter).
        letters = "".join(_nested_percent_encoding(char, 6) for char in "admin")
        self.assert_denied_malformed_path(f"https://api.example.test/{letters}")

    def test_public_path_still_allowed(self):
        result, body = self.run_guard(BYPASS_CONFIG, url="https://api.example.test/public")
        self.assertEqual(result.returncode, 0)
        self.assertTrue(body["allowed"])
        self.assertEqual(body["reason"], "matched in-scope rule")

    def test_in_scope_path_glob_does_not_survive_dotdot(self):
        config = {
            "inScope": [{"type": "path", "pattern": "/public/*", "actions": ["scan"]}],
            "outOfScope": [
                {"type": "path", "pattern": "/admin", "actions": ["scan"]},
                {"type": "host", "pattern": "*.example.test", "actions": ["scan"]},
            ],
        }
        for url in (
            "https://api.example.test/public/../admin",
            "https://api.example.test/public/%2e%2e/admin",
        ):
            with self.subTest(url=url):
                result, body = self.run_guard(config, url=url)
                self.assertEqual(result.returncode, 1)
                self.assertFalse(body["allowed"])
                self.assertEqual(body["reason"], "matched out-of-scope rule")

    def test_in_scope_glob_public_item_still_allowed(self):
        result, body = self.run_guard(
            IN_SCOPE_GLOB_CONFIG, url="https://api.example.test/public/item"
        )
        self.assertEqual(result.returncode, 0)
        self.assertTrue(body["allowed"])

    def test_in_scope_glob_misses_public_without_trailing_segment(self):
        config = {
            "inScope": [{"type": "path", "pattern": "/public/*", "actions": ["scan"]}],
            "outOfScope": [],
        }
        result, body = self.run_guard(config, url="https://api.example.test/public")
        self.assertEqual(result.returncode, 1)
        self.assertFalse(body["allowed"])

    def test_in_scope_exact_admin_does_not_gain_trailing_slash(self):
        result, body = self.run_guard(
            IN_SCOPE_EXACT_ADMIN_CONFIG,
            url="https://api.example.test/admin/",
        )
        self.assertEqual(result.returncode, 1)
        self.assertFalse(body["allowed"])
        self.assertEqual(body["reason"], "no matching in-scope rule for host/url/action")

    def test_host_only_check_ignores_path_rules(self):
        result, body = self.run_guard(BYPASS_CONFIG, host="api.example.test")
        self.assertEqual(result.returncode, 0)
        self.assertTrue(body["allowed"])

    def test_query_url_still_rejected_as_wildcard(self):
        result, body = self.run_guard(
            BYPASS_CONFIG,
            url="https://api.example.test/admin?x=1",
        )
        self.assertEqual(result.returncode, 1)
        self.assertFalse(body["allowed"])
        self.assertIn("wildcard", body["reason"])

    def test_semicolon_params_last_segment_still_denied(self):
        self.assert_denied_out_of_scope("https://api.example.test/admin;jsessionid=x")

    def test_semicolon_matrix_parameter_bypass_denied(self):
        cases = [
            "https://api.example.test/x/..;/admin",
            "https://api.example.test/..;/admin",
            "https://api.example.test/admin;a/b",
            "https://api.example.test/admin;/x",
            "https://api.example.test/admin%3bjsessionid=x",
            "https://api.example.test/;/admin",
            "https://api.example.test/x/..%3b/admin",
            "https://api.example.test/admin/;foo",
            "https://api.example.test/admin;%2f../secret",
            "https://api.example.test/admin%3b%2f../public",
            # urlparse drops trailing ;params from .path; urlsplit + canonicalizer must deny these.
            "https://api.example.test/%2e%2e;%2fadmin",
            "https://api.example.test/foo/%2e%2e;%2fadmin",
            "https://api.example.test/..;%2fadmin",
        ]
        for url in cases:
            with self.subTest(url=url):
                self.assert_denied_out_of_scope(url)

    def test_semicolon_bypass_denied_against_public_allowlist(self):
        config = {
            "inScope": [{"type": "path", "pattern": "/public/*", "actions": ["scan"]}],
            "outOfScope": [
                {"type": "path", "pattern": "/admin", "actions": ["scan"]},
                {"type": "host", "pattern": "*.example.test", "actions": ["scan"]},
            ],
        }
        for url in (
            "https://api.example.test/public/..;/admin",
            "https://api.example.test/public/x/..;/../admin",
        ):
            with self.subTest(url=url):
                result, body = self.run_guard(config, url=url)
                self.assertEqual(result.returncode, 1)
                self.assertFalse(body["allowed"])
                self.assertEqual(body["reason"], "matched out-of-scope rule")

    def test_action_scoped_exclusion_allows_recon_on_case_bypass(self):
        result, body = self.run_guard(
            ACTION_ISOLATION_CONFIG,
            url="https://api.example.test/ADMIN",
            action="recon",
        )
        self.assertEqual(result.returncode, 0)
        self.assertTrue(body["allowed"])

    def test_private_path_exclusion_regression(self):
        config = {
            "inScope": [
                {"type": "host", "pattern": "*.example.test", "actions": ["scan", "recon"]},
            ],
            "outOfScope": [{"type": "path", "pattern": "/private/*", "actions": ["scan"]}],
        }
        denied, dbody = self.run_guard(
            config, url="https://api.example.test/private/item", action="scan"
        )
        self.assertFalse(dbody["allowed"])
        self.assertEqual(dbody["reason"], "matched out-of-scope rule")
        allowed, abody = self.run_guard(
            config, url="https://api.example.test/private/item", action="recon"
        )
        self.assertTrue(abody["allowed"])


if __name__ == "__main__":
    unittest.main()