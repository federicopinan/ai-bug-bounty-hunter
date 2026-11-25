import importlib.util
import subprocess
import sys
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "classify_endpoints.py"


def run_cli(data):
    return subprocess.run([sys.executable, "-B", str(SCRIPT)], input=data, text=True,
                          capture_output=True, check=False)


class ClassifyEndpointsTests(unittest.TestCase):
    def test_public_output_precedence_overlap_and_truncation(self):
        result = run_cli("200 https://example.test/api/chat/search\n403 https://example.test/graphql\n404 https://example.test/plain\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertEqual(result.stdout,
            '{"status": 200, "url": "https://example.test/api/chat/search", "classes": ["llm-ai", "ssrf", "info-leak"]}\n'
            '{"status": 403, "url": "https://example.test/graphql", "classes": ["graphql", "info-leak"]}\n'
            '{"status": 404, "url": "https://example.test/plain", "classes": ["info-leak"]}\n')

    def test_empty_input(self):
        result = run_cli("")
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, "", ""))

    def test_invalid_input_has_no_partial_output(self):
        for invalid in ("bad https://example.test/", "200 not-a-url", "200 https://example.test/ extra", "", "999 https://example.test/"):
            with self.subTest(invalid=invalid):
                result = run_cli("200 https://example.test/\n" + invalid + "\n")
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")
                self.assertTrue(result.stderr)

    def test_pure_parameter_rules_and_secret_override(self):
        spec = importlib.util.spec_from_file_location("classifier", SCRIPT)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.assertEqual(module.classify_all({"url": "https://x.test/graphql", "param": "next"}),
                         ["open-redirect", "ssrf", "graphql"])
        self.assertEqual(module.classify_all({"url": "https://x.test/search", "param": "q"}),
                         ["sqli", "xss", "ssti"])
        self.assertEqual(module.classify_all({"url": "https://x.test/api", "source": "secret", "vuln_class": "custom"}), ["custom"])


if __name__ == "__main__":
    unittest.main()
