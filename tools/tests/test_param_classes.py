import importlib.util
import json
import subprocess
import sys
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "param_classes.py"


def load_module():
    spec = importlib.util.spec_from_file_location("param_classes", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ParamClassesTests(unittest.TestCase):
    def setUp(self):
        self.module = load_module()

    def test_redirect_like_name_yields_open_redirect_and_ssrf(self):
        for name in ("redirect", "next", "return_to", "callbackUrl", "goto"):
            with self.subTest(name=name):
                self.assertEqual(self.module.classes_for_param(name)[:2],
                                 ["open-redirect", "ssrf"])

    def test_image_and_fetch_like_name_yields_ssrf(self):
        for name in ("image_url", "fetch", "webhook", "proxyHost", "load_url"):
            with self.subTest(name=name):
                self.assertIn("ssrf", self.module.classes_for_param(name))

    def test_fileid_has_no_lfi_but_id_like_name_yields_idor_and_sqli(self):
        self.assertNotIn("lfi", self.module.classes_for_param("fileid"))
        self.assertNotIn("lfi", self.module.classes_for_param("path_id"))
        self.assertIn("lfi", self.module.classes_for_param("file"))
        self.assertEqual(self.module.classes_for_param("user_id")[:2], ["idor", "sqli"])
        self.assertEqual(self.module.classes_for_param("id")[:2], ["idor", "sqli"])

    def test_search_like_name_yields_sqli_and_xss(self):
        self.assertEqual(self.module.classes_for_param("q")[:2], ["sqli", "xss"])
        self.assertEqual(self.module.classes_for_param("search")[:2], ["sqli", "xss"])
        self.assertEqual(self.module.classes_for_param("keyword")[:2], ["sqli", "xss"])

    def test_otp_like_name_yields_mfa_trio(self):
        self.assertEqual(self.module.classes_for_param("otp")[:3],
                         ["mfa", "brute-force", "captcha-bypass"])
        self.assertEqual(self.module.classes_for_param("mfa_code")[:3],
                         ["mfa", "brute-force", "captcha-bypass"])

    def test_unmatched_name_falls_back_to_generic_classes(self):
        self.assertEqual(self.module.classes_for_param("zzz"), ["sqli", "xss", "idor"])
        self.assertEqual(self.module.classes_for_param(""), ["sqli", "xss", "idor"])

    def test_result_never_exceeds_three_classes(self):
        for name in ("jwt", "auth_token", "forgot_password", "websocket", "captcha"):
            with self.subTest(name=name):
                self.assertLessEqual(len(self.module.classes_for_param(name)), 3)

    def test_noise_membership(self):
        self.assertTrue(self.module.is_noise("utm_source"))
        self.assertTrue(self.module.is_noise("gclid"))
        self.assertFalse(self.module.is_noise("search"))
        self.assertIn("utm_medium", self.module.PARAM_NOISE)
        self.assertNotIn("search", self.module.PARAM_NOISE)

    def test_cli_prints_one_json_object_per_name(self):
        result = subprocess.run([sys.executable, "-B", str(SCRIPT), "redirect", "next"],
                                capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertEqual([row["param"] for row in rows], ["redirect", "next"])
        self.assertEqual(rows[0]["classes"], ["open-redirect", "ssrf", "lfi"])
        self.assertEqual(rows[1]["classes"], ["open-redirect", "ssrf"])

    def test_cli_without_arguments_fails_with_usage(self):
        result = subprocess.run([sys.executable, "-B", str(SCRIPT)], capture_output=True,
                                text=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertIn("usage", result.stderr.lower())

    def test_cli_names_prints_noise_set(self):
        result = subprocess.run([sys.executable, "-B", str(SCRIPT), "--names"],
                                capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), sorted(self.module.PARAM_NOISE))


if __name__ == "__main__":
    unittest.main()
