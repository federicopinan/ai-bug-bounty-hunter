import json
import subprocess
import sys
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "text-scope-proposal.py"


class TextScopeProposalTests(unittest.TestCase):
    def run_text(self, data):
        return subprocess.run([sys.executable, "-B", str(SCRIPT), "/dev/stdin"],
                              input=data, capture_output=True)

    def test_lists_tables_sections_and_termination(self):
        text = ("In scope\n- *.example.com\n| Asset | Type |\n| --- | --- |\n"
                "| https://api.example.com/v2 | API |\nOut of scope\n"
                "- admin.example.com\n- Clickjacking\nRewards\n- partner.example.org\n"
                "## In scope\n1. test.example.com\n## Conduct\n- No automated scans\n")
        result = self.run_text(text.encode())
        self.assertEqual(result.returncode, 0, result.stderr)
        output = json.loads(result.stdout)
        self.assertEqual(output["input_text"], text)
        candidates = [(line["text"], line["section_hint"]) for line in output["lines"]
                      if line["candidate"]]
        self.assertEqual(candidates, [("- *.example.com", "in"),
                                      ("| https://api.example.com/v2 | API |", "in"),
                                      ("- admin.example.com", "out"),
                                      ("- Clickjacking", "out"),
                                      ("1. test.example.com", "in")])
        self.assertTrue(all(line["manual_review"] for line in output["lines"] if line["candidate"]))
        self.assertIn("secrets", output["warning"].lower())
        self.assertIn("authorization", output["warning"].lower())

    def test_exact_round_trip_and_ambiguity(self):
        text = "Prólogo 🔒\r\n\r\nIn scope\r\n- unclear text 🤷\r\n\r\nMaybe permitted?\r\n"
        result = self.run_text(text.encode())
        self.assertEqual(result.returncode, 0, result.stderr)
        output = json.loads(result.stdout)
        self.assertEqual(output["input_text"], text)
        self.assertEqual([x["text"] for x in output["lines"]],
                         ["Prólogo 🔒", "", "In scope", "- unclear text 🤷", "", "Maybe permitted?"])
        self.assertEqual([x["line_number"] for x in output["lines"]], list(range(1, 7)))
        self.assertTrue(output["lines"][3]["manual_review"])

    def test_invalid_inputs(self):
        result = self.run_text(b"\xff")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")
        self.assertTrue(result.stderr)
        result = subprocess.run([sys.executable, "-B", str(SCRIPT), str(SCRIPT / "missing")], capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")
        self.assertTrue(result.stderr)

    def test_local_input_unchanged(self):
        before = Path(__file__).read_bytes()
        result = subprocess.run([sys.executable, "-B", str(SCRIPT), __file__], capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["input_text"], before.decode("utf-8"))
        self.assertEqual(Path(__file__).read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
