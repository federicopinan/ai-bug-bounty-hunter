#!/usr/bin/env python3
"""Describe pasted scope text for manual review; never generate rules."""

import argparse
import json
import re
import sys


IN_LABELS = {"in scope", "in-scope", "in scope targets", "in-scope targets",
             "targets", "assets in scope", "in scope assets", "scope"}
OUT_LABELS = {"out of scope", "out-of-scope", "out of scope targets", "oos",
              "not in scope", "out-of-scope targets", "out of scope assets",
              "exclusions", "excluded"}
OTHER_LABELS = {"rewards", "bounties", "bounty", "bounty table", "rules", "program rules",
                "policy", "program policy", "disclosure", "disclosure policy", "safe harbor",
                "eligibility", "faq", "contact", "response targets", "response efficiency",
                "testing guidelines", "guidelines", "reporting", "submission guidelines",
                "known issues", "updates", "overview", "description", "severity", "conduct"}
WARNING = ("Stdout reproduces the input and may expose secrets. This proposal is not "
           "authorization; all candidates require manual review. Parsing is incomplete.")


def describe(text):
    lines = []
    section = None
    for number, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        label = re.sub(r"^[#>*_`\s-]+|[\s:*_`]+$", "", stripped).lower()
        label = re.sub(r"\s*\(\d+\)$", "", label)
        if label in IN_LABELS:
            section, kind = "in", "heading"
        elif label in OUT_LABELS:
            section, kind = "out", "heading"
        elif label in OTHER_LABELS or stripped.startswith("#"):
            section, kind = None, "heading"
        else:
            kind = "text"
        cell = re.sub(r"^(?:[-*•+]|\d+[.)])\s+", "", stripped)
        if cell.startswith("|"):
            cells = [part.strip() for part in cell.strip("|").split("|")]
            separator = bool(cells) and all(re.fullmatch(r":?-{2,}:?", c) for c in cells if c)
            cell = next((c for c in cells if c), "")
        else:
            separator = False
            cell = cell.split("\t", 1)[0]
        table_header = cell.strip("`").lower() in {"asset", "assets", "target", "domain", "identifier"}
        candidate = bool(section and kind == "text" and stripped and not separator and not table_header)
        lines.append({"line_number": number, "text": raw, "section_hint": section,
                      "candidate": candidate, "manual_review": candidate})
    return {"warning": WARNING, "input_text": text, "lines": lines}


def main():
    parser = argparse.ArgumentParser(description=WARNING)
    parser.add_argument("local_file")
    args = parser.parse_args()
    try:
        with open(args.local_file, encoding="utf-8", newline="") as source:
            text = source.read()
    except (OSError, UnicodeError) as exc:
        print(f"Cannot read UTF-8 input: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(describe(text), ensure_ascii=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
