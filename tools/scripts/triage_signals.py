#!/usr/bin/env python3
"""Offline keyword signals adapted from Claude-BugHunter; see triage_signals.md."""
import argparse
import json
import re
import sys
from pathlib import Path

REQUEST = re.compile(r"\b(?:get|post|put|patch|delete)[ \t`*_]+(?:/|https?://)")
QUESTIONS = [
    ("Can an attacker use this RIGHT NOW with a real HTTP request?", ["curl ", "http/1.1", REQUEST]),
    ("Is the impact on the program's accepted-impact list?", ["impact:", "severity:", "p1", "p2", "p3", "p4", "critical", "high", "medium", "low"]),
    ("Is the asset in scope?", ["scope", "in-scope", "in scope", "target:", "asset:"]),
    ("Does it work without privileged access an attacker can't get?", ["attacker", "unauthenticated", "user-role", "low-priv", "any user", "session"]),
    ("Is this not already known or documented behavior?", ["disclosed-reports", "h1 hacktivity", "not duplicate", "novel", "first reported", "previously unknown", "previously"]),
    ("Can impact be proved beyond 'technically possible'?", ["leaked", "exfiltrated", "rce", "data:", "credential", "session-id", "cookie:", "admin email", "production", "oob callback", "interactsh"]),
    ("Is this not on the never-submit list?", ["self-xss", "rate-limit only", "click-jacking", "clickjacking", "csrf on logout", "missing security headers"]),
]
STRONG = ("out of scope", "not in scope", "outside scope", "excluded from scope")
WEAK = ("not verified", "unverified", "unknown", "possibly", "maybe", "unclear")
SCOPE_KEYS = ("scope", "asset", "target", "affected asset", "in scope", "out of scope")


def scope_negated(text):
    for line in text.splitlines():
        line = line.replace('-', ' ').lower()
        if any(term in line for term in STRONG):
            return True
        key = line.split(':', 1)[0].strip('*`•# ').strip()
        if key in SCOPE_KEYS and any(term in line for term in WEAK):
            return True
    return False


def analyze(text):
    text = text.lower()
    results = []
    for index, (question, signals) in enumerate(QUESTIONS, 1):
        matches = []
        for signal in signals:
            if isinstance(signal, re.Pattern):
                match = signal.search(text)
                if match:
                    matches.append(match.group())
            elif signal in text:
                matches.append(signal)
        item = {'id': f'Q{index}', 'question': question, 'detected': bool(matches), 'signals': matches}
        if index == 3:
            item['scope_negated'] = scope_negated(text)
            item['detected'] = bool(matches) and not item['scope_negated']
        results.append(item)
    return {'notice': 'Heuristics only: keyword matches are not proof of scope, eligibility, evidence, accepted impact, authorization, or a submission decision.', 'questions': results}


def main():
    parser = argparse.ArgumentParser(description='Report offline, heuristic triage signals from a local Markdown file.')
    parser.add_argument('finding', help='Local UTF-8 Markdown file')
    args = parser.parse_args()
    try:
        text = Path(args.finding).read_text(encoding='utf-8')
    except (OSError, UnicodeError, ValueError) as exc:
        print(f'Cannot read finding: {exc}', file=sys.stderr)
        return 2
    print(json.dumps(analyze(text), ensure_ascii=False, indent=2))
    return 0


if __name__ == '__main__':
    sys.exit(main())
