#!/usr/bin/env python3
"""Preview recorded, untested Claude-BugHunter state without running a hunt."""
import argparse
import importlib
import json
import math
import sys

sys.dont_write_bytecode = True
surface_manifest = importlib.import_module('surface_manifest')
redact_text = surface_manifest.redact_text
reject_constant = surface_manifest.reject_constant
unique_object = surface_manifest.unique_object


def preview(state):
    if not isinstance(state, dict) or not isinstance(state.get('phase'), str):
        raise ValueError('invalid phase')
    surface, tested = state.get('surface'), state.get('tested')
    if not isinstance(surface, list) or not isinstance(tested, list) or any(not isinstance(k, str) for k in tested):
        raise ValueError('invalid state')
    if any(k.count('|') != 2 or not k.split('|', 1)[0] for k in tested) or len(set(tested)) != len(tested):
        raise ValueError('ambiguous tested keys')
    tested = set(tested)
    pending, seen = [], set()
    for item in surface:
        if not isinstance(item, dict):
            raise ValueError('invalid item')
        url, param, kind = item.get('url'), item.get('param', ''), item.get('vuln_class', '')
        priority = item.get('priority', 0)
        if (not isinstance(url, str) or not url or not isinstance(param, str) or not isinstance(kind, str)
                or type(priority) not in (int, float) or not math.isfinite(priority)):
            raise ValueError('invalid item')
        key = f'{url}|{param}|{kind}'
        if key in seen or any('|' in part for part in (url, param, kind)):
            raise ValueError('ambiguous item')
        seen.add(key)
        if key not in tested:
            pending.append({'url': redact_text(url), 'param': redact_text(param),
                            'vuln_class': redact_text(kind), 'priority': priority})
    pending.sort(key=lambda item: -item['priority'])
    return {'notice': 'Recorded state is unverified and not authorization. Redaction cannot guarantee all secrets are found.',
            'phase': redact_text(state['phase']), 'recorded_tested': len(tested),
            'remaining_count': len(pending), 'remaining': pending}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('state', help='local Claude-BugHunter state.json')
    args = parser.parse_args()
    try:
        with open(args.state, encoding='utf-8') as source:
            state = json.load(source, object_pairs_hook=unique_object, parse_constant=reject_constant)
        output = json.dumps(preview(state), indent=2, ensure_ascii=True)
    except (OSError, UnicodeError, ValueError, TypeError, RecursionError, OverflowError):
        print('Invalid or unreadable engagement state.', file=sys.stderr)
        return 1
    print(output)
    return 0


if __name__ == '__main__':
    sys.exit(main())
