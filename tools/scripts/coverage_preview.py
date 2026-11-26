#!/usr/bin/env python3
"""Summarize recorded coverage gaps without running a hunt."""
import argparse
import importlib
import json
import sys
from collections import Counter

sys.dont_write_bytecode = True
manifest = importlib.import_module('surface_manifest')
VERDICTS = {'clean', 'finding', 'not_applicable', 'out_of_scope', 'blocked'}


def preview(state):
    if not isinstance(state, dict) or not isinstance(state.get('surface'), list):
        raise ValueError('invalid surface')
    by_item, legacy = state.get('coverage_by_item', {}), state.get('coverage', {})
    for records in (by_item, legacy):
        if not isinstance(records, dict):
            raise ValueError('invalid coverage')
        for record in records.values():
            if (not isinstance(record, dict) or record.get('verdict') not in VERDICTS
                    or not isinstance(record.get('note', ''), str)):
                raise ValueError('invalid verdict')
    rows, keys = [], set()
    for row in state['surface']:
        if not isinstance(row, dict):
            raise ValueError('invalid row')
        url, param, kind = row.get('url'), row.get('param', ''), row.get('vuln_class', '')
        if (not isinstance(url, str) or not url or not isinstance(param, str) or not isinstance(kind, str)
                or any('|' in value for value in (url, param, kind))):
            raise ValueError('invalid row')
        key = f'{url}|{param}|{kind}'
        if key in keys:
            raise ValueError('duplicate row')
        keys.add(key)
        if kind:
            host = url.split('://', 1)[-1].split('/', 1)[0].split('?', 1)[0]
            rows.append((key, f'{host}|{kind}'))
    pairs = Counter(pair for _, pair in rows)
    blocked = unassessed = 0
    for key, pair in rows:
        record = by_item.get(key)
        if record is None and pairs[pair] == 1:
            record = legacy.get(pair)
        if record is None:
            unassessed += 1
        elif record['verdict'] == 'blocked':
            blocked += 1
    return {'notice': 'Recorded coverage is unverified; counts are not proof of complete assessment or authorization.',
            'surface_items': len(state['surface']), 'classified_items': len(rows),
            'blocked': blocked, 'unassessed': unassessed}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('state', help='local Claude-BugHunter state.json')
    args = parser.parse_args()
    try:
        with open(args.state, encoding='utf-8') as source:
            state = json.load(source, object_pairs_hook=manifest.unique_object, parse_constant=manifest.reject_constant)
        output = json.dumps(preview(state), indent=2)
    except (OSError, UnicodeError, ValueError, TypeError, RecursionError):
        print('Invalid or unreadable coverage state.', file=sys.stderr)
        return 1
    print(output)
    return 0


if __name__ == '__main__':
    sys.exit(main())
