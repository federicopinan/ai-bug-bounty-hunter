#!/usr/bin/env python3
"""Inspect a local HackerOne scope export without producing policy rules."""
import argparse
import json
import re
import sys
from pathlib import Path

NOTICE = 'Proposal only; not executable permission or a scope policy.'
LABEL = r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?'
HOST = re.compile(rf'(?=^.{{1,253}}$){LABEL}(?:\.{LABEL})+')


def supported(record):
    identifier = record['asset_identifier']
    kind = record['asset_type'].upper()
    if kind == 'WILDCARD' and identifier.startswith('*.'):
        identifier = identifier[2:]
    elif kind != 'URL':
        return False
    return bool(HOST.fullmatch(identifier))


def proposal(data):
    sides = ('in_scope', 'out_of_scope')
    if not isinstance(data, dict):
        raise ValueError('expected an object with in_scope and out_of_scope arrays')
    scope = data
    if 'targets' in data:
        if any(side in data for side in sides):
            raise ValueError('top-level and nested scope cannot be combined')
        scope = data['targets']
        if not isinstance(scope, dict) or any(not isinstance(scope.get(k), list) for k in sides):
            raise ValueError('expected targets object with in_scope and out_of_scope arrays')
    elif any(not isinstance(data.get(k), list) for k in sides):
        raise ValueError('expected an object with in_scope and out_of_scope arrays')
    metadata = {key: value for key, value in data.items() if key not in (*sides, 'targets')}
    if scope is not data:
        target_metadata = {key: value for key, value in scope.items() if key not in sides}
        if target_metadata:
            metadata['targets'] = target_metadata
    items = []
    for side in sides:
        for index, record in enumerate(scope[side]):
            prefix = f'{side}[{index}]'
            if not isinstance(record, dict):
                raise ValueError(f'{prefix}: expected an object')
            for key in ('asset_identifier', 'asset_type'):
                if not isinstance(record.get(key), str) or not record[key].strip():
                    raise ValueError(f'{prefix}: {key} must be a nonempty string')
            eligible = record.get('eligible_for_submission')
            if eligible is not None and not isinstance(eligible, bool):
                raise ValueError(f'{prefix}: eligible_for_submission must be boolean or null')
            classification = 'manual review'
            if supported(record):
                if side == 'out_of_scope' and eligible is not True:
                    classification = 'exclusion'
                elif side == 'in_scope' and eligible is True:
                    classification = 'eligible inclusion'
            items.append({'classification': classification, 'source': side, 'record': record})
    if scope['out_of_scope'] or any(item['source'] == 'in_scope' and item['classification'] == 'manual review'
                                   for item in items):
        for item in items:
            if item['classification'] == 'eligible inclusion':
                item['classification'] = 'manual review'
    result = {'notice': NOTICE, 'items': items}
    if metadata:
        result['metadata'] = metadata
    return result


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('invalid JSON')
        result[key] = value
    return result


def main():
    parser = argparse.ArgumentParser(description='Inspect a local HackerOne scope export; never apply permissions.')
    parser.add_argument('input', help='local JSON file')
    args = parser.parse_args()
    try:
        text = Path(args.input).read_text(encoding='utf-8')
        try:
            data = json.loads(text, object_pairs_hook=unique_object,
                              parse_constant=lambda _: (_ for _ in ()).throw(ValueError('invalid JSON')))
        except json.JSONDecodeError as exc:
            raise ValueError('invalid JSON') from exc
        result = proposal(data)
    except (ValueError, OSError, UnicodeError) as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
