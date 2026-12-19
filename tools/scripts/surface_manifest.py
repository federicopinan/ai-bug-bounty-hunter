#!/usr/bin/env python3
"""Display a local cbh recon manifest as an unverified offline advisory."""
import argparse
import json
import re
import sys
from urllib.parse import unquote_plus


class InvalidManifest(ValueError):
    pass


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InvalidManifest('duplicate key')
        result[key] = value
    return result


def reject_constant(_value):
    raise InvalidManifest('invalid JSON constant')


CREDENTIALS = {'token', 'access_token', 'api_key', 'apikey', 'key', 'password', 'secret', 'authorization'}
CREDENTIAL_PATTERN = re.compile(
    r'(?i)(?<![\w])(' + '|'.join(sorted(CREDENTIALS, key=len, reverse=True))
    + r')(\s*=\s*)([^\s&;,]+)')
BEARER_PATTERN = re.compile(r'(?i)\b(Bearer\s+)([A-Za-z0-9._~+/=-]+)')
USERINFO_PATTERN = re.compile(r'(?i)(\b[a-z][a-z0-9+.-]*://)[^/@\s]+@')
URL_PARAMETER_PATTERN = re.compile(r'([?&#])([^\s?&#=]+)=([^\s&#]*)')


def redact_text(value):
    def redact_parameter(match):
        if unquote_plus(match.group(2)).lower() in CREDENTIALS:
            return match.group(1) + match.group(2) + '=[REDACTED]'
        return match.group(0)

    value = URL_PARAMETER_PATTERN.sub(redact_parameter, value)
    value = USERINFO_PATTERN.sub(r'\1[REDACTED]@', value)
    value = BEARER_PATTERN.sub(r'\1[REDACTED]', value)
    return CREDENTIAL_PATTERN.sub(r'\1\2[REDACTED]', value)


def advisory(data):
    if not isinstance(data, dict) or data.get('schema_version') != '1.0':
        raise InvalidManifest('unsupported or missing schema version')
    target = data.get('target')
    counts = data.get('counts')
    rows = data.get('ranked_surface')
    if not isinstance(target, str) or not target:
        raise InvalidManifest('invalid target')
    if (not isinstance(counts, dict) or not {'subdomains', 'live'} <= set(counts)
            or set(counts) - {'subdomains', 'resolved', 'live'}
            or any(type(value) is not int or value < 0 for value in counts.values())):
        raise InvalidManifest('invalid counts')
    if 'description' in data and not isinstance(data['description'], str):
        raise InvalidManifest('invalid description')
    if not isinstance(rows, list):
        raise InvalidManifest('invalid ranked surface')
    order = {'P1': 0, 'P2': 1, 'KILL': 2}
    for row in rows:
        if not isinstance(row, dict) or set(row) - {'priority', 'host', 'url', 'bug_classes', 'rationale'}:
            raise InvalidManifest('invalid surface row')
        if row.get('priority') not in order or not isinstance(row.get('host'), str) or not row['host']:
            raise InvalidManifest('invalid surface row priority or host')
        if 'url' in row and row['url'] is not None and not isinstance(row['url'], str):
            raise InvalidManifest('invalid surface URL')
        if 'rationale' in row and not isinstance(row['rationale'], str):
            raise InvalidManifest('invalid surface rationale')
        if 'bug_classes' in row and (not isinstance(row['bug_classes'], list)
                                     or any(not isinstance(item, str) for item in row['bug_classes'])):
            raise InvalidManifest('invalid surface classes')
    sanitized = []
    for row in rows:
        sanitized.append({key: ([redact_text(item) for item in value] if key == 'bug_classes'
                                else redact_text(value) if isinstance(value, str) else value)
                          for key, value in row.items()})
    result = {'notice': 'Unverified advisory only; not authorization or findings. Redaction cannot guarantee all secrets are found.',
              'target': redact_text(target), 'counts': counts,
              'ranked_surface': sorted(sanitized, key=lambda row: order[row['priority']])}
    if 'description' in data:
        result['counts_context'] = redact_text(data['description'])
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('manifest', help='local schema 1.0 manifest JSON file')
    args = parser.parse_args()
    try:
        with open(args.manifest, encoding='utf-8') as source:
            data = json.load(source, object_pairs_hook=unique_object, parse_constant=reject_constant)
        result = advisory(data)
        output = json.dumps(result, indent=2, sort_keys=True, ensure_ascii=True)
    except (OSError, UnicodeError, ValueError, TypeError, RecursionError):
        print('Invalid or unreadable surface manifest.', file=sys.stderr)
        return 1
    print(output)
    return 0


if __name__ == '__main__':
    sys.exit(main())
