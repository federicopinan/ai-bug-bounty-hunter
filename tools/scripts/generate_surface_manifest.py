#!/usr/bin/env python3
"""Generate an offline advisory manifest from a local recon endpoints file."""
import argparse
import json
import re
import sys
from urllib.parse import urlsplit

# Host ranking from Claude-BugHunter/cbh/cli.py, MIT licensed; see root MIT notice.
P1_HINTS = ('api.', 'api-', 'graphql', 'auth.', 'sso.', 'login.', 'account.',
            'admin.', 'internal.', 'intranet.', 'staging.', 'stage.', 'dev.',
            'test.', 'uat.', 'qa.', 'gateway.', 'gw.', 'vpn.', 'portal.')
KILL_HINTS = ('cdn.', 'static.', 'assets.', 'img.', 'images.', 'media.', 'fonts.')


def rank(host):
    if any(hint in host for hint in P1_HINTS):
        return 'P1', 'high-value surface (api/auth/admin/non-prod)'
    if host.startswith(KILL_HINTS):
        return 'KILL', 'static/CDN host — low yield'
    return 'P2', 'standard web surface'


def build(target, content):
    if not target.strip() or any(ord(c) < 32 or ord(c) == 127 for c in target):
        raise ValueError('invalid target')
    hosts = {}
    for line in content.splitlines():
        match = re.fullmatch(r'([1-5][0-9]{2}) ([^\s]+)', line)
        if not match:
            raise ValueError('invalid endpoint line')
        url = match.group(2)
        if any(ord(c) < 32 or ord(c) == 127 for c in url):
            raise ValueError('invalid URL')
        parsed = urlsplit(url)
        host = parsed.hostname
        if parsed.scheme.lower() not in ('http', 'https') or not host or parsed.port == 0:
            raise ValueError('invalid URL')
        hosts.setdefault(host, url)
    rows = []
    for host, url in hosts.items():
        priority, rationale = rank(host)
        rows.append({'host': host, 'url': url, 'priority': priority, 'rationale': rationale})
    order = {'P1': 0, 'P2': 1, 'KILL': 2}
    rows.sort(key=lambda row: (order[row['priority']], row['host']))
    return {'schema_version': '1.0', 'target': target,
            'producers': ['offline-endpoints-manifest'],
            'description': ('Counts represent only distinct responding URL hosts seen in the supplied endpoints; '
                            'not complete recon or scope authorization.'),
            'counts': {'subdomains': len(hosts), 'live': len(hosts)}, 'ranked_surface': rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('target', help='explicit target label, not an authorization')
    parser.add_argument('endpoints', help='local endpoints.txt from recon.sh')
    args = parser.parse_args()
    try:
        with open(args.endpoints, encoding='utf-8') as source:
            result = build(args.target, source.read())
        output = json.dumps(result, indent=2, sort_keys=True, ensure_ascii=True)
    except (OSError, UnicodeError, ValueError):
        print('Invalid or unreadable endpoints or target.', file=sys.stderr)
        return 1
    print(output)
    return 0


if __name__ == '__main__':
    sys.exit(main())
