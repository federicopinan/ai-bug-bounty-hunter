#!/usr/bin/env python3
"""Map a local surface manifest to offline, unverified skill advisories."""
import argparse
import importlib
import json
import sys

sys.dont_write_bytecode = True
hunt_skill_map = importlib.import_module('hunt_skill_map')
surface_manifest = importlib.import_module('surface_manifest')


def advisory(data):
    result = surface_manifest.advisory(data)
    rows = []
    for row in result['ranked_surface']:
        mapped = None
        if 'bug_classes' in row:
            mapped = []
            seen = set()
            for value in row['bug_classes']:
                value = value.strip().lower()
                if value in seen:
                    continue
                seen.add(value)
                item = hunt_skill_map.mapping(value, hunt_skill_map.CLASS_SKILL)
                item['input'] = surface_manifest.redact_text(value)
                mapped.append(item)
        entry = {key: row[key] for key in ('priority', 'host', 'url') if key in row}
        entry['class_mappings'] = mapped
        rows.append(entry)
    result['ranked_surface'] = rows
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('manifest', help='local schema 1.0 manifest JSON file')
    args = parser.parse_args()
    try:
        with open(args.manifest, encoding='utf-8') as source:
            data = json.load(source, object_pairs_hook=surface_manifest.unique_object,
                             parse_constant=surface_manifest.reject_constant)
        output = json.dumps(advisory(data), indent=2, sort_keys=True, ensure_ascii=True)
    except (OSError, UnicodeError, ValueError, TypeError, RecursionError):
        print('Invalid or unreadable surface manifest.', file=sys.stderr)
        return 1
    print(output)
    return 0


if __name__ == '__main__':
    sys.exit(main())
