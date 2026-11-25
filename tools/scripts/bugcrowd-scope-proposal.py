#!/usr/bin/env python3
"""Create an offline, advisory-only review list from a Bugcrowd record."""

import argparse
import json
import sys


def reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def proposal(program):
    if not isinstance(program, dict) or not isinstance(program.get("targets"), dict):
        raise ValueError("expected a program object with a targets object")
    targets = program["targets"]
    records = []
    for side in ("in_scope", "out_of_scope"):
        if not isinstance(targets.get(side), list):
            raise ValueError(f"targets.{side} must be an array")
        for record in targets[side]:
            if not isinstance(record, dict):
                raise ValueError(f"targets.{side} records must be objects")
            if not isinstance(record.get("type"), str) or not record["type"].strip():
                raise ValueError(f"targets.{side} records require a nonempty type")
            for key in ("target", "uri"):
                if key in record and not isinstance(record[key], str):
                    raise ValueError(f"targets.{side} record {key} must be a string")
            if not any(record.get(key, "").strip() for key in ("target", "uri")):
                raise ValueError(f"targets.{side} records require a nonempty target or uri")
            records.append({"source_side": side, "classification": "manual_review", "record": record})
    return {"program": program, "records": records}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", help="local bounty-targets-data JSON file")
    args = parser.parse_args()
    try:
        with open(args.input, encoding="utf-8") as source:
            result = proposal(json.load(source, object_pairs_hook=reject_duplicate_keys))
        output = json.dumps(result, ensure_ascii=True, indent=2)
    except (OSError, UnicodeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
