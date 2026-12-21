#!/usr/bin/env python3
"""Validate target/action candidates against programs/{target}/scope.json."""

from __future__ import annotations

import argparse
import fnmatch
import json
import posixpath
import re
import string
import sys
from pathlib import Path
from typing import Any
from urllib.parse import unquote_to_bytes, urlparse, urlsplit

TARGET_RE = re.compile(r"^[A-Za-z0-9._-]+$")
ALLOWED_ACTIONS = {"recon", "scan", "fuzz", "exploit", "validate", "report"}
MAX_PERCENT_DECODE_ROUNDS = 5
_HEX_PAIR_RE = re.compile(r"^[0-9A-Fa-f]{2}$")
_ENCODED_STAR_RE = re.compile(r"%2a", re.IGNORECASE)
_SEMICOLON_SLASH_CONTINUATION_RE = re.compile(r";(?=/)")
_ENCODED_PATH_PARAM_RE = re.compile(r"^(?:%2[fF]|%5[cC]|/)")
_ENCODED_SEMICOLON_RE = re.compile(r"%3[bB]")
_DOTDOT_PARAM_RE = re.compile(r"\.\.|%2e%2e", re.IGNORECASE)
_GLOB_METACHARACTERS = frozenset("*?[]")
_PATH_GLOB_STAR = "*"
_C0_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_ASCII_CASE_FOLD = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)


def repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def clean_name(raw: str, label: str) -> str:
    value = raw.removeprefix("http://").removeprefix("https://").rstrip("/")
    if not value or value.startswith("/") or ".." in value or "/" in value or "\\" in value:
        raise ValueError(f"unsafe {label}: {raw}")
    if not TARGET_RE.fullmatch(value):
        raise ValueError(f"{label} may only contain letters, numbers, dots, underscores, and dashes")
    return value


def decision(**kwargs: Any) -> dict[str, Any]:
    base = {
        "allowed": False,
        "reason": "denied",
        "matchedRule": None,
        "action": None,
        "target": None,
        "host": None,
        "url": None,
    }
    base.update(kwargs)
    return base


def load_config(target: str) -> dict[str, Any]:
    path = repo_root() / "programs" / target / "scope.json"
    if not path.is_file():
        raise ValueError("scope.json missing")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"scope.json invalid JSON: {exc.msg}") from exc
    if not isinstance(data, dict):
        raise ValueError("scope.json must be an object")
    validate_exclusions(data)
    return data


def validate_exclusions(config: dict[str, Any]) -> None:
    """Never silently ignore malformed exclusions while allowing another rule."""
    rules = config.get("outOfScope", [])
    if not isinstance(rules, list):
        raise ValueError("invalid outOfScope: must be an array")
    for index, rule in enumerate(rules):
        error = f"invalid outOfScope rule {index}"
        if not isinstance(rule, dict):
            raise ValueError(f"{error}: must be an object")
        if rule.get("type", "host") not in ("host", "url", "path"):
            raise ValueError(f"{error}: unsupported type")
        pattern = rule.get("pattern")
        if not isinstance(pattern, str) or not pattern.strip():
            raise ValueError(f"{error}: pattern must be a nonempty string")
        if "actions" in rule:
            actions = rule["actions"]
            if not isinstance(actions, list) or any(
                not isinstance(item, str) or item not in ALLOWED_ACTIONS for item in actions
            ):
                raise ValueError(f"{error}: actions must be an array of supported actions")


def normalize_url_host(raw_url: str | None, raw_host: str | None) -> tuple[str | None, str | None, str | None]:
    if raw_url:
        if any(char in raw_url for char in "*?[]"):
            raise ValueError("url candidate must be concrete and cannot contain wildcard characters")
        parsed = urlparse(raw_url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError("url must be an absolute http(s) URL")
        return raw_url, (parsed.hostname or "").lower(), parsed.path or "/"
    if raw_host:
        if any(char in raw_host for char in "*?[]"):
            raise ValueError("host candidate must be concrete and cannot contain wildcard characters")
        if "/" in raw_host or "\\" in raw_host or ".." in raw_host or raw_host.startswith("-"):
            raise ValueError("unsafe host")
        host = raw_host.lower().rstrip(".")
        if not re.fullmatch(r"[a-z0-9._-]+(?:\.[a-z0-9_-]+)*", host):
            raise ValueError("host contains unsupported characters")
        return None, host, None
    raise ValueError("either --url or --host is required")


def actions_for(config: dict[str, Any], rule: dict[str, Any]) -> set[str]:
    raw = rule.get("actions", config.get("defaultActions", config.get("allowedActions", [])))
    if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
        return set()
    return {item for item in raw if item in ALLOWED_ACTIONS}


class InvalidPathPattern(ValueError):
    """Malformed or ambiguous path-rule pattern; deny the whole policy evaluation."""


def _glob_metacharacters_in(value: str) -> set[str]:
    return {char for char in _GLOB_METACHARACTERS if char in value}


def _validate_percent_encoding(text: str) -> None:
    index = 0
    while index < len(text):
        if text[index] == "%":
            if index + 2 >= len(text):
                raise ValueError("malformed percent encoding")
            if not _HEX_PAIR_RE.fullmatch(text[index + 1 : index + 3]):
                raise ValueError("malformed percent encoding")
            index += 3
        else:
            index += 1


def _reject_c0_controls(text: str, *, message: str) -> str:
    if _C0_CONTROL_RE.search(text):
        raise ValueError(message)
    return text


def _percent_decode_bounded(text: str, *, malformed_message: str) -> str:
    current = text
    for _ in range(MAX_PERCENT_DECODE_ROUNDS):
        _validate_percent_encoding(current)
        try:
            decoded = unquote_to_bytes(current).decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError(malformed_message) from exc
        if decoded == current:
            break
        current = decoded
    else:
        _validate_percent_encoding(current)
        try:
            decoded = unquote_to_bytes(current).decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError(malformed_message) from exc
        if decoded != current or "%" in decoded:
            raise ValueError(malformed_message)
    if "%" in current:
        raise ValueError(malformed_message)
    return _reject_c0_controls(current, message=malformed_message)


def _ascii_fold_case(text: str) -> str:
    return text.translate(_ASCII_CASE_FOLD)


def _segment_predecode_semicolon(segment: str) -> str:
    normalized = _ENCODED_SEMICOLON_RE.sub(";", segment)
    if ";" not in normalized:
        return segment
    base, param = normalized.split(";", 1)
    if _ENCODED_PATH_PARAM_RE.match(param):
        if _DOTDOT_PARAM_RE.search(param):
            base_len = normalized.index(";")
            return segment[:base_len] if base_len else base
        return segment
    base_len = normalized.index(";")
    return segment[:base_len] if base_len else base


def _rejoin_percent_encoded_slash_dotdot_splits(parts: list[str]) -> list[str]:
    """urlparse leaves literal `/../` in the path when `%2f` has not been decoded yet."""
    if not parts:
        return parts
    merged: list[str] = []
    index = 0
    if parts[0] == "":
        merged.append("")
        index = 1
    while index < len(parts):
        segment = parts[index]
        while index + 1 < len(parts) and re.search(r"%2[fF]\.\.$", segment) is not None:
            segment = f"{segment}/{parts[index + 1]}"
            index += 1
        merged.append(segment)
        index += 1
    return merged


def _strip_encoded_semicolon_params(path: str) -> str:
    parts = _rejoin_percent_encoded_slash_dotdot_splits(path.split("/"))
    rebuilt: list[str] = []
    for index, segment in enumerate(parts):
        if index == 0 and segment == "":
            rebuilt.append("")
            continue
        rebuilt.append(_segment_predecode_semicolon(segment))
    if not rebuilt or rebuilt == [""]:
        return "/"
    if rebuilt[0] == "":
        return "/" + "/".join(rebuilt[1:]) if len(rebuilt) > 1 else "/"
    return "/" + "/".join(rebuilt)


def _strip_semicolon_params(path: str) -> str:
    """Remove ;matrix parameters from every segment (after decode and slash collapse)."""
    if not path or path == "/":
        return "/"
    preserve_trailing_slash = path.endswith("/") and path != "/"
    parts = path.split("/")
    cleaned: list[str] = []
    for index, segment in enumerate(parts):
        if index == 0 and segment == "":
            cleaned.append("")
            continue
        base = segment.split(";", 1)[0]
        if base == "" and ";" in segment:
            if index == len(parts) - 1 and cleaned and cleaned[-1] != "":
                preserve_trailing_slash = True
            continue
        if base:
            cleaned.append(base)
    if not cleaned or cleaned == [""]:
        body = "/"
    elif cleaned[0] == "":
        body = "/" + "/".join(cleaned[1:]) if len(cleaned) > 1 else "/"
    else:
        body = "/" + "/".join(cleaned)
    if preserve_trailing_slash and not body.endswith("/"):
        body += "/"
    return body


def _collapse_slashes(path: str) -> str:
    if path == "/":
        return "/"
    leading = path.startswith("/")
    collapsed = re.sub(r"/+", "/", path)
    if leading and not collapsed.startswith("/"):
        collapsed = "/" + collapsed
    return collapsed


def _resolve_dot_segments_for_pattern(path: str, *, preserve_trailing_slash: bool) -> str:
    trailing_slash = preserve_trailing_slash and path.endswith("/") and path not in {"/", ""}
    collapsed = _collapse_slashes(path)
    if not collapsed.startswith("/"):
        collapsed = "/" + collapsed
    parts = collapsed.split("/")
    stack: list[str] = []
    for index, segment in enumerate(parts):
        if index == 0 and segment == "":
            continue
        if segment == ".":
            continue
        if segment == "..":
            if stack and "*" not in stack[-1]:
                stack.pop()
            else:
                stack.append("..")
            continue
        stack.append(segment)
    if not stack:
        normalized = "/"
    else:
        normalized = "/" + "/".join(stack)
    if trailing_slash and not normalized.endswith("/"):
        normalized += "/"
    return normalized


def _resolve_dot_segments(path: str, *, preserve_trailing_slash: bool) -> str:
    trailing_slash = preserve_trailing_slash and path.endswith("/") and path not in {"/", ""}
    collapsed = _collapse_slashes(path)
    if not collapsed.startswith("/"):
        collapsed = "/" + collapsed
    # Never feed a leading double slash to normpath; slashes are already collapsed.
    normalized = posixpath.normpath(collapsed)
    if normalized in {".", ""}:
        normalized = "/"
    elif not normalized.startswith("/"):
        normalized = "/" + normalized
    if trailing_slash and not normalized.endswith("/"):
        normalized += "/"
    return normalized


def _merge_semicolon_path_suffixes(path: str) -> str:
    """Treat `;` followed by `/` (after decode) as a path continuation, not matrix data."""
    return _SEMICOLON_SLASH_CONTINUATION_RE.sub("", path)


def _prepare_path_segments(path: str, *, preserve_trailing_slash: bool, is_pattern: bool = False) -> str:
    normalized = path.replace("\\", "/")
    merged = _merge_semicolon_path_suffixes(normalized)
    collapsed = _collapse_slashes(merged)
    stripped = _strip_semicolon_params(collapsed)
    if is_pattern and _PATH_GLOB_STAR in stripped:
        return _resolve_dot_segments_for_pattern(stripped, preserve_trailing_slash=preserve_trailing_slash)
    return _resolve_dot_segments(stripped, preserve_trailing_slash=preserve_trailing_slash)


def _reject_new_decoded_glob_metacharacters(original: str, decoded: str) -> None:
    for char in _GLOB_METACHARACTERS:
        if decoded.count(char) > original.count(char):
            raise InvalidPathPattern("invalid path pattern")
    if _ENCODED_STAR_RE.search(original):
        raise InvalidPathPattern("invalid path pattern")


def canonicalize_url_path(path: str) -> str:
    """Return a canonical URL path for scope matching; raise ValueError when ambiguous."""
    malformed_message = "malformed url path"
    if path == "":
        path = "/"
    encoded_stripped = _strip_encoded_semicolon_params(_collapse_slashes(path.replace("\\", "/")))
    decoded = _percent_decode_bounded(encoded_stripped, malformed_message=malformed_message)
    resolved = _prepare_path_segments(decoded, preserve_trailing_slash=True)
    return _ascii_fold_case(resolved)


def canonicalize_path_pattern(pattern: str) -> str:
    """Canonicalize a path-rule pattern while preserving intentional fnmatch metacharacters."""
    invalid_message = "invalid path pattern"
    if _ENCODED_STAR_RE.search(pattern):
        raise InvalidPathPattern(invalid_message)
    decoded = _percent_decode_bounded(pattern, malformed_message=invalid_message)
    _reject_new_decoded_glob_metacharacters(pattern, decoded)
    if not decoded.startswith("/"):
        raise InvalidPathPattern(invalid_message)
    preserve_trailing = decoded.endswith("/") and not decoded.endswith("/*")
    resolved = _prepare_path_segments(decoded, preserve_trailing_slash=preserve_trailing, is_pattern=True)
    return _ascii_fold_case(resolved)


def _pattern_has_glob_metacharacters(pattern: str) -> bool:
    return _PATH_GLOB_STAR in pattern


def _star_only_path_glob_match(path: str, pattern: str) -> bool:
    """Match path rules with `*` as the only glob metacharacter (`?` and `[]` are literal)."""
    regex_parts: list[str] = []
    for char in pattern:
        if char == _PATH_GLOB_STAR:
            regex_parts.append(".*")
        else:
            regex_parts.append(re.escape(char))
    return re.fullmatch("".join(regex_parts), path) is not None


def path_pattern_matches(
    canonical_path: str,
    canonical_pattern: str,
    *,
    exact_trailing_slash_equivalence: bool,
) -> bool:
    if _star_only_path_glob_match(canonical_path, canonical_pattern):
        return True
    if exact_trailing_slash_equivalence and not _pattern_has_glob_metacharacters(canonical_pattern):
        path_key = canonical_path.rstrip("/") or "/"
        pattern_key = canonical_pattern.rstrip("/") or "/"
        return path_key == pattern_key
    return False


def out_of_scope_actions_for(rule: dict[str, Any]) -> set[str] | None:
    if "actions" not in rule:
        return None
    raw = rule.get("actions")
    if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
        return set()
    return {item for item in raw if item in ALLOWED_ACTIONS}


def rule_matches(
    rule: dict[str, Any],
    *,
    host: str,
    url: str | None,
    path: str | None,
    exact_trailing_slash_equivalence: bool = False,
    allow_invalid_in_scope_pattern: bool = False,
) -> bool:
    kind = rule.get("type", "host")
    pattern = rule.get("pattern")
    if not isinstance(kind, str) or not isinstance(pattern, str) or not pattern:
        return False
    if kind == "host":
        return fnmatch.fnmatchcase(host, pattern.lower())
    if kind == "url":
        return bool(url) and fnmatch.fnmatchcase(url, pattern)
    if kind == "path":
        if not path:
            return False
        try:
            canonical_pattern = canonicalize_path_pattern(pattern)
        except InvalidPathPattern:
            if allow_invalid_in_scope_pattern:
                return False
            raise
        except ValueError:
            if allow_invalid_in_scope_pattern:
                return False
            raise InvalidPathPattern("invalid path pattern") from None
        return path_pattern_matches(
            path,
            canonical_pattern,
            exact_trailing_slash_equivalence=exact_trailing_slash_equivalence,
        )
    return False


def first_match(rules: Any, *, host: str, url: str | None, path: str | None, action: str, config: dict[str, Any]) -> dict[str, Any] | None:
    if not isinstance(rules, list):
        return None
    for index, raw_rule in enumerate(rules):
        if not isinstance(raw_rule, dict):
            continue
        if not rule_matches(
            raw_rule,
            host=host,
            url=url,
            path=path,
            allow_invalid_in_scope_pattern=True,
        ):
            continue
        if action in actions_for(config, raw_rule):
            rule = dict(raw_rule)
            rule.setdefault("index", index)
            return rule
    return None


def first_out_of_scope_match(rules: Any, *, host: str, url: str | None, path: str | None, action: str) -> dict[str, Any] | None:
    if not isinstance(rules, list):
        return None
    for index, raw_rule in enumerate(rules):
        if not isinstance(raw_rule, dict):
            continue
        if not rule_matches(
            raw_rule,
            host=host,
            url=url,
            path=path,
            exact_trailing_slash_equivalence=True,
        ):
            continue
        actions = out_of_scope_actions_for(raw_rule)
        if actions is None or action in actions:
            rule = dict(raw_rule)
            rule.setdefault("index", index)
            return rule
    return None


def evaluate(target: str, action: str, url: str | None, host: str) -> dict[str, Any]:
    if action not in ALLOWED_ACTIONS:
        return decision(target=target, action=action, host=host, url=url, reason="unsupported action")
    config = load_config(target)
    canonical_path: str | None = None
    if url:
        try:
            # Use urlsplit.path so a trailing `;param` is not split off urlparse-style.
            canonical_path = canonicalize_url_path(urlsplit(url).path or "/")
        except ValueError:
            return decision(target=target, action=action, host=host, url=url, reason="malformed url path")

    try:
        out_rule = first_out_of_scope_match(
            config.get("outOfScope"), host=host, url=url, path=canonical_path, action=action
        )
    except InvalidPathPattern:
        return decision(target=target, action=action, host=host, url=url, reason="invalid path pattern")
    if out_rule:
        return decision(target=target, action=action, host=host, url=url, reason="matched out-of-scope rule", matchedRule=out_rule)

    in_rule = first_match(
        config.get("inScope"), host=host, url=url, path=canonical_path, action=action, config=config
    )
    if in_rule:
        return decision(allowed=True, target=target, action=action, host=host, url=url, reason="matched in-scope rule", matchedRule=in_rule)

    return decision(target=target, action=action, host=host, url=url, reason="no matching in-scope rule for host/url/action")


def main() -> None:
    parser = argparse.ArgumentParser(description="Gate bug bounty automation with machine-readable target scope.")
    parser.add_argument("target")
    parser.add_argument("--url")
    parser.add_argument("--host")
    parser.add_argument("--action", required=True, choices=sorted(ALLOWED_ACTIONS))
    parser.add_argument("--json", action="store_true", help="Emit JSON (default).")
    args = parser.parse_args()

    try:
        target = clean_name(args.target, "target")
        url, host, _ = normalize_url_host(args.url, args.host)
        result = evaluate(target, args.action, url, host or "")
    except ValueError as exc:
        result = decision(action=args.action, target=args.target, url=args.url, host=args.host, reason=str(exc))

    print(json.dumps(result, indent=2, sort_keys=True))
    raise SystemExit(0 if result["allowed"] else 1)


if __name__ == "__main__":
    main()
