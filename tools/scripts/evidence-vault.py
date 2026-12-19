#!/usr/bin/env python3
"""Manage per-finding evidence vaults under programs/{target}/vulns/poc/{finding_id}."""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import secrets
import stat
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, NoReturn
from urllib.parse import unquote_plus

try:
    import fcntl
except ImportError:
    fcntl = None

SAFE_RE = re.compile(r"^[A-Za-z0-9._-]+$")
SEVERITIES = {"Info", "Informational", "Low", "Medium", "High", "Critical"}
KINDS = {"request", "response", "screenshot", "payload", "note", "other"}
DEFAULT_MAX_EVIDENCE_BYTES = 10 * 1024 * 1024
EXCHANGE_FIELDS = {"request_line", "status", "location", "final_url", "response_headers",
                   "body_excerpt", "truncated", "replayed", "skipped"}
SECRET_PATTERNS = [
    re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}"),
    re.compile(r"AIza[0-9A-Za-z_\-]{35}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}"),
    re.compile(r"sk-(?:ant-)?[A-Za-z0-9_\-]{20,}"),
    re.compile(r"xox[abpors]-[0-9A-Za-z\-]{10,}"),
    re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
]
EMAIL_PATTERN = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
CREDENTIAL_NAMES = {"token", "access_token", "api_key", "apikey", "key", "password", "secret",
                    "authorization", "session", "sessionid", "client_secret", "clientsecret",
                    "refresh_token", "private_key", "auth_token", "passwd", "pwd", "jwt",
                    "signature", "sig", "session_id"}
CREDENTIAL_PATTERN = re.compile(r"(?i)(?<![\w])(" + "|".join(sorted(CREDENTIAL_NAMES, key=len, reverse=True))
                                 + r")(\s*=\s*)([^\s&;,]+)")
JSON_CREDENTIAL_NAMES = CREDENTIAL_NAMES | {"code", "jwt", "sig"}
JSON_CREDENTIAL_KEY_PATTERN = re.compile(
    r"(?i)([\"'])(" + "|".join(sorted(JSON_CREDENTIAL_NAMES, key=len, reverse=True))
    + r")\1(\s*:\s*)")
SENSITIVE_HEADER_PATTERN = re.compile(
    r"(?i)(token|secret|key|cookie|auth|session|csrf|xsrf|credential|signature|password|passwd|pwd)")
BEARER_PATTERN = re.compile(r"(?i)\b(Bearer\s+)([A-Za-z0-9._~+/=-]+)")
USERINFO_PATTERN = re.compile(r"(?i)(\b[a-z][a-z0-9+.-]*://)[^/@\s]+@")
URL_PARAMETER_PATTERN = re.compile(r"([?&#])([^\s?&#=]+)=([^\s&#]*)")


def repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def fail(message: str) -> NoReturn:
    print(json.dumps({"ok": False, "error": message}, indent=2), file=sys.stderr)
    raise SystemExit(1)


def clean_name(raw: str, label: str) -> str:
    value = raw.strip().removeprefix("http://").removeprefix("https://").rstrip("/")
    if not value or value.startswith("/") or ".." in value or "/" in value or "\\" in value:
        fail(f"unsafe {label}: {raw}")
    if not SAFE_RE.fullmatch(value):
        fail(f"{label} may only contain letters, numbers, dots, underscores, and dashes")
    return value


def iso_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def vault_dir(target: str, finding_id: str) -> Path:
    return repo_root() / "programs" / target / "vulns" / "poc" / finding_id


def safe_source(raw: str) -> Path:
    path = Path(raw).expanduser().resolve()
    if not path.is_file():
        fail(f"evidence file not found: {raw}")
    return path


def max_evidence_bytes() -> int:
    raw = os.environ.get("EVIDENCE_VAULT_MAX_BYTES")
    if raw is None or raw.strip() == "":
        return DEFAULT_MAX_EVIDENCE_BYTES
    try:
        value = int(raw)
    except ValueError:
        fail("EVIDENCE_VAULT_MAX_BYTES must be an integer byte count")
    if value < 1:
        fail("EVIDENCE_VAULT_MAX_BYTES must be greater than zero")
    return value


def enforce_size_limit(source: Path) -> None:
    size = source.stat().st_size
    limit = max_evidence_bytes()
    if size > limit:
        fail(f"evidence file too large: {size} bytes exceeds limit of {limit} bytes")


def safe_dest_name(source: Path, kind: str, root: Path) -> str:
    stem = re.sub(r"[^A-Za-z0-9._-]+", "-", source.stem).strip(".-_") or kind
    suffix = re.sub(r"[^A-Za-z0-9.]", "", source.suffix)[:24]
    candidate = f"{kind}-{stem}{suffix}"
    dest = root / candidate
    count = 2
    while os.path.lexists(dest):
        candidate = f"{kind}-{stem}-{count}{suffix}"
        dest = root / candidate
        count += 1
    return candidate


def open_vault_dir(target: str, finding_id: str, create: bool) -> int:
    """Open the vault directory by descriptor, refusing symlinked path components."""
    if fcntl is None or not hasattr(os, "O_DIRECTORY") or not hasattr(os, "O_NOFOLLOW"):
        fail("safe evidence handling is unavailable on this platform")
    descriptor = os.open(repo_root(), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    root = repo_root()
    try:
        components = ("programs", target, "vulns", "poc", finding_id)
        prefix = root
        for index, component in enumerate(components):
            last = index == len(components) - 1
            prefix = prefix / component
            try:
                if create:
                    if last:
                        os.mkdir(component, 0o700, dir_fd=descriptor)
                    else:
                        with contextlib.suppress(FileExistsError):
                            os.mkdir(component, 0o700, dir_fd=descriptor)
                child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
            except FileExistsError:
                fail("evidence vault already exists; use add or list without reinitializing")
            except FileNotFoundError:
                fail("evidence vault does not exist; run init first")
            except NotADirectoryError:
                if last and create:
                    fail("evidence vault already exists; use add or list without reinitializing")
                fail("evidence vault is unsafe or unreadable")
            except OSError:
                fail("evidence vault is unsafe or unreadable")
            os.close(descriptor)
            descriptor = child
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def remove_created_dirs(paths: list[Path]) -> None:
    for path in reversed(paths):
        try:
            path.rmdir()
        except OSError:
            continue


def missing_vault_parents(target: str, finding_id: str) -> list[Path]:
    """Vault path components that do not exist yet, deepest last."""
    prefix = repo_root()
    missing = []
    for component in ("programs", target, "vulns", "poc", finding_id):
        prefix = prefix / component
        if not prefix.exists():
            missing.append(prefix)
    return missing


def write_new_file(directory_fd: int, name: str, text: str) -> None:
    try:
        descriptor = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory_fd)
    except OSError:
        fail(f"could not create {name}")
    with os.fdopen(descriptor, "w", encoding="utf-8") as output:
        output.write(text)


def command_init(args: argparse.Namespace) -> None:
    target = clean_name(args.target, "target")
    finding_id = clean_name(args.finding_id, "finding_id")
    if args.severity not in SEVERITIES:
        fail("severity must be one of: Info, Informational, Low, Medium, High, Critical")
    root = vault_dir(target, finding_id)
    missing = missing_vault_parents(target, finding_id)
    try:
        descriptor = open_vault_dir(target, finding_id, create=True)
    except BaseException:
        remove_created_dirs(missing)
        raise
    try:
        metadata = {
            "target": target,
            "findingId": finding_id,
            "title": args.title,
            "severity": "Info" if args.severity == "Informational" else args.severity,
            "type": args.type,
            "endpoint": args.endpoint,
            "createdAt": iso_now(),
            "updatedAt": iso_now(),
            "evidence": [],
        }
        write_new_file(descriptor, "metadata.json", json.dumps(metadata, indent=2, sort_keys=True) + "\n")
        for name, heading in [("reproduction.md", "Steps to Reproduce"), ("impact.md", "Impact")]:
            write_new_file(descriptor, name, f"# {heading}\n\nTODO: Add validated, in-scope details.\n")
    except BaseException:
        for name in ("metadata.json", "reproduction.md", "impact.md"):
            with contextlib.suppress(OSError):
                os.unlink(name, dir_fd=descriptor)
        os.close(descriptor)
        remove_created_dirs(missing)
        raise
    os.close(descriptor)
    print(json.dumps({"ok": True, "vault": root.relative_to(repo_root()).as_posix(), "metadata": metadata}, indent=2))


def command_add(args: argparse.Namespace) -> None:
    target = clean_name(args.target, "target")
    finding_id = clean_name(args.finding_id, "finding_id")
    if fcntl is None or not hasattr(os, 'O_DIRECTORY') or not hasattr(os, 'O_NOFOLLOW'):
        fail("safe evidence locking is unavailable on this platform")
    descriptor = open_vault_dir(target, finding_id, create=False)
    try:
        lock_vault(descriptor)
        command_add_locked(args, descriptor)
    finally:
        os.close(descriptor)


def lock_vault(descriptor: int) -> None:
    if fcntl is None:
        fail("safe evidence locking is unavailable on this platform")
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
    except OSError:
        fail("could not lock evidence vault")


def remove_created(directory_fd: int, name: str, expected: os.stat_result | None) -> None:
    if expected is None:
        return
    try:
        current = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        if (current.st_dev, current.st_ino) == (expected.st_dev, expected.st_ino):
            os.unlink(name, dir_fd=directory_fd)
    except OSError:
        pass


def read_vault_metadata(directory_fd: int) -> dict[str, Any]:
    try:
        metadata_fd = os.open("metadata.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
        with os.fdopen(metadata_fd, encoding="utf-8") as source_metadata:
            if not stat.S_ISREG(os.fstat(source_metadata.fileno()).st_mode):
                fail("evidence vault metadata is invalid or unsafe")
            metadata = json.load(source_metadata)
    except (OSError, UnicodeError, json.JSONDecodeError):
        fail("evidence vault metadata is invalid or unsafe")
    if not isinstance(metadata, dict):
        fail("metadata.json must be an object")
    return metadata


def publish_metadata(directory_fd: int, metadata: dict[str, Any], artifact: str | None = None,
                     artifact_stat: os.stat_result | None = None) -> None:
    temp_name = f".metadata-{secrets.token_hex(16)}.tmp"
    temp_stat = None
    try:
        temp_fd = os.open(temp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory_fd)
        temp_stat = os.fstat(temp_fd)
        with os.fdopen(temp_fd, "w", encoding="utf-8") as output:
            output.write(json.dumps(metadata, indent=2, sort_keys=True) + "\n")
        os.replace(temp_name, "metadata.json", src_dir_fd=directory_fd, dst_dir_fd=directory_fd)
    except OSError:
        remove_created(directory_fd, temp_name, temp_stat)
        if artifact is not None:
            remove_created(directory_fd, artifact, artifact_stat)
        fail("could not publish evidence metadata")


def command_add_locked(args: argparse.Namespace, directory_fd: int) -> None:
    target = clean_name(args.target, "target")
    finding_id = clean_name(args.finding_id, "finding_id")
    source = safe_source(args.file)
    enforce_size_limit(source)
    root = vault_dir(target, finding_id)
    metadata = read_vault_metadata(directory_fd)
    evidence = metadata.setdefault("evidence", [])
    if not isinstance(evidence, list):
        fail("metadata evidence must be an array")
    stem = re.sub(r"[^A-Za-z0-9._-]+", "-", source.stem).strip(".-_") or args.kind
    suffix = re.sub(r"[^A-Za-z0-9.]", "", source.suffix)[:24]
    count = 1
    dest_stat = None
    while True:
        dest_name = f"{args.kind}-{stem}{'-' + str(count) if count > 1 else ''}{suffix}"
        try:
            with source.open("rb") as src, os.fdopen(os.open(dest_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory_fd), "wb") as dst:
                dest_stat = os.fstat(dst.fileno())
                remaining = max_evidence_bytes()
                while chunk := src.read(min(65536, remaining + 1)):
                    if len(chunk) > remaining:
                        raise ValueError("evidence file exceeds size limit")
                    dst.write(chunk)
                    remaining -= len(chunk)
                dst.flush()
                if hasattr(os, "listxattr"):
                    try:
                        names = os.listxattr(src.fileno())
                    except OSError:
                        names = []
                    for name in names:
                        try:
                            os.setxattr(dst.fileno(), name, os.getxattr(src.fileno(), name))
                        except OSError:
                            continue  # Match copy2's best-effort attribute handling.
                source_stat = os.fstat(src.fileno())
                os.fchmod(dst.fileno(), source_stat.st_mode & 0o600)
                os.utime(dst.fileno(), ns=(source_stat.st_atime_ns, source_stat.st_mtime_ns))
            break
        except FileExistsError:
            count += 1
        except (OSError, ValueError):
            remove_created(directory_fd, dest_name, dest_stat)
            fail("could not safely copy evidence")
    item = {
        "kind": args.kind,
        "path": dest_name,
        "originalName": source.name,
        "description": args.description or "",
        "addedAt": iso_now(),
    }
    evidence.append(item)
    metadata["updatedAt"] = iso_now()
    temp_name = f".metadata-{secrets.token_hex(16)}.tmp"
    temp_stat = None
    try:
        temp_fd = os.open(temp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory_fd)
        temp_stat = os.fstat(temp_fd)
        with os.fdopen(temp_fd, "w", encoding="utf-8") as output:
            output.write(json.dumps(metadata, indent=2, sort_keys=True) + "\n")
        os.replace(temp_name, "metadata.json", src_dir_fd=directory_fd, dst_dir_fd=directory_fd)
    except OSError:
        remove_created(directory_fd, temp_name, temp_stat)
        remove_created(directory_fd, dest_name, dest_stat)
        fail("could not publish evidence metadata")
    print(json.dumps({"ok": True, "added": item, "vault": root.relative_to(repo_root()).as_posix()}, indent=2))


def _scan_quoted(text: str, start: int) -> int:
    """Index just past the quoted run that starts at start (start points at a quote)."""
    quote = text[start]
    index = start + 1
    while index < len(text):
        if text[index] == "\\":
            index += 2
            continue
        if text[index] == quote:
            return index + 1
        index += 1
    return len(text)


def _scan_balanced(text: str, start: int) -> int:
    """Index just past the balanced {...} or [...] run that starts at start."""
    depth = 0
    index = start
    while index < len(text):
        char = text[index]
        if char in "\"'":
            index = _scan_quoted(text, index)
            continue
        if char in "{[":
            depth += 1
        elif char in "}]":
            depth -= 1
            if depth == 0:
                return index + 1
        index += 1
    return len(text)


def redact_json_pairs(text: str) -> str:
    """Replace values of credential-named keys, keeping the surrounding text byte for byte."""
    pieces: list[str] = []
    position = 0
    for match in JSON_CREDENTIAL_KEY_PATTERN.finditer(text):
        if match.start() < position:
            continue
        index = match.end()
        while index < len(text) and text[index].isspace():
            index += 1
        if index >= len(text):
            break
        char = text[index]
        if char in "\"'":
            end = _scan_quoted(text, index)
            replacement = char + "[REDACTED]" + char
        elif char in "{[":
            end = _scan_balanced(text, index)
            replacement = '"[REDACTED]"'
        else:
            end = index
            while end < len(text) and text[end] not in ",}]" and not text[end].isspace():
                end += 1
            replacement = '"[REDACTED]"'
        pieces.append(text[position:match.end()])
        pieces.append(replacement)
        position = end
    pieces.append(text[position:])
    return "".join(pieces)


def redact_text(value: str) -> str:
    def redact_parameter(match):
        if unquote_plus(match.group(2)).lower() in CREDENTIAL_NAMES:
            return match.group(1) + match.group(2) + "=[REDACTED]"
        return match.group(0)

    value = URL_PARAMETER_PATTERN.sub(redact_parameter, value)
    value = USERINFO_PATTERN.sub(r"\1[REDACTED]@", value)
    value = BEARER_PATTERN.sub(r"\1[REDACTED]", value)
    for pattern in SECRET_PATTERNS:
        value = pattern.sub("[REDACTED]", value)
    value = EMAIL_PATTERN.sub("[REDACTED]", value)
    value = redact_json_pairs(value)
    return CREDENTIAL_PATTERN.sub(r"\1\2[REDACTED]", value)


def read_exchange(path: str) -> dict[str, Any]:
    limit = max_evidence_bytes()
    try:
        with open(path, "rb") as handle:
            raw = handle.read(limit + 1)
    except (OSError, UnicodeError, ValueError):
        fail("could not read the exchange file")
    if len(raw) > limit:
        fail("exchange file too large")
    try:
        document = json.loads(raw.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError):
        fail("exchange file is not valid JSON")
    if not isinstance(document, dict):
        fail("exchange file must be an object")
    exchange = document.get("exchange", document)
    if not isinstance(exchange, dict):
        fail("exchange file must contain an exchange object")
    if set(exchange) - EXCHANGE_FIELDS:
        fail("exchange file contains unsupported fields")
    if exchange.get("skipped"):
        fail("exchange file records a skipped capture")
    required = {"request_line", "status", "final_url", "response_headers", "body_excerpt"}
    if not required <= set(exchange):
        fail("exchange file is missing required fields")
    headers = exchange["response_headers"]
    if (not isinstance(headers, dict)
            or any(not isinstance(name, str) or not isinstance(value, str) for name, value in headers.items())):
        fail("exchange response_headers must map strings to strings")
    if not isinstance(exchange["status"], int) or isinstance(exchange["status"], bool):
        fail("exchange status must be an integer")
    if not isinstance(exchange["request_line"], str) or not isinstance(exchange["final_url"], str):
        fail("exchange request_line and final_url must be strings")
    if not isinstance(exchange["body_excerpt"], str):
        fail("exchange body_excerpt must be a string")
    redacted_headers = {
        redact_text(name): "[REDACTED]" if SENSITIVE_HEADER_PATTERN.search(name) else redact_text(value)
        for name, value in headers.items()
    }
    return {
        "request_line": redact_text(exchange["request_line"]),
        "status": exchange["status"],
        "location": redact_text(exchange.get("location", "")) if isinstance(exchange.get("location", ""), str) else "",
        "final_url": redact_text(exchange["final_url"]),
        "response_headers": redacted_headers,
        "body_excerpt": redact_text(exchange["body_excerpt"]),
        "truncated": bool(exchange.get("truncated", False)),
        "replayed": bool(exchange.get("replayed", False)),
    }


def command_import_exchange(args: argparse.Namespace) -> None:
    target = clean_name(args.target, "target")
    finding_id = clean_name(args.finding_id, "finding_id")
    exchange = read_exchange(args.file)
    descriptor = open_vault_dir(target, finding_id, create=False)
    try:
        lock_vault(descriptor)
        metadata = read_vault_metadata(descriptor)
        evidence = metadata.setdefault("evidence", [])
        if not isinstance(evidence, list):
            fail("metadata evidence must be an array")
        payload = {
            "source": "Claude-BugHunter/engine/verifier.py",
            "importedAt": iso_now(),
            "redacted": True,
            "redactionNote": "Redaction is best effort and incomplete; evidence was altered.",
            "exchange": exchange,
        }
        dest_name = f"exchange-{secrets.token_hex(8)}.json"
        dest_stat = None
        try:
            with os.fdopen(os.open(dest_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                   0o600, dir_fd=descriptor), "w", encoding="utf-8") as output:
                dest_stat = os.fstat(output.fileno())
                output.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
        except OSError:
            remove_created(descriptor, dest_name, dest_stat)
            fail("could not write the exchange evidence")
        item = {
            "kind": "note",
            "path": dest_name,
            "originalName": "exchange.json",
            "description": "Redacted captured exchange (unverified).",
            "addedAt": iso_now(),
        }
        evidence.append(item)
        metadata["updatedAt"] = iso_now()
        publish_metadata(descriptor, metadata, dest_name, dest_stat)
    finally:
        os.close(descriptor)
    print(json.dumps({"ok": True, "added": item,
                      "vault": vault_dir(target, finding_id).relative_to(repo_root()).as_posix(),
                      "warning": "Redaction is best effort and incomplete; the stored evidence was altered."},
                     indent=2))


def command_list(args: argparse.Namespace) -> None:
    target = clean_name(args.target, "target")
    finding_id = clean_name(args.finding_id, "finding_id")
    root = vault_dir(target, finding_id)
    descriptor = open_vault_dir(target, finding_id, create=False)
    try:
        metadata = read_vault_metadata(descriptor)
    finally:
        os.close(descriptor)
    print(json.dumps({"ok": True, "vault": root.relative_to(repo_root()).as_posix(), "metadata": metadata}, indent=2))


def main() -> None:
    parser = argparse.ArgumentParser(description="Create and manage a finding evidence vault.")
    sub = parser.add_subparsers(dest="command", required=True)
    init = sub.add_parser("init", help="Create a new vault; refuse an existing directory without changing it.")
    init.add_argument("target")
    init.add_argument("finding_id")
    init.add_argument("--title", required=True)
    init.add_argument("--severity", required=True)
    init.add_argument("--type", required=True)
    init.add_argument("--endpoint", required=True)
    init.set_defaults(func=command_init)

    add = sub.add_parser("add")
    add.add_argument("target")
    add.add_argument("finding_id")
    add.add_argument("--file", required=True)
    add.add_argument("--kind", required=True, choices=sorted(KINDS))
    add.add_argument("--description", default="")
    add.set_defaults(func=command_add)

    import_parser = sub.add_parser("import-exchange", help="Store a redacted captured exchange in a vault.")
    import_parser.add_argument("target")
    import_parser.add_argument("finding_id")
    import_parser.add_argument("--file", required=True)
    import_parser.set_defaults(func=command_import_exchange)

    list_cmd = sub.add_parser("list")
    list_cmd.add_argument("target")
    list_cmd.add_argument("finding_id")
    list_cmd.set_defaults(func=command_list)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
