#!/usr/bin/env python3
"""Offline best-effort privacy scrubber for mongod log files.

This utility never connects to a deployment, Atlas or a database. Its stamp binds the output
bytes to a sidecar manifest; it is not a cryptographic identity signature and
cannot guarantee detection of every organization-specific sensitive value.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import ipaddress
import json
import os
import re
import sys
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, TextIO

VERSION = "2.1.0"
# Older sanitizer versions whose watermark is still accepted, with a warning.
LEGACY_ACCEPTED_VERSIONS = {
    "2.0.0": ("sanitizer 2.0.0 output: 64-character queryShapeHash values were collapsed and "
              "appName values were not aliased, so per-shape and per-app analysis may be incomplete; "
              "re-sanitize with the current script for full shape analysis"),
}
ACCEPTED_VERSIONS = {VERSION, *LEGACY_ACCEPTED_VERSIONS}
# Server-computed shape/plan hashes are not query literals; keep them so shapes stay distinct.
HASH_KEYS = {"queryShapeHash", "planCacheShapeHash", "queryHash", "planCacheKey"}
HASH_VALUE_RE = re.compile(r"[0-9A-Fa-f]{8,64}")
# Client-reported application names identify customer apps/environments; alias them.
APP_KEYS = {"appname", "applicationname"}
STAMP_ID = "ATLAS_LOGS_CLEANSED_V2"
STAMP_SCHEMA = 2
# In-band watermark: the first line of every cleansed file is a single JSON object
# with exactly this key. It travels with the file (and with pasted text), so the
# skill can tell sanitized from unsanitized evidence even without the sidecar.
WATERMARK_KEY = "atlasLogCleansingWatermark"
REFUSAL_MESSAGE = (
    "NOT SANITIZED. Please run the sanitized script before any log analysis: "
    "python3 scripts/sanitize_mongod_logs.py <INPUT> --output <INPUT>.cleansed.jsonl "
    "(or several related files with --output-dir <DIR>), then provide the cleansed output."
)
SUPPORTED_SUFFIXES = (".jsonl", ".log", ".txt", ".gz")

SECRET_KEY = re.compile(r"(?i)(?:password|passwd|pwd|secret|token|credential|authorization|api.?key|access.?key|private.?key|cookie|signature|jwt)")
USER_KEY = re.compile(r"(?i)(?:^|[^a-z])(?:user(name|id)?|principal|actor|account|email|e.?mail)(?:$|[^a-z])")
ADDRESS_KEY = re.compile(r"(?i)(?:^|[^a-z])(?:ip|remote|address|peer|source.?address|client.?address|source.?ip|client.?ip)(?:$|[^a-z])")
HOST_KEY = re.compile(r"(?i)(?:^|[^a-z])(?:host(name)?|server.?host|node.?name|endpoint)(?:$|[^a-z])")
NAMESPACE_KEY = re.compile(r"(?i)^(?:ns|namespace|collection(name)?|database(name)?|db)$")
IDENTIFIER_KEY = re.compile(r"(?i)(?:connection.?id|session.?id|request.?id|operation.?id|tenant.?id|trace.?id|correlation.?id|lsid)")
QUERY_KEYS = {"filter", "pipeline", "query", "command", "updates", "update", "deletes", "delete", "insert", "documents", "fullDocument", "documentKey", "criteria", "$query"}
QUERY_COLLECTION_KEYS = {"find", "aggregate", "insert", "update", "delete", "collMod", "findAndModify"}
QUERY_NUMERIC_SAFE_KEYS = {"$limit", "$skip", "limit", "skip", "batchSize", "maxTimeMS", "maxAwaitTimeMS", "allowDiskUse"}

URI_RE = re.compile(r"(?i)mongodb(?:\+srv)?://[^\s\"']+")
EMAIL_RE = re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b")
IPV4_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?![\w.])")
IPV6_RE = re.compile(r"(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![\w:])")
UUID_RE = re.compile(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")
QUERY_TAIL_RE = re.compile(r"(?i)\b(filter|query|pipeline|command|criteria)\s*[:=]\s*(?:\{|\[).*$")
SECRET_ASSIGN_RE = re.compile(r"(?i)\b(password|passwd|pwd|secret|token|credential|authorization|api.?key|access.?key|private.?key|cookie|signature|jwt)\b(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;]+)")
USER_ASSIGN_RE = re.compile(r"(?i)\b(username|user|principal|actor|email)\b(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;]+)")
OPAQUE_RE = re.compile(r"\b[A-Za-z0-9_-]{40,}\b")
QUERY_KEYS_LOWER = {k.lower() for k in QUERY_KEYS}
SECRET_WORDS = ("password", "passwd", "pwd", "secret", "token", "credential", "authorization", "key", "cookie", "signature", "jwt")
USER_WORDS = ("username", "user", "principal", "actor", "email")
QUERY_WORDS = ("filter", "query", "pipeline", "command", "criteria")
URI_CREDENTIAL_RE = re.compile(r"(?i)mongodb(?:\+srv)?://[^\s:@/]+:[^\s@/]+@")
QUERY_ASSIGN_RE = re.compile(r"(?i)\b(?:filter|query|pipeline|command|criteria)\s*[:=]\s*(?:\{|\[)")
DOC_NET_V4 = ipaddress.ip_network("192.0.2.0/24")
DOC_NET_V6 = ipaddress.ip_network("2001:db8::/32")


class AliasBook:
    """Stable, bounded in-run aliases; raw values are never written to output."""
    MAX_PER_CATEGORY = 10000

    def __init__(self) -> None:
        self.values: dict[tuple[str, str], str] = {}
        self.counts: dict[str, int] = {}
        self.key_cache: dict[str, str] = {}  # sanitized JSON keys; aliases are stable within a run

    def alias(self, category: str, raw: Any) -> str:
        value = str(raw)
        key = (category, value)
        if key in self.values:
            return self.values[key]
        number = self.counts.get(category, 0) + 1
        if number > self.MAX_PER_CATEGORY:
            return f"SYNTHETIC_{category.upper()}_OTHER"
        self.counts[category] = number
        if category == "email":
            alias = f"user-{number:04d}@example.invalid"
        elif category == "ip":
            alias = f"192.0.2.{((number - 1) % 254) + 1}"
        elif category == "ipv6":
            alias = f"2001:db8::{number:x}"
        elif category == "host":
            alias = f"synthetic-host-{number:04d}.invalid"
        elif category == "namespace":
            alias = f"synthetic_db_{number:04d}.synthetic_collection_{number:04d}"
        elif category == "connection":
            alias = f"synthetic-connection-{number:04d}"
        elif category == "user":
            alias = f"synthetic-user-{number:04d}"
        elif category == "secret":
            alias = f"SYNTHETIC_SECRET_{number:04d}"
        elif category == "id":
            alias = f"synthetic-id-{number:04d}"
        elif category == "app":
            alias = f"synthetic-app-{number:04d}"
        elif category == "collection":
            alias = f"synthetic_collection_{number:04d}"
        elif category == "database":
            alias = f"synthetic_db_{number:04d}"
        else:
            alias = f"SYNTHETIC_VALUE_{number:04d}"
        self.values[key] = alias
        return alias


_CATEGORY_CACHE: dict[str, str | None] = {}


def category_for_key(key: str) -> str | None:
    try:
        return _CATEGORY_CACHE[key]
    except KeyError:
        pass
    result = _category_for_key(key)
    if len(_CATEGORY_CACHE) < 50000:
        _CATEGORY_CACHE[key] = result
    return result


def _category_for_key(key: str) -> str | None:
    if key.lower() in APP_KEYS:
        return "app"
    if SECRET_KEY.search(key):
        return "secret"
    if USER_KEY.search(key):
        return "email" if "mail" in key.lower() else "user"
    if ADDRESS_KEY.search(key):
        return "ip"
    if HOST_KEY.search(key):
        return "host"
    if NAMESPACE_KEY.fullmatch(key):
        return "namespace" if key.lower() in {"ns", "namespace"} else "database" if key.lower() in {"db", "database", "databasename"} else "collection"
    if IDENTIFIER_KEY.search(key):
        return "id"
    if key.lower() in {"connection", "connectionstring", "uri", "mongodburi"}:
        return "connection"
    return None


def _synthetic_or_alias(text: str, category: str) -> bool:
    return text.lower().startswith(("synthetic-", "synthetic_", "user-", "192.0.2.")) or "<redacted" in text.lower()


def sanitize_text(value: str, aliases: AliasBook) -> str:
    """Redact common PII/secrets in prose; conservatively drop query-bearing tails.

    Each regex runs only when a literal it requires is present, so output is identical
    to running every regex but common short strings skip most of the work.
    """
    text = value
    low = text.lower()
    if "mongodb" in low:
        text = URI_RE.sub("<SYNTHETIC_CONNECTION_URI>", text)
    if ("{" in text or "[" in text) and any(word in low for word in QUERY_WORDS):
        text = QUERY_TAIL_RE.sub(lambda m: f"{m.group(1)}=<SYNTHETIC_QUERY_REDACTED>", text)
    has_assign = ":" in text or "=" in text
    if has_assign and any(word in low for word in SECRET_WORDS):
        def secret_sub(match: re.Match[str]) -> str:
            return f"{match.group(1)}{match.group(2)}{aliases.alias('secret', match.group(3))}"
        text = SECRET_ASSIGN_RE.sub(secret_sub, text)
    if has_assign and any(word in low for word in USER_WORDS):
        def user_sub(match: re.Match[str]) -> str:
            return f"{match.group(1)}{match.group(2)}{aliases.alias('user', match.group(3))}"
        text = USER_ASSIGN_RE.sub(user_sub, text)
    if "@" in text:
        def email_sub(match: re.Match[str]) -> str:
            raw = match.group(0)
            return raw if _synthetic_or_alias(raw, "email") else aliases.alias("email", raw)
        text = EMAIL_RE.sub(email_sub, text)
    if "." in text:
        def ipv4_sub(match: re.Match[str]) -> str:
            raw = match.group(0)
            address, sep, port = raw.partition(":")
            try:
                ip = ipaddress.ip_address(address)
            except ValueError:
                return "<SYNTHETIC_INVALID_ADDRESS>"
            if ip in DOC_NET_V4:
                return raw
            return aliases.alias("ip", address) + (f":{port}" if sep else "")
        text = IPV4_RE.sub(ipv4_sub, text)
    if text.count(":") >= 2:
        def ipv6_sub(match: re.Match[str]) -> str:
            raw = match.group(0)
            try:
                ip = ipaddress.ip_address(raw)
            except ValueError:
                return raw
            if ip in DOC_NET_V6:
                return raw
            return aliases.alias("ipv6", raw)
        text = IPV6_RE.sub(ipv6_sub, text)
    if text.count("-") >= 4:
        text = UUID_RE.sub(lambda m: aliases.alias("id", m.group(0)), text)
    if len(text) >= 40:
        text = OPAQUE_RE.sub(lambda m: "SYNTHETIC_OPAQUE_VALUE", text)
    return text


def sanitize_value(value: Any, aliases: AliasBook, key: str = "", query_mode: bool = False) -> Any:
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for raw_key, child in value.items():
            child_key = str(raw_key)
            # Dynamic keys can themselves be identifiers (e.g. email-keyed maps).
            safe_key = aliases.key_cache.get(child_key)
            if safe_key is None:
                safe_key = sanitize_text(child_key, aliases)
                if len(aliases.key_cache) < 50000:
                    aliases.key_cache[child_key] = safe_key
            child_category = category_for_key(child_key)
            if child_category is None and child_key == "name" and key.lower() == "application":
                child_category = "app"  # client metadata: doc.application.name
            if child_key in HASH_KEYS and isinstance(child, str) and HASH_VALUE_RE.fullmatch(child):
                out[safe_key] = child
                continue
            if child_category == "secret" and child is not None:
                out[safe_key] = aliases.alias("secret", child if isinstance(child, (str, int, float, bool)) else "structured-secret")
            elif child_category and child is not None and not isinstance(child, (dict, list)):
                out[safe_key] = aliases.alias(child_category, child)
            elif query_mode or child_key in QUERY_KEYS or child_key.lower() in QUERY_KEYS_LOWER:
                out[safe_key] = sanitize_value(child, aliases, child_key, True)
            else:
                out[safe_key] = sanitize_value(child, aliases, child_key, False)
        return out
    if isinstance(value, list):
        return [sanitize_value(item, aliases, key, query_mode) for item in value]
    if value is None:
        return None
    if query_mode:
        if key in QUERY_NUMERIC_SAFE_KEYS and isinstance(value, (int, float, bool)):
            return value
        if isinstance(value, bool):
            return False
        if isinstance(value, (int, float)):
            return 0
        if isinstance(value, str):
            if key in QUERY_COLLECTION_KEYS:
                return aliases.alias("collection", value)
            if key == "$db":
                return aliases.alias("database", value)
            return aliases.alias("query-value", value)
        return "SYNTHETIC_QUERY_VALUE"
    if isinstance(value, str):
        category = category_for_key(key)
        if category:
            return aliases.alias(category, value)
        return sanitize_text(value, aliases)
    return value


def iter_input(path: Path) -> Iterable[str]:
    opener = gzip.open if path.suffix.lower() == ".gz" else open
    with opener(path, "rt", encoding="utf-8", errors="replace", newline="") as stream:
        yield from stream


def scrub_line(line: str, aliases: AliasBook) -> tuple[str, bool]:
    ending = "\n" if line.endswith("\n") else ""
    body = line[:-1] if ending else line
    if body.endswith("\r"):
        ending = "\r\n" if ending else "\r"
        body = body[:-1]
    try:
        parsed = json.loads(body)
    except (json.JSONDecodeError, TypeError):
        return sanitize_text(body, aliases) + ending, False
    cleaned = sanitize_value(parsed, aliases)
    return json.dumps(cleaned, ensure_ascii=False, separators=(",", ":")) + ending, True


def residual_findings(text: str) -> int:
    """Count high-confidence patterns only; this is not a complete PII detector."""
    findings = 0
    low = text.lower()
    if "mongodb" in low and URI_CREDENTIAL_RE.search(text):
        findings += 1
    if "@" in text:
        for match in EMAIL_RE.finditer(text):
            if not match.group(0).lower().endswith("@example.invalid"):
                findings += 1
    if "." in text:
        for match in IPV4_RE.finditer(text):
            candidate = match.group(0).split(":", 1)[0]
            if candidate.startswith("192.0.2."):
                last = candidate[8:]
                if last.isdigit() and int(last) <= 255 and (last == "0" or not last.startswith("0")):
                    continue
            try:
                if ipaddress.ip_address(candidate) not in DOC_NET_V4:
                    findings += 1
            except ValueError:
                findings += 1
    has_assign = ":" in text or "=" in text
    if has_assign and any(word in low for word in SECRET_WORDS):
        for match in SECRET_ASSIGN_RE.finditer(text):
            if not re.search(r"(?i)(SYNTHETIC_|<redacted|<synthetic)", match.group(3)):
                findings += 1
    if has_assign and any(word in low for word in USER_WORDS):
        for match in USER_ASSIGN_RE.finditer(text):
            if not re.search(r"(?i)(SYNTHETIC_|synthetic-user-|user-\d+@example\.invalid|<redacted)", match.group(3)):
                findings += 1
    if ("{" in text or "[" in text) and any(word in low for word in QUERY_WORDS) and QUERY_ASSIGN_RE.search(text):
        findings += 1
    return findings


class CanonicalBodyHasher:
    """Hash body lines in a whitespace-stable form.

    Line endings (LF/CRLF), trailing spaces/tabs, and trailing blank lines are
    normalized so a verified file still verifies after copy/paste, but any change
    to line content changes the digest.
    """

    def __init__(self) -> None:
        self.digest = hashlib.sha256()
        self.started = False
        self.pending_blank = 0
        self.lines = 0

    def add(self, line: str) -> None:
        content = line.rstrip("\r\n").rstrip(" \t\r")
        self.lines += 1
        if not content:
            self.pending_blank += 1
            return
        separators = self.pending_blank + (1 if self.started else 0)
        self.digest.update(b"\n" * separators)
        self.digest.update(content.encode("utf-8"))
        self.started = True
        self.pending_blank = 0

    def hexdigest(self) -> str:
        return self.digest.hexdigest()


def parse_watermark_line(line: str) -> dict[str, Any] | None:
    """Return watermark metadata if LINE is a watermark header, else None."""
    candidate = line.lstrip("\ufeff").strip()
    if not candidate.startswith("{") or WATERMARK_KEY not in candidate:
        return None
    try:
        value = json.loads(candidate)
    except json.JSONDecodeError:
        return None
    if isinstance(value, dict) and set(value) == {WATERMARK_KEY} and isinstance(value[WATERMARK_KEY], dict):
        return value[WATERMARK_KEY]
    return None


def open_text(path: Path):
    opener = gzip.open if path.name.lower().endswith(".gz") else open
    return opener(path, "rt", encoding="utf-8", errors="replace", newline="")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def default_stamp_path(output: Path) -> Path:
    return Path(str(output) + ".stamp.json")


def _check_watermark_fields(mark: dict[str, Any]) -> str | None:
    if mark.get("stamp") != STAMP_ID or mark.get("schema_version") != STAMP_SCHEMA:
        return "watermark identifier/schema is not recognized (older or foreign sanitizer output)"
    if mark.get("sanitizer") not in ("sanitize_mongod_logs.py", "sanitize_atlas_logs.py") or mark.get("sanitizer_version") not in ACCEPTED_VERSIONS:
        return "watermark was not produced by the recognized sanitizer version"
    batch_id = mark.get("batch_id")
    batch_index = mark.get("batch_index")
    batch_count = mark.get("batch_count")
    if not isinstance(batch_id, str) or not re.fullmatch(r"[0-9a-f]{32}", batch_id):
        return "watermark has invalid batch metadata"
    if not isinstance(batch_index, int) or not isinstance(batch_count, int) or batch_count < 1 or not 1 <= batch_index <= batch_count:
        return "watermark has invalid batch metadata"
    if not isinstance(mark.get("body_sha256"), str) or not re.fullmatch(r"[0-9a-f]{64}", mark["body_sha256"]):
        return "watermark has no valid body hash"
    if mark.get("known_pattern_scan") != "passed":
        return "watermark does not record a passing residual scan"
    return None


def verify_cleansed(output: Path, stamp_path: Path | None = None) -> tuple[bool, str, dict[str, Any] | None]:
    """Verify the in-band watermark, body hash, optional sidecar, and residual scan.

    Returns (is_sanitized, detail, watermark_metadata).
    """
    if not output.is_file():
        return False, "file is missing or not a regular file", None
    mark: dict[str, Any] | None = None
    hasher = CanonicalBodyHasher()
    residuals = 0
    try:
        with open_text(output) as stream:
            first = stream.readline()
            mark = parse_watermark_line(first)
            if mark is None:
                return False, "no sanitization watermark found on the first line", None
            for line in stream:
                hasher.add(line)
                residuals += residual_findings(line)
    except (OSError, EOFError, gzip.BadGzipFile):
        return False, "cannot read file for watermark verification", None
    problem = _check_watermark_fields(mark)
    if problem:
        return False, problem, None
    if mark["body_sha256"] != hasher.hexdigest():
        return False, "watermark body hash does not match the content (edited, truncated, or concatenated after sanitization)", None
    sidecar = stamp_path or default_stamp_path(output)
    sidecar_note = "sidecar not present (optional)"
    if sidecar.is_file():
        try:
            with sidecar.open("r", encoding="utf-8") as stream:
                manifest = json.load(stream)
        except (OSError, json.JSONDecodeError):
            return False, "stamp sidecar is unreadable or invalid JSON", None
        if not isinstance(manifest, dict) or manifest.get("stamp") != STAMP_ID:
            return False, "stamp sidecar identifier is not recognized", None
        if manifest.get("batch_id") != mark.get("batch_id") or manifest.get("body_sha256") != mark.get("body_sha256"):
            return False, "stamp sidecar does not belong to this watermarked file", None
        try:
            if manifest.get("output_sha256") != sha256_file(output) or manifest.get("output_bytes") != output.stat().st_size:
                return False, "stamp sidecar does not match these exact file bytes", None
        except OSError:
            return False, "cannot hash file for sidecar verification", None
        sidecar_note = "sidecar exact-byte hash matched"
    elif stamp_path is not None:
        return False, "requested stamp sidecar is missing", None
    if residuals:
        return False, f"known-pattern residual scan found {residuals} possible sensitive value(s)", None
    legacy = LEGACY_ACCEPTED_VERSIONS.get(str(mark.get("sanitizer_version")))
    legacy_note = f"; WARNING: {legacy}" if legacy else ""
    return True, (f"watermark verified; body hash matched; {sidecar_note}; known-pattern scan passed "
                  f"(not a guarantee of complete PII detection){legacy_note}"), mark


def verify_cleansed_file(output: Path, stamp_path: Path | None = None) -> tuple[bool, str]:
    """Backward-compatible wrapper returning (is_sanitized, detail)."""
    ok, detail, _mark = verify_cleansed(output, stamp_path)
    return ok, detail


def _temporary_path(parent: Path, prefix: str) -> Path:
    fd, raw = tempfile.mkstemp(prefix=prefix, dir=str(parent))
    os.close(fd)
    return Path(raw)


def _write_no_clobber(temp_path: Path, destination: Path) -> None:
    # Hard-link creation is atomic and fails rather than overwriting an existing file.
    os.link(temp_path, destination)
    temp_path.unlink()


def sanitize_file(
    source: Path,
    output: Path,
    stamp_path: Path | None = None,
    aliases: AliasBook | None = None,
    batch_id: str | None = None,
    batch_index: int = 1,
    batch_count: int = 1,
    progress: Callable[[int], None] | None = None,
) -> dict[str, Any]:
    source = source.resolve()
    output = output.resolve()
    stamp_file = (stamp_path or default_stamp_path(output)).resolve()
    if not source.is_file():
        raise ValueError("input file does not exist or is not a regular file")
    if not source.name.lower().endswith(SUPPORTED_SUFFIXES):
        raise ValueError("unsupported input extension; use .jsonl, .log, .txt, or .gz")
    if source == output or source == stamp_file or output == stamp_file:
        raise ValueError("input, cleansed output, and stamp paths must be distinct")
    if output.exists() or stamp_file.exists():
        raise FileExistsError("refusing to overwrite an existing output or stamp")
    output.parent.mkdir(parents=True, exist_ok=True)
    stamp_file.parent.mkdir(parents=True, exist_ok=True)
    if output.parent != stamp_file.parent:
        raise ValueError("output and stamp must be in the same directory for safe packaging")

    aliases = aliases or AliasBook()
    batch_id = batch_id or uuid.uuid4().hex
    if not re.fullmatch(r"[0-9a-f]{32}", batch_id) or batch_count < 1 or not 1 <= batch_index <= batch_count:
        raise ValueError("invalid sanitizer batch metadata")
    temp_body = _temporary_path(output.parent, ".mongod-body-")
    temp_output = _temporary_path(output.parent, ".mongod-cleansed-")
    temp_stamp: Path | None = None
    lines = json_lines = plain_lines = residuals = 0
    hasher = CanonicalBodyHasher()
    try:
        with temp_body.open("w", encoding="utf-8", newline="") as body:
            for line in iter_input(source):
                if parse_watermark_line(line) is not None:
                    # Never nest or trust an old watermark; this run issues a new one.
                    continue
                cleaned, was_json = scrub_line(line, aliases)
                body.write(cleaned)
                hasher.add(cleaned)
                residuals += residual_findings(cleaned)
                lines += 1
                json_lines += int(was_json)
                plain_lines += int(not was_json)
                if progress is not None and lines % 25000 == 0:
                    progress(lines)
        if residuals:
            raise ValueError(f"known-pattern residual scan found {residuals} possible sensitive value(s); no output or stamp was published")
        created = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        watermark = {
            "stamp": STAMP_ID,
            "schema_version": STAMP_SCHEMA,
            "sanitizer": "sanitize_mongod_logs.py",
            "sanitizer_version": VERSION,
            "batch_id": batch_id,
            "batch_index": batch_index,
            "batch_count": batch_count,
            "created_utc": created,
            "body_sha256": hasher.hexdigest(),
            "body_lines": lines,
            "known_pattern_scan": "passed",
            "notice": "SANITIZED by sanitize_mongod_logs.py (best-effort). Editing any line below invalidates this watermark.",
        }
        writer = gzip.open if output.suffix.lower() == ".gz" else open
        with writer(temp_output, "wt", encoding="utf-8", newline="") as sink, temp_body.open("r", encoding="utf-8", newline="") as body:
            sink.write(json.dumps({WATERMARK_KEY: watermark}, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n")
            for chunk in iter(lambda: body.read(1024 * 1024), ""):
                sink.write(chunk)
        manifest = dict(watermark)
        manifest.update({
            "output_sha256": sha256_file(temp_output),
            "output_bytes": temp_output.stat().st_size,
            "lines_processed": lines,
            "json_lines_sanitized": json_lines,
            "plain_text_lines_sanitized": plain_lines,
            "scope_note": "Best-effort known-pattern scrub; the watermark and sidecar bind content to this manifest but are not a signature or proof that all sensitive data was detected.",
        })
        temp_stamp = _temporary_path(stamp_file.parent, ".mongod-stamp-")
        with temp_stamp.open("w", encoding="utf-8", newline="\n") as stream:
            json.dump(manifest, stream, ensure_ascii=False, sort_keys=True, indent=2)
            stream.write("\n")
        _write_no_clobber(temp_output, output)
        try:
            _write_no_clobber(temp_stamp, stamp_file)
        except Exception:
            output.unlink(missing_ok=True)
            raise
        return manifest
    finally:
        temp_body.unlink(missing_ok=True)
        temp_output.unlink(missing_ok=True)
        if temp_stamp is not None:
            temp_stamp.unlink(missing_ok=True)


def sanitize_batch(sources: list[Path], output_dir: Path,
                   progress: Callable[[int, int], None] | None = None) -> list[dict[str, Any]]:
    """Sanitize several log files with one bounded alias map for safe cross-file correlation."""
    if not sources:
        raise ValueError("provide at least one input file")
    output_dir = output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    aliases = AliasBook()
    batch_id = uuid.uuid4().hex
    created: list[tuple[Path, Path]] = []
    results: list[dict[str, Any]] = []
    try:
        for index, source in enumerate(sources, 1):
            source_name = source.name.lower()
            suffix = ".gz" if source_name.endswith(".gz") else Path(source_name).suffix
            if suffix not in {".jsonl", ".log", ".txt", ".gz"}:
                suffix = ".log"
            output = output_dir / f"input-{index:03d}.cleansed{suffix}"
            stamp = default_stamp_path(output)
            manifest = sanitize_file(
                source,
                output,
                aliases=aliases,
                batch_id=batch_id,
                batch_index=index,
                batch_count=len(sources),
                progress=(lambda n, i=index: progress(i, n)) if progress is not None else None,
            )
            created.append((output, stamp))
            results.append({
                "output": str(output),
                "stamp": str(stamp),
                "lines_processed": manifest["lines_processed"],
                "json_lines_sanitized": manifest["json_lines_sanitized"],
                "plain_text_lines_sanitized": manifest["plain_text_lines_sanitized"],
                "output_sha256": manifest["output_sha256"],
            })
        return results
    except Exception:
        for output, stamp in created:
            output.unlink(missing_ok=True)
            stamp.unlink(missing_ok=True)
        raise


def make_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Offline, best-effort PII/sensitive-value scrubber for mongod logs.",
        epilog=("Single file: sanitize_mongod_logs.py ./logs.jsonl.gz --output ./logs.cleansed.jsonl\n"
                "Related files: sanitize_mongod_logs.py ./mongos.log ./shard.log --output-dir ./cleansed/\n"
                "Each cleansed file starts with a one-line JSON watermark header; a .stamp.json sidecar is also written.\n"
                "Check any file: sanitize_mongod_logs.py --verify ./logs.cleansed.jsonl\n"
                "Batch mode shares aliases across files.\n"
                "The stamp is not proof of complete PII detection."),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("inputs", nargs="*", help="one or more .jsonl, .log, .txt, or gzip-compressed logs; never modified")
    parser.add_argument("--output", "-o", type=Path, help="new cleansed output path for one input; refuses to overwrite")
    parser.add_argument("--output-dir", type=Path, help="new-per-file outputs for one batch; aliases are stable across the batch")
    parser.add_argument("--stamp-output", type=Path, help="stamp path for single-file mode (default: OUTPUT.stamp.json)")
    parser.add_argument("--verify", type=Path, metavar="FILE", help="check whether FILE carries a valid sanitization watermark (prints SANITIZED or NOT SANITIZED; exit 0/2). Read-only.")
    parser.add_argument("--stamp", type=Path, help="optional stamp sidecar path for --verify (default: FILE.stamp.json if present)")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = make_parser()
    args = parser.parse_args(argv)
    try:
        if args.verify:
            if args.inputs or args.output or args.output_dir or args.stamp_output:
                parser.error("--verify cannot be combined with input files or output options")
            valid, detail = verify_cleansed_file(args.verify, args.stamp)
            if valid:
                print(f"SANITIZED: {detail}")
                return 0
            print(f"{REFUSAL_MESSAGE} Reason: {detail}.", file=sys.stderr)
            return 2
        if args.stamp:
            parser.error("--stamp is only valid with --verify")
        if not args.inputs:
            parser.error("provide INPUT and --output, or one or more INPUT files and --output-dir")
        sources = [Path(value) for value in args.inputs]
        if args.output_dir:
            if args.output or args.stamp_output:
                parser.error("--output-dir cannot be combined with --output or --stamp-output")
            results = sanitize_batch(sources, args.output_dir)
            print(json.dumps({
                "status": "cleansed_and_stamped_batch",
                "file_count": len(results),
                "outputs": results,
                "warning": "Best-effort sanitization only; manually review the output for organization-specific or otherwise uncaught sensitive data.",
            }, ensure_ascii=False))
            return 0
        if len(sources) != 1:
            parser.error("multiple input files require --output-dir so aliases stay consistent across the batch")
        if not args.output:
            parser.error("--output is required for single-file mode")
        manifest = sanitize_file(sources[0], args.output, args.stamp_output)
        print(json.dumps({
            "status": "cleansed_and_stamped",
            "output": str(args.output),
            "stamp": str(args.stamp_output or default_stamp_path(args.output)),
            "lines_processed": manifest["lines_processed"],
            "json_lines_sanitized": manifest["json_lines_sanitized"],
            "plain_text_lines_sanitized": manifest["plain_text_lines_sanitized"],
            "warning": "Best-effort sanitization only; manually review the output for organization-specific or otherwise uncaught sensitive data.",
        }, ensure_ascii=False))
        return 0
    except (OSError, ValueError, gzip.BadGzipFile, EOFError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
