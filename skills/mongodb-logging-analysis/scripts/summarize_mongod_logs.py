#!/usr/bin/env python3
"""Offline, streaming summary for mongod JSON-lines/process log bundles.

Reads .jsonl, .log, and gzip-compressed equivalents; never connects to a deployment, Atlas or a
MongoDB server. Output excludes raw query bodies, user names, client addresses,
and namespaces unless the operator explicitly opts in to namespace labels.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import math
import random
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, TextIO

sys.path.insert(0, str(Path(__file__).resolve().parent))
from sanitize_mongod_logs import LEGACY_ACCEPTED_VERSIONS, REFUSAL_MESSAGE, parse_watermark_line, verify_cleansed

DURATION_FIELDS = (
    "durationMillis",
    "millis",
    "duration_ms",
    "elapsedMillis",
    "executionTimeMillis",
    "workingMillis",
)
METRIC_FIELDS = {
    "docs_examined": ("docsExamined", "totalDocsExamined"),
    "keys_examined": ("keysExamined", "totalKeysExamined"),
    "nreturned": ("nreturned", "nReturned", "returned"),
}
MAX_CATEGORY_KEYS = 500
MAX_MESSAGE_KEYS = 1000
RESERVOIR_SIZE = 20000


class BoundedCounter:
    """Count labels with a fixed cardinality cap and an explicit overflow bucket."""

    def __init__(self, limit: int = MAX_CATEGORY_KEYS) -> None:
        self.limit = limit
        self.counts: Counter[str] = Counter()

    def add(self, key: str) -> None:
        if key in self.counts:
            self.counts[key] += 1
        elif len(self.counts) < self.limit:
            self.counts[key] = 1
        else:
            self.counts["__other__"] += 1

    def as_dict(self) -> dict[str, int]:
        return dict(sorted(self.counts.items(), key=lambda item: (-item[1], item[0])))


class SpaceSaving:
    """Bounded approximate heavy-hitter counter for potentially dynamic messages."""

    def __init__(self, capacity: int = MAX_MESSAGE_KEYS) -> None:
        self.capacity = capacity
        self.counts: dict[str, tuple[int, int]] = {}

    def add(self, key: str) -> None:
        if key in self.counts:
            count, error = self.counts[key]
            self.counts[key] = (count + 1, error)
            return
        if len(self.counts) < self.capacity:
            self.counts[key] = (1, 0)
            return
        victim = min(self.counts, key=lambda value: (self.counts[value][0], value))
        minimum = self.counts[victim][0]
        del self.counts[victim]
        self.counts[key] = (minimum + 1, minimum)

    def top(self, limit: int) -> list[dict[str, Any]]:
        ordered = sorted(self.counts.items(), key=lambda item: (-item[1][0], item[0]))[:limit]
        return [
            {"message": key, "count_estimate": count, "count_minimum": count - error}
            for key, (count, error) in ordered
        ]


class AliasMap:
    """Replace identifiers with stable-in-run labels before serialization."""

    def __init__(self, prefix: str, capacity: int = MAX_CATEGORY_KEYS) -> None:
        self.prefix = prefix
        self.capacity = capacity
        self.labels: dict[str, str] = {}

    def alias(self, value: Any) -> str | None:
        if value is None or isinstance(value, (dict, list)):
            return None
        raw = str(value).strip()
        if not raw:
            return None
        normalized = raw.lower()
        if self.prefix == "process" and normalized in {"mongod", "mongos"}:
            return normalized
        if raw not in self.labels:
            if len(self.labels) >= self.capacity:
                return f"{self.prefix}-other"
            self.labels[raw] = f"{self.prefix}-{len(self.labels) + 1}"
        return self.labels[raw]


def walk_path(value: Any, path: tuple[str, ...]) -> Any:
    for part in path:
        if not isinstance(value, dict) or part not in value:
            return None
        value = value[part]
    return value


def first_value(objects: Iterable[dict[str, Any]], names: Iterable[str]) -> Any:
    for obj in objects:
        for name in names:
            value = obj.get(name)
            if value is not None and value != "":
                return value
    return None


def unwrap_record(value: dict[str, Any]) -> dict[str, Any]:
    """Handle a shallow common event/log/record wrapper without guessing deeply."""
    keys = ("record", "event", "log", "data", "document")
    for key in keys:
        nested = value.get(key)
        if isinstance(nested, dict) and any(
            field in nested for field in ("t", "ts", "timestamp", "s", "severity", "msg", "attr")
        ):
            return nested
    nested_message = value.get("message")
    if isinstance(nested_message, dict) and any(
        field in nested_message for field in ("t", "ts", "timestamp", "s", "severity", "msg", "attr")
    ):
        return nested_message
    return value


def get_attributes(record: dict[str, Any]) -> dict[str, Any]:
    for key in ("attr", "attributes", "attrs", "details"):
        value = record.get(key)
        if isinstance(value, dict):
            return value
    return {}


def parse_timestamp(raw: Any) -> tuple[datetime | None, str]:
    """Return UTC instant and observed source timezone label/status."""
    if isinstance(raw, dict):
        if "$date" in raw:
            raw = raw["$date"]
        elif "$numberLong" in raw:
            raw = raw["$numberLong"]
        else:
            return None, "unparseable"
    if isinstance(raw, bool) or raw is None:
        return None, "missing" if raw is None else "unparseable"
    if isinstance(raw, (int, float)):
        try:
            instant = datetime.fromtimestamp(float(raw) / 1000.0, tz=timezone.utc)
            return instant, "epoch_ms"
        except (OverflowError, OSError, ValueError):
            return None, "unparseable"
    if not isinstance(raw, str) or not raw.strip():
        return None, "unparseable"
    value = raw.strip()
    if re.fullmatch(r"-?\d{10,16}", value):
        try:
            epoch_value = int(value)
            seconds = epoch_value / 1000.0 if abs(epoch_value) >= 100_000_000_000 else float(epoch_value)
            return datetime.fromtimestamp(seconds, tz=timezone.utc), "epoch_ms" if abs(epoch_value) >= 100_000_000_000 else "epoch_s"
        except (OverflowError, OSError, ValueError):
            return None, "unparseable"
    if value.endswith(("Z", "z")):
        value = value[:-1] + "+00:00"
    try:
        instant = datetime.fromisoformat(value)
    except ValueError:
        return None, "unparseable"
    if instant.tzinfo is None:
        return None, "naive"
    offset = instant.utcoffset()
    if offset is None:
        return None, "naive"
    total_minutes = int(offset.total_seconds() // 60)
    sign = "+" if total_minutes >= 0 else "-"
    absolute = abs(total_minutes)
    label = f"{sign}{absolute // 60:02d}:{absolute % 60:02d}"
    return instant.astimezone(timezone.utc), label


def record_timestamp(record: dict[str, Any]) -> tuple[datetime | None, str]:
    paths = (
        ("t", "$date"),
        ("ts", "$date"),
        ("timestamp", "$date"),
        ("time", "$date"),
        ("date", "$date"),
        ("t",),
        ("ts",),
        ("timestamp",),
        ("time",),
        ("date",),
        ("datetime",),
        ("@timestamp",),
    )
    for path in paths:
        value = walk_path(record, path)
        if value is not None:
            return parse_timestamp(value)
    return None, "missing"


def numeric(value: Any) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        result = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(result) or result < 0:
        return None
    return result


def pick_numeric(objects: Iterable[dict[str, Any]], names: Iterable[str]) -> tuple[str | None, float | None]:
    for obj in objects:
        for name in names:
            if name in obj:
                value = numeric(obj.get(name))
                if value is not None:
                    return name, value
    return None, None


def safe_message(value: Any) -> str:
    """Make a compact label, not a command/audit payload."""
    if not isinstance(value, str):
        return "(no message)"
    text = " ".join(value.split())[:500]
    # Collapse slow-operation messages before literal scrubbing; suffixes may contain queries.
    slow = re.search(r"(?i)\b(slow\s+(?:query|operation|command))\b", text)
    if slow:
        return slow.group(1).lower()
    if text.startswith(("{", "[")) or re.search(r"(?i)\b(?:filter|pipeline|command|query)\s*[:=]", text):
        return "structured event details <redacted>"
    # Remove credentials and identity-bearing values before general normalization.
    text = re.sub(r"(?i)\bBearer\s+[^\s,;]+", "Bearer <redacted>", text)
    text = re.sub(
        r"(?i)\b(password|passwd|token|secret|api[_-]?key|username|user|remote|address|client[_-]?ip)\s*[:=]\s*([^\s,;]+)",
        r"\1=<redacted>",
        text,
    )
    text = re.sub(r"(?i)\b(username|user|principal)\s+(?:is\s+)?[^\s,;]+", r"\1 <redacted>", text)
    text = re.sub(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", "<email>", text)
    text = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b", "<ip>", text)
    text = re.sub(r"(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![\w:])", "<ip>", text)
    text = re.sub(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,}\b", "<id>", text)
    text = re.sub(r"\b[A-Za-z_][A-Za-z0-9_$-]*\.[A-Za-z_][A-Za-z0-9_$-]*(?:\.[A-Za-z0-9_$-]+)*\b", "<namespace>", text)
    # Quoted literals frequently contain query values or identifiers.
    text = re.sub(r"(['\"])(?:\\.|(?!\1).)*?\1", "<literal>", text)
    # Remove URI credentials, long opaque tokens, and numeric literal values.
    text = re.sub(r"(?i)mongodb(?:\+srv)?://[^\s]+", "<connection-uri>", text)
    text = re.sub(r"\b[A-Za-z0-9_-]{32,}\b", "<opaque>", text)
    text = re.sub(r"\b\d+(?:\.\d+)?\b", "<n>", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:240] or "(redacted message)"


def message_value(record: dict[str, Any], attrs: dict[str, Any]) -> Any:
    return first_value((record, attrs), ("msg", "message", "event", "description"))


def field_text(value: Any, allowed: re.Pattern[str]) -> str:
    if value is None or isinstance(value, (dict, list)):
        return "__unknown__"
    raw = str(value).strip()
    if not raw:
        return "__unknown__"
    if allowed.fullmatch(raw) and len(raw) <= 40:
        return raw
    return "__other__"


def percentile(values: list[float], pct: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    index = max(0, math.ceil((pct / 100.0) * len(ordered)) - 1)
    return ordered[index]


class Reservoir:
    def __init__(self, capacity: int = RESERVOIR_SIZE, seed: int = 2024) -> None:
        self.capacity = capacity
        self.random = random.Random(seed)
        self.values: list[float] = []
        self.seen = 0

    def add(self, value: float) -> None:
        self.seen += 1
        if len(self.values) < self.capacity:
            self.values.append(value)
        else:
            index = self.random.randrange(self.seen)
            if index < self.capacity:
                self.values[index] = value

    def summary(self) -> dict[str, Any]:
        return {
            "observations": self.seen,
            "sampled_observations": len(self.values),
            "sampling": "exact" if self.seen <= self.capacity else "deterministic reservoir estimate",
            "p50_ms": round(percentile(self.values, 50), 3) if self.values else None,
            "p95_ms": round(percentile(self.values, 95), 3) if self.values else None,
            "min_ms": round(min(self.values), 3) if self.values else None,
            "max_ms": round(max(self.values), 3) if self.values else None,
        }


class NumericSummary:
    def __init__(self) -> None:
        self.count = 0
        self.total = 0.0
        self.minimum: float | None = None
        self.maximum: float | None = None

    def add(self, value: float) -> None:
        self.count += 1
        self.total += value
        self.minimum = value if self.minimum is None else min(self.minimum, value)
        self.maximum = value if self.maximum is None else max(self.maximum, value)

    def as_dict(self) -> dict[str, Any]:
        return {
            "count": self.count,
            "sum": round(self.total, 3),
            "min": round(self.minimum, 3) if self.minimum is not None else None,
            "max": round(self.maximum, 3) if self.maximum is not None else None,
        }


def looks_like_operation(attrs: dict[str, Any], msg: Any) -> bool:
    low = str(msg).lower() if isinstance(msg, str) else ""
    if "slow" in low and ("query" in low or "operation" in low or "command" in low):
        return True
    if any(k in attrs for k in ("docsExamined", "keysExamined", "nreturned", "planSummary", "queryHash", "planCacheShapeHash", "queryShapeHash")):
        return True
    op_type = attrs.get("type")
    if isinstance(op_type, str) and op_type.lower() in {"command", "query", "getmore", "op", "update", "insert", "delete"}:
        return True
    return False


def classify_event_signals(
    record: dict[str, Any], attrs: dict[str, Any], msg: Any, severity: str, component: str
) -> list[str]:
    """Return broad, non-exclusive triage labels; never serialize the inspected text."""
    text = str(msg).lower() if isinstance(msg, str) else ""
    code_name = first_value((attrs, record), ("atype", "eventType", "actionType", "codeName", "errName", "errorCodeName"))
    if isinstance(code_name, (str, int)):
        text += " " + str(code_name).lower()[:120]
    comp = component.upper()
    signals: list[str] = []
    if severity in {"W", "E", "F", "WARNING", "ERROR", "FATAL"}:
        signals.append("warning_error_fatal")
    if comp in {"ACCESS", "AUTH", "SASL"} or re.search(
        r"authentication|authenticate|authorization|unauthorized|authcheck|authn|authz|credential|scram|sasl", text
    ):
        signals.append("authentication_authorization")
    if comp in {"NETWORK", "ASIO", "CONNPOOL"} and re.search(
        r"connect|connection|handshake|socket|client metadata|remote operation", text
    ):
        signals.append("client_connection_activity")
    if re.search(r"tls|ssl|certificate|x509|handshake|transport encryption", text):
        signals.append("tls_transport_security")
    if re.search(r"exceededmemorylimit|queryexceededmemorylimit|memory limit|out of memory|allocation failure", text):
        signals.append("memory_limit_or_allocation")
    spill_metric = re.compile(r"(?:spills|spilledbytes|spilleddatastoragesize|spilledrecords)$", re.I)
    has_positive_spill = any(
        spill_metric.search(str(key)) and (numeric(value) or 0) > 0
        for source in (attrs, record) for key, value in source.items()
    )
    if has_positive_spill or re.search(r"spill(?:s|ed|ing)?|temporary files?", text):
        signals.append("query_disk_spill")
    if comp in {"STORAGE", "JOURNAL", "RECOVERY", "WT", "WTEVICT", "WTCHKPT", "WTCMPCT", "WTRECOV", "WTRTS", "WTSLVG"} or re.search(
        r"wiredtiger|checkpoint|eviction|journal|disk space|disk full", text
    ):
        signals.append("storage_engine_or_disk")
    if comp in {"REPL", "REPL_HB", "REPL_STATE", "ELECTION", "INITSYNC", "ROLLBACK"} or re.search(
        r"replication|election|heartbeat|step.?down|rollback|initial sync", text
    ):
        signals.append("replication_or_election")
    if comp in {"TXN", "TRANSACTION"} or re.search(r"transaction|write conflict|deadlock|lock wait", text):
        signals.append("transaction_or_contention")
    if re.search(r"startup|shutting down|shutdown|restart|recovery completed", text):
        signals.append("startup_shutdown_or_recovery")
    return signals


# ---------------------------------------------------------------------------
# Performance-pattern analysis (shapes, plan changes, waits, write latency).
# Field names follow current MongoDB slow-operation logs but vary by version;
# every field is optional and missing values are never treated as zero.
# ---------------------------------------------------------------------------
SUMMARY_SCHEMA_VERSION = 2
HEX_HASH_RE = re.compile(r"[0-9A-Fa-f]{8,64}")
SHAPE_HASH_FIELDS = (
    ("queryShapeHash", "query_shape_hash"),
    ("planCacheShapeHash", "plan_cache_shape_hash"),
    ("queryHash", "plan_cache_shape_hash"),  # pre-8.0 name for planCacheShapeHash
)
SAFE_COMMAND_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,39}")
PLAN_STAGE_RE = re.compile(r"\b([A-Z][A-Z_]{2,39})\b")
WRITE_COMMANDS = {"insert", "update", "delete", "remove", "findandmodify", "bulkwrite"}
SYNTHETIC_APP_RE = re.compile(r"synthetic-app-\d{4}")
MAX_SHAPES = 2000
SHAPE_RESERVOIR = 500
MAX_APPS_PER_SHAPE = 20
MAX_PLAN_KEYS_PER_SHAPE = 10
MAX_SHAPES_PER_MINUTE = 500
DEFAULT_BREADTH_MIN = 3
# (output name, path inside attr, divisor to milliseconds, description)
WAIT_FIELDS = (
    ("lock_wait_ms", "locks.*.timeAcquiringMicros", 1000.0, "time waiting to acquire locks"),
    ("queue_ms", "queues.*.totalTimeQueuedMicros", 1000.0, "time queued for admission/execution tickets"),
    ("storage_read_ms", "storage.data.timeReadingMicros", 1000.0, "time reading from disk into cache"),
    ("storage_cache_wait_ms", "storage.timeWaitingMicros.cache", 1000.0, "time waiting for cache space (eviction pressure)"),
    ("remote_shard_wait_ms", "remoteOpWaitMillis", 1.0, "mongos/merging-node time waiting on shards"),
    ("cpu_ms", "cpuNanos", 1_000_000.0, "CPU time consumed by the operation"),
    ("flow_control_ms", "flowControl.timeAcquiringMicros", 1000.0, "write throttled by flow control (replication lag)"),
    ("write_concern_wait_ms", "waitForWriteConcernDurationMillis", 1.0, "waiting for write concern acknowledgement"),
)


def _iso(instant: datetime | None) -> str | None:
    return instant.isoformat().replace("+00:00", "Z") if instant else None


def plan_type(plan_summary: Any) -> str | None:
    """Reduce a planSummary to stage names only (no index keys / field names)."""
    if not isinstance(plan_summary, str) or not plan_summary.strip():
        return None
    without_keys = re.sub(r"\{[^{}]*\}", " ", plan_summary)
    stages = sorted(set(PLAN_STAGE_RE.findall(without_keys)))
    return "+".join(stages)[:120] if stages else "__other__"


def shape_identity(attrs: dict[str, Any], record: dict[str, Any], op_label: str, plan: str | None) -> tuple[str, str]:
    """Return (shape_id, key_kind). Server hashes first; weak batch-local fallback otherwise."""
    for field, kind in SHAPE_HASH_FIELDS:
        value = first_value((attrs, record), (field,))
        if isinstance(value, str) and HEX_HASH_RE.fullmatch(value):
            return value.upper(), kind
    namespace = first_value((attrs, record), ("ns", "namespace"))
    basis = f"{op_label}|{plan or '-'}|{namespace if isinstance(namespace, str) else '-'}"
    return "weak-" + hashlib.sha256(basis.encode("utf-8", "replace")).hexdigest()[:16], "weak_fallback"


def operation_label(attrs: dict[str, Any]) -> str:
    command = attrs.get("command")
    if isinstance(command, dict) and command:
        first_key = next(iter(command))
        if isinstance(first_key, str) and SAFE_COMMAND_RE.fullmatch(first_key):
            return first_key
    op_type = attrs.get("type")
    if isinstance(op_type, str) and SAFE_COMMAND_RE.fullmatch(op_type):
        return op_type
    return "__unknown__"


def is_write(attrs: dict[str, Any], op_label: str) -> bool:
    if op_label.lower() in WRITE_COMMANDS:
        return True
    op_type = attrs.get("type")
    return isinstance(op_type, str) and op_type.lower() in WRITE_COMMANDS


def _sum_numeric_leaves(value: Any) -> float | None:
    if isinstance(value, dict):
        parts = [_sum_numeric_leaves(child) for child in value.values()]
        parts = [part for part in parts if part is not None]
        return sum(parts) if parts else None
    return numeric(value)


def extract_waits(attrs: dict[str, Any]) -> dict[str, float]:
    """Convert available wait/CPU fields to milliseconds; absent fields are omitted."""
    found: dict[str, float] = {}
    locks = attrs.get("locks")
    if isinstance(locks, dict):
        total = [_sum_numeric_leaves(v.get("timeAcquiringMicros")) for v in locks.values() if isinstance(v, dict)]
        total = [t for t in total if t is not None]
        if total:
            found["lock_wait_ms"] = sum(total) / 1000.0
    queues = attrs.get("queues")
    if isinstance(queues, dict):
        total = [numeric(v.get("totalTimeQueuedMicros")) for v in queues.values() if isinstance(v, dict)]
        total = [t for t in total if t is not None]
        if total:
            found["queue_ms"] = sum(total) / 1000.0
    simple = {
        "storage_read_ms": (("storage", "data", "timeReadingMicros"), 1000.0),
        "storage_cache_wait_ms": (("storage", "timeWaitingMicros", "cache"), 1000.0),
        "remote_shard_wait_ms": (("remoteOpWaitMillis",), 1.0),
        "cpu_ms": (("cpuNanos",), 1_000_000.0),
        "flow_control_ms": (("flowControl", "timeAcquiringMicros"), 1000.0),
        "write_concern_wait_ms": (("waitForWriteConcernDurationMillis",), 1.0),
    }
    for name, (path, divisor) in simple.items():
        value = numeric(walk_path(attrs, path))
        if value is not None and value >= 0:
            found[name] = value / divisor
    return found


def replan_category(reason: Any) -> str:
    """Bucket replanReason text without echoing it."""
    if not isinstance(reason, str) or not reason.strip():
        return "__unknown__"
    low = reason.lower()
    if "less efficient" in low or "works" in low:
        return "cached_plan_less_efficient_than_expected"
    if "no cached" in low or "not cached" in low:
        return "no_cached_plan"
    return "__other__"


class ShapeStats:
    def __init__(self, shape_id: str, key_kind: str, op_label: str, seed: int) -> None:
        self.shape_id = shape_id
        self.key_kind = key_kind
        self.op_labels = BoundedCounter(10)
        self.op_labels.add(op_label)
        self.count = 0
        self.over_threshold = 0
        self.total_ms = 0.0
        self.durations = Reservoir(SHAPE_RESERVOIR, seed)
        self.first_seen: datetime | None = None
        self.last_seen: datetime | None = None
        self.docs_examined = NumericSummary()
        self.keys_examined = NumericSummary()
        self.nreturned = NumericSummary()
        self.plans: dict[str, dict[str, Any]] = {}
        self.replanned = 0
        self.replan_reasons = BoundedCounter(10)
        self.apps = BoundedCounter(MAX_APPS_PER_SHAPE)
        self.plan_keys: Counter[str] = Counter()
        self.waits: dict[str, NumericSummary] = {}

    def add(self, *, duration: float, over: bool, instant: datetime | None, op_label: str,
            plan: str | None, raw_plan: Any, attrs: dict[str, Any], waits: dict[str, float],
            include_plan_keys: bool, seed: int) -> None:
        self.count += 1
        self.over_threshold += int(over)
        self.total_ms += duration
        self.durations.add(duration)
        self.op_labels.add(op_label)
        if instant is not None:
            self.first_seen = instant if self.first_seen is None else min(self.first_seen, instant)
            self.last_seen = instant if self.last_seen is None else max(self.last_seen, instant)
        for summary, names in ((self.docs_examined, METRIC_FIELDS["docs_examined"]),
                               (self.keys_examined, METRIC_FIELDS["keys_examined"]),
                               (self.nreturned, METRIC_FIELDS["nreturned"])):
            _, value = pick_numeric((attrs,), names)
            if value is not None:
                summary.add(value)
        label = plan or "__not_logged__"
        entry = self.plans.get(label)
        if entry is None and len(self.plans) < 20:
            entry = self.plans[label] = {"count": 0, "first": None, "last": None,
                                         "durations": Reservoir(SHAPE_RESERVOIR, seed + len(self.plans))}
        if entry is not None:
            entry["count"] += 1
            entry["durations"].add(duration)
            if instant is not None:
                entry["first"] = instant if entry["first"] is None else min(entry["first"], instant)
                entry["last"] = instant if entry["last"] is None else max(entry["last"], instant)
        if attrs.get("replanned") is True:
            self.replanned += 1
            self.replan_reasons.add(replan_category(attrs.get("replanReason")))
        app = attrs.get("appName")
        if isinstance(app, str) and app:
            self.apps.add(app if SYNTHETIC_APP_RE.fullmatch(app) else "__unaliased_app__")
        if include_plan_keys and isinstance(raw_plan, str) and (raw_plan in self.plan_keys or len(self.plan_keys) < MAX_PLAN_KEYS_PER_SHAPE):
            self.plan_keys[raw_plan[:200]] += 1
        for name, value in waits.items():
            self.waits.setdefault(name, NumericSummary()).add(value)

    def as_dict(self, rank: int, include_plan_keys: bool) -> dict[str, Any]:
        dist = self.durations.summary()
        docs = self.docs_examined.total if self.docs_examined.count else None
        returned = self.nreturned.total if self.nreturned.count else None
        ratio = None
        if docs is not None and returned is not None:
            ratio = round(docs / returned, 3) if returned > 0 else None
        plans = []
        for label, entry in sorted(self.plans.items(), key=lambda item: (item[1]["first"] or datetime.max.replace(tzinfo=timezone.utc), item[0])):
            pd = entry["durations"].summary()
            plans.append({"plan_type": label, "count": entry["count"], "first_seen_utc": _iso(entry["first"]),
                          "last_seen_utc": _iso(entry["last"]), "p50_ms": pd["p50_ms"], "p95_ms": pd["p95_ms"]})
        logged_plans = [p for p in plans if p["plan_type"] != "__not_logged__"]
        plan_change = None
        if len(logged_plans) >= 2:
            p95s = [p["p95_ms"] for p in logged_plans if p["p95_ms"] is not None]
            spread = (max(p95s) / min(p95s)) if p95s and min(p95s) > 0 else None
            plan_change = {
                "plan_types_in_first_seen_order": [p["plan_type"] for p in logged_plans],
                "p95_ratio_slowest_to_fastest_plan": round(spread, 3) if spread is not None else None,
                "latency_differs_heuristic": bool(spread is not None and spread >= 1.5),
                "note": "Same shape ran with more than one plan type in this window. Heuristic only; confirm with explain/plan cache evidence.",
            }
        collscan = sum(p["count"] for p in logged_plans if "COLLSCAN" in p["plan_type"].split("+"))
        result = {
            "rank_by_total_ms": rank,
            "shape_id": self.shape_id,
            "key_kind": self.key_kind,
            "operation_labels": self.op_labels.as_dict(),
            "count": self.count,
            "over_threshold_count": self.over_threshold,
            "total_ms": round(self.total_ms, 3),
            "p50_ms": dist["p50_ms"],
            "p95_ms": dist["p95_ms"],
            "max_ms": dist["max_ms"],
            "duration_sampling": dist["sampling"],
            "first_seen_utc": _iso(self.first_seen),
            "last_seen_utc": _iso(self.last_seen),
            "docs_examined_sum": round(docs, 3) if docs is not None else None,
            "keys_examined_sum": round(self.keys_examined.total, 3) if self.keys_examined.count else None,
            "nreturned_sum": round(returned, 3) if returned is not None else None,
            "docs_examined_per_returned": ratio,
            "collscan_count": collscan,
            "collscan_share": round(collscan / self.count, 3) if self.count else None,
            "plans": plans,
            "plan_change": plan_change,
            "replanned_count": self.replanned,
            "replan_reason_categories": self.replan_reasons.as_dict(),
            "app_aliases": self.apps.as_dict(),
            "wait_ms_sums": {name: round(s.total, 3) for name, s in sorted(self.waits.items())},
        }
        if include_plan_keys:
            result["plan_summaries_opt_in"] = dict(self.plan_keys.most_common())
        return result


class PerformanceTracker:
    def __init__(self, threshold_ms: float, include_plan_keys: bool, breadth_min: int) -> None:
        self.threshold_ms = threshold_ms
        self.include_plan_keys = include_plan_keys
        self.breadth_min = breadth_min
        self.shapes: dict[str, ShapeStats] = {}
        self.overflow_ops = 0
        self.key_kinds = BoundedCounter(10)
        self.waits: dict[str, dict[str, Any]] = {}
        self.ops_with_any_wait_field = 0
        self.ops_seen = 0
        self.minutes: dict[str, dict[str, Any]] = {}
        self.duration_minus_working = NumericSummary()
        self.write_ops = 0
        self.write_total_ms = 0.0
        self.write_fc = NumericSummary()
        self.write_wc = NumericSummary()
        self.write_fc_positive = 0
        self.write_wc_positive = 0
        self.write_concern_w = BoundedCounter(10)

    def add(self, record: dict[str, Any], attrs: dict[str, Any], instant: datetime | None,
            minute: str | None, duration: float, duration_fields: list[tuple[str, float]]) -> None:
        self.ops_seen += 1
        op_label = operation_label(attrs)
        raw_plan = attrs.get("planSummary")
        plan = plan_type(raw_plan)
        shape_id, kind = shape_identity(attrs, record, op_label, plan)
        self.key_kinds.add(kind)
        over = duration > self.threshold_ms
        waits = extract_waits(attrs)
        stats = self.shapes.get(shape_id)
        if stats is None:
            if len(self.shapes) < MAX_SHAPES:
                stats = self.shapes[shape_id] = ShapeStats(shape_id, kind, op_label, 4000 + len(self.shapes))
            else:
                self.overflow_ops += 1
        if stats is not None:
            stats.add(duration=duration, over=over, instant=instant, op_label=op_label, plan=plan,
                      raw_plan=raw_plan, attrs=attrs, waits=waits,
                      include_plan_keys=self.include_plan_keys, seed=4000 + len(self.shapes))
        if waits:
            self.ops_with_any_wait_field += 1
        for name, value in waits.items():
            slot = self.waits.setdefault(name, {"ops": 0, "positive_ops": 0, "summary": NumericSummary()})
            slot["ops"] += 1
            slot["positive_ops"] += int(value > 0)
            slot["summary"].add(value)
        fields = dict(duration_fields)
        if "durationMillis" in fields and "workingMillis" in fields:
            self.duration_minus_working.add(max(0.0, fields["durationMillis"] - fields["workingMillis"]))
        if minute is not None:
            slot = self.minutes.get(minute)
            if slot is None and len(self.minutes) < 5000:
                slot = self.minutes[minute] = {"shapes_over": set(), "shapes_over_overflow": 0, "waits": Counter()}
            if slot is not None:
                if over:
                    if shape_id in slot["shapes_over"] or len(slot["shapes_over"]) < MAX_SHAPES_PER_MINUTE:
                        slot["shapes_over"].add(shape_id)
                    else:
                        slot["shapes_over_overflow"] += 1
                for name, value in waits.items():
                    slot["waits"][name] += value
        if is_write(attrs, op_label):
            self.write_ops += 1
            self.write_total_ms += duration
            if "flow_control_ms" in waits:
                self.write_fc.add(waits["flow_control_ms"])
                self.write_fc_positive += int(waits["flow_control_ms"] > 0)
            if "write_concern_wait_ms" in waits:
                self.write_wc.add(waits["write_concern_wait_ms"])
                self.write_wc_positive += int(waits["write_concern_wait_ms"] > 0)
            wc = attrs.get("writeConcern")
            w = wc.get("w") if isinstance(wc, dict) else None
            if isinstance(w, (int, str)) and (isinstance(w, int) or w == "majority" or re.fullmatch(r"\d{1,2}", w)):
                self.write_concern_w.add(str(w))
            elif w is not None:
                self.write_concern_w.add("__other__")

    def minute_extras(self, minute: str) -> dict[str, Any]:
        slot = self.minutes.get(minute)
        if slot is None:
            return {"distinct_shapes_over_threshold": 0, "wait_ms_sums": {}}
        return {
            "distinct_shapes_over_threshold": len(slot["shapes_over"]) + slot["shapes_over_overflow"],
            "wait_ms_sums": {k: round(v, 3) for k, v in sorted(slot["waits"].items())},
        }

    def summary(self, top_shapes: int) -> dict[str, Any]:
        ordered = sorted(self.shapes.values(), key=lambda s: (-s.total_ms, -s.count, s.shape_id))
        shapes = [s.as_dict(i, self.include_plan_keys) for i, s in enumerate(ordered[:top_shapes], 1)]
        plan_changes = [
            {"shape_id": s["shape_id"], "rank_by_total_ms": s["rank_by_total_ms"], **s["plan_change"]}
            for s in shapes if s["plan_change"]
        ]
        wait_total = {name: slot["summary"].total for name, slot in self.waits.items()}
        waits = {}
        for name, source, _div, description in WAIT_FIELDS:
            slot = self.waits.get(name)
            waits[name] = {
                "source_field": source,
                "meaning": description,
                "ops_with_field": slot["ops"] if slot else 0,
                "ops_with_positive_value": slot["positive_ops"] if slot else 0,
                "sum_ms": round(wait_total[name], 3) if slot else None,
                "max_ms": round(slot["summary"].maximum, 3) if slot and slot["summary"].maximum is not None else None,
            }
        breadth = []
        for minute in sorted(self.minutes):
            extras = self.minute_extras(minute)
            if extras["distinct_shapes_over_threshold"] >= self.breadth_min:
                breadth.append({"minute_utc": minute, **extras})
        breadth.sort(key=lambda m: (-m["distinct_shapes_over_threshold"], m["minute_utc"]))
        fc = self.write_fc.total if self.write_fc.count else 0.0
        wc = self.write_wc.total if self.write_wc.count else 0.0
        return {
            "shape_analysis": {
                "shapes_tracked_total": len(self.shapes),
                "shapes_reported": len(shapes),
                "shapes_truncated": len(shapes) < len(self.shapes) or self.overflow_ops > 0,
                "operations_beyond_shape_cap": self.overflow_ops,
                "shape_key_kinds": self.key_kinds.as_dict(),
                "ranking": "total_ms descending (sum of primary duration), then count",
                "top_shapes": shapes,
                "note": ("Shapes use server hashes when logged (queryShapeHash, else planCacheShapeHash/queryHash). "
                         "weak_fallback keys combine operation, plan type and namespace alias; they are batch-local and can merge different queries. "
                         "Plan types omit index keys unless --include-plan-keys is used. COLLSCAN and examined/returned ratios are clues, not proof."),
            },
            "plan_changes": {
                "shapes_with_multiple_plan_types": plan_changes,
                "replanned_operations": sum(s.replanned for s in self.shapes.values()),
                "note": "Only shapes in top_shapes are checked. Replan reasons are bucketed, never echoed.",
            },
            "wait_breakdown": {
                "operations_with_duration": self.ops_seen,
                "operations_with_any_wait_field": self.ops_with_any_wait_field,
                "fields": waits,
                "duration_minus_working_ms": self.duration_minus_working.as_dict(),
                "note": ("Wait fields are version-dependent and can overlap; sums are not additive into duration. "
                         "Tickets/queues seen in logs are per-operation; confirm ticket exhaustion with server metrics (Atlas metrics or your monitoring)."),
            },
            "contention_breadth": {
                "heuristic_min_distinct_shapes": self.breadth_min,
                "minutes_with_multi_shape_slowdown": breadth[:50],
                "minutes_flagged": len(breadth),
                "note": ("Many distinct shapes over threshold in the same minute suggests shared pressure (locks, tickets, cache, CPU, I/O); "
                         "one shape slowing alone suggests a plan/workload change. User-tunable heuristic (--breadth-min)."),
            },
            "write_latency_breakdown": {
                "write_operations_with_duration": self.write_ops,
                "total_duration_ms": round(self.write_total_ms, 3),
                "flow_control_ms_sum": round(fc, 3) if self.write_fc.count else None,
                "write_concern_wait_ms_sum": round(wc, 3) if self.write_wc.count else None,
                "ops_with_positive_flow_control": self.write_fc_positive,
                "ops_with_positive_write_concern_wait": self.write_wc_positive,
                "execution_ms_estimate": round(max(0.0, self.write_total_ms - fc - wc), 3) if self.write_ops else None,
                "write_concern_w_values": self.write_concern_w.as_dict(),
                "note": ("Estimate = duration minus flow-control and write-concern waits. Positive flow-control or majority write-concern waits "
                         "point to replication lag; check secondary lag/oplog metrics and secondary logs."),
            },
        }


class Analyzer:
    def __init__(self, threshold_ms: float, threshold_user_selected: bool, top_messages: int, include_namespaces: bool,
                 top_shapes: int = 20, include_plan_keys: bool = False, breadth_min: int = DEFAULT_BREADTH_MIN,
                 window_start: datetime | None = None, window_end: datetime | None = None) -> None:
        self.threshold_ms = threshold_ms
        self.top_shapes = top_shapes
        self.include_plan_keys = include_plan_keys
        self.window_start = window_start
        self.window_end = window_end
        self.window_in = 0
        self.window_outside = 0
        self.window_no_aware_time = 0
        self.perf = PerformanceTracker(threshold_ms, include_plan_keys, breadth_min)
        self.sanitization: dict[str, Any] = {}
        self.threshold_user_selected = threshold_user_selected
        self.top_messages = top_messages
        self.include_namespaces = include_namespaces
        self.total_records = 0
        self.valid_records = 0
        self.malformed_records = 0
        self.severity = BoundedCounter()
        self.component = BoundedCounter()
        self.host_aliases = AliasMap("host")
        self.process_aliases = AliasMap("process")
        self.hosts = BoundedCounter()
        self.processes = BoundedCounter()
        self.messages = SpaceSaving()
        self.event_signals = BoundedCounter()
        self.timezone_offsets = BoundedCounter()
        self.timestamp_status: Counter[str] = Counter()
        self.time_buckets: dict[str, list[int]] = {}
        self.coverage_min: datetime | None = None
        self.coverage_max: datetime | None = None
        self.duration_groups: dict[str, dict[str, Any]] = {}
        self.slow_candidate_records = 0
        self.slow_over_threshold_records = 0
        self.operation_metrics = {key: NumericSummary() for key in METRIC_FIELDS}
        self.namespaces = Counter()
        self.per_file: list[dict[str, Any]] = []
        self._rng = random.Random(731)

    def malformed(self, file_stat: dict[str, Any]) -> None:
        self.total_records += 1
        self.malformed_records += 1
        file_stat["total_records"] += 1
        file_stat["malformed_records"] += 1

    def consume(self, raw: Any, file_stat: dict[str, Any]) -> None:
        self.total_records += 1
        file_stat["total_records"] += 1
        if not isinstance(raw, dict):
            self.malformed_records += 1
            file_stat["malformed_records"] += 1
            return
        record = unwrap_record(raw)
        attrs = get_attributes(record)
        self.valid_records += 1
        file_stat["valid_records"] += 1
        if self.window_start is not None or self.window_end is not None:
            early_instant, _zone = record_timestamp(record)
            if early_instant is None:
                self.window_no_aware_time += 1
                return
            if (self.window_start is not None and early_instant < self.window_start) or (
                    self.window_end is not None and early_instant >= self.window_end):
                self.window_outside += 1
                return
            self.window_in += 1

        severity = first_value((record, attrs), ("s", "severity", "level"))
        component = first_value((record, attrs), ("c", "component", "subsystem"))
        severity_label = str(severity).upper() if severity is not None else "__unknown__"
        if severity_label not in {"I", "W", "E", "F", "D", "T", "INFO", "WARNING", "ERROR", "FATAL", "DEBUG", "TRACE"}:
            severity_label = "__other__" if severity is not None else "__unknown__"
        component_label = str(component).upper() if component is not None else "__unknown__"
        known_components = {
            "ACCESS", "ASSERT", "COMMAND", "CONTROL", "DDL", "DEFAULT", "FTDC", "GEO", "INDEX",
            "JOURNAL", "NETWORK", "QUERY", "REPL", "REPL_HB", "REPL_STATE", "SHARDING", "STORAGE",
            "TRANSACTION", "WRITE", "RECOVERY", "CONNPOOL", "TENANT_MIGRATION", "LOGV2", "SASL", "AUTH",
            "ASIO", "ELECTION", "INITSYNC", "ROLLBACK", "TXN", "WT", "WTEVICT", "WTCHKPT", "WTCMPCT",
            "WTRECOV", "WTRTS", "WTSLVG", "WTHS", "WTTS", "WTBACKUP", "WTTXN", "WTVRFY", "WTWRTLOG",
        }
        if component_label not in known_components:
            component_label = "__other__" if component is not None else "__unknown__"
        self.severity.add(severity_label)
        self.component.add(component_label)

        host_value = first_value((record, attrs), ("host", "hostname", "hostName", "serverHost", "node"))
        process_value = first_value((record, attrs), ("process", "processName", "proc", "executable", "process_type"))
        host_label = self.host_aliases.alias(host_value)
        process_label = self.process_aliases.alias(process_value)
        if host_label:
            self.hosts.add(host_label)
        if process_label:
            self.processes.add(process_label)

        msg = message_value(record, attrs)
        self.messages.add(safe_message(msg))
        for signal in classify_event_signals(record, attrs, msg, severity_label, component_label):
            self.event_signals.add(signal)

        instant, zone_label = record_timestamp(record)
        bucket_key: str | None = None
        self.timestamp_status[zone_label] += 1
        if re.fullmatch(r"[+-]\d{2}:\d{2}", zone_label):
            self.timezone_offsets.add(zone_label)
        if instant is not None:
            if self.coverage_min is None or instant < self.coverage_min:
                self.coverage_min = instant
            if self.coverage_max is None or instant > self.coverage_max:
                self.coverage_max = instant
            bucket_key = instant.replace(second=0, microsecond=0).isoformat().replace("+00:00", "Z")
            slot = self.time_buckets.get(bucket_key)
            if slot is None:
                if len(self.time_buckets) < 5000:
                    self.time_buckets[bucket_key] = [0, 0]
                    slot = self.time_buckets[bucket_key]
                else:
                    bucket_key = "__other__"
                    slot = self.time_buckets.setdefault(bucket_key, [0, 0])
            slot[0] += 1
            file_times = file_stat["_times"]
            file_times[0] = instant if file_times[0] is None else min(file_times[0], instant)
            file_times[1] = instant if file_times[1] is None else max(file_times[1], instant)

        if self.include_namespaces:
            namespace = first_value((attrs, record), ("ns", "namespace"))
            if isinstance(namespace, str) and namespace:
                if namespace in self.namespaces or len(self.namespaces) < 500:
                    self.namespaces[namespace] += 1
                else:
                    self.namespaces["__other__"] += 1

        if looks_like_operation(attrs, msg):
            duration_fields: list[tuple[str, float]] = []
            for name in DURATION_FIELDS:
                value = numeric(first_value((attrs, record), (name,)))
                if value is not None:
                    duration_fields.append((name, value))
            if duration_fields:
                self.slow_candidate_records += 1
                if bucket_key is not None:
                    self.time_buckets[bucket_key][1] += 1
                primary_name, primary_duration = next(
                    ((name, value) for name, value in duration_fields if name != "workingMillis"),
                    duration_fields[0],
                )
                if primary_duration > self.threshold_ms:
                    self.slow_over_threshold_records += 1
                for name, duration in duration_fields:
                    group = self.duration_groups.get(name)
                    if group is None:
                        group = {
                            "threshold_exceeded": 0,
                            "duration": Reservoir(seed=2024 + len(self.duration_groups)),
                            "metrics": {key: NumericSummary() for key in METRIC_FIELDS},
                        }
                        self.duration_groups[name] = group
                    group["duration"].add(duration)
                    if duration > self.threshold_ms:
                        group["threshold_exceeded"] += 1
                primary = self.duration_groups[primary_name]
                objects = (attrs, record)
                for metric, names in METRIC_FIELDS.items():
                    _, value = pick_numeric(objects, names)
                    if value is not None:
                        primary["metrics"][metric].add(value)
                        self.operation_metrics[metric].add(value)
                self.perf.add(record, attrs, instant, bucket_key if bucket_key != "__other__" else None,
                              primary_duration, duration_fields)

    def summary(self) -> dict[str, Any]:
        durations: dict[str, Any] = {}
        for name in sorted(self.duration_groups):
            group = self.duration_groups[name]
            durations[name] = {
                **group["duration"].summary(),
                "over_threshold_count": group["threshold_exceeded"],
                "operation_metrics": {key: value.as_dict() for key, value in group["metrics"].items()},
            }
        timeline = [
            {"minute_utc": minute, "records": counts[0], "slow_candidate_records": counts[1],
             **self.perf.minute_extras(minute)}
            for minute, counts in sorted(self.time_buckets.items())
        ]
        windowed = self.window_start is not None or self.window_end is not None
        return {
            "schema_version": SUMMARY_SCHEMA_VERSION,
            "summary_schema_version": SUMMARY_SCHEMA_VERSION,
            "summary": {
                "analyzed_records": self.window_in if windowed else self.valid_records,
                "time_window": {
                    "applied": windowed,
                    "start_utc_inclusive": _iso(self.window_start),
                    "end_utc_exclusive": _iso(self.window_end),
                    "records_in_window": self.window_in if windowed else None,
                    "records_outside_window": self.window_outside if windowed else None,
                    "records_excluded_without_offset_aware_timestamp": self.window_no_aware_time if windowed else None,
                },
                "sanitization": self.sanitization,
                "slow_ms_threshold": self.threshold_ms,
                **self.perf.summary(self.top_shapes),
                "total_records": self.total_records,
                "valid_records": self.valid_records,
                "malformed_records": self.malformed_records,
                "time_coverage_utc": {
                    "start": self.coverage_min.isoformat().replace("+00:00", "Z") if self.coverage_min else None,
                    "end": self.coverage_max.isoformat().replace("+00:00", "Z") if self.coverage_max else None,
                },
                "timestamp_records_by_source_timezone_or_status": dict(sorted(self.timestamp_status.items())),
                "observed_source_utc_offsets": self.timezone_offsets.as_dict(),
                "counts_by_severity": self.severity.as_dict(),
                "counts_by_component": self.component.as_dict(),
                "counts_by_host": self.hosts.as_dict(),
                "counts_by_process": self.processes.as_dict(),
                "event_signals": {
                    "counts_by_heuristic_category": self.event_signals.as_dict(),
                    "categories_can_overlap": True,
                    "note": "Broad component/message/event-code/positive-spill-field heuristics for triage only; no category is a security verdict or proof of root cause, and absence is not proof of absence.",
                },
                "top_repeated_messages_redacted": self.messages.top(self.top_messages),
                "cleansing_stamp_verified": True,
                "sanitization_watermark_verified": True,
            "slow_operations": {
                    "threshold_ms": self.threshold_ms,
                    "threshold_kind": "user-selected heuristic" if self.threshold_user_selected else "default heuristic; not explicitly selected by caller",
                    "candidate_records_with_duration": self.slow_candidate_records,
                    "candidate_records_over_threshold": self.slow_over_threshold_records,
                    "duration_fields": durations,
                    "note": "Duration field semantics vary by server version; per-field distributions are kept separate. Missing fields are not zero.",
                },
                "operation_metric_totals_for_primary_duration_per_record": {
                    key: value.as_dict() for key, value in self.operation_metrics.items()
                },
                "time_buckets_utc_minute": timeline,
                "namespaces": dict(sorted(self.namespaces.items(), key=lambda item: (-item[1], item[0]))) if self.include_namespaces else None,
                "namespace_output_opt_in": self.include_namespaces,
                "input_files": [entry["name"] for entry in self.per_file],
                "per_file": [
                    {
                        "name": entry["name"],
                        "total_records": entry["total_records"],
                        "valid_records": entry["valid_records"],
                        "malformed_records": entry["malformed_records"],
                        "time_coverage_utc": {
                            "start": entry["_times"][0].isoformat().replace("+00:00", "Z") if entry["_times"][0] else None,
                            "end": entry["_times"][1].isoformat().replace("+00:00", "Z") if entry["_times"][1] else None,
                        },
                    }
                    for entry in self.per_file
                ],
                "parse_assumptions": [
                    "Every input passed the in-file sanitization watermark, body-hash, optional sidecar, and known-pattern residual scan gate.",
                    "One JSON object per line; common shallow wrappers are unwrapped.",
                    "Input filenames and paths are not repeated in output; per-file records use input-N labels in argument order.",
                    "Only explicitly offset-aware timestamps contribute to UTC coverage; naive timestamps are counted but not assigned a timezone.",
                    "Event-signal counts are broad heuristics over available fields, can overlap, and are not security findings or root-cause proof.",
                    "MongoDB log schema/field availability varies by server version and operation.",
                    "Host/process names are replaced with aliases; only known mongod/mongos process labels are retained.",
                    "Top-message frequencies are bounded Space-Saving estimates; count_minimum is a conservative lower bound.",
                    "Percentiles use a deterministic bounded reservoir when observations exceed the configured in-memory sample cap.",
                    "Namespaces are omitted unless --include-namespaces is explicitly used; command/query/audit payloads are never serialized.",
                    "With --start/--end, only valid records with an offset-aware timestamp in [start, end) are analyzed; others are counted and excluded.",
                    "Shape, plan, wait and write-latency sections are heuristics over version-dependent fields; see references/performance-patterns.md.",
                    "App names are reported only as synthetic-app-NNNN aliases; any other value is shown as __unaliased_app__.",
                ],
            },
        }


def iter_records(path: Path) -> Iterable[tuple[int, Any, bool]]:
    opener = gzip.open if path.name.lower().endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8", errors="replace", newline="") as stream:
        for line_number, line in enumerate(stream, 1):
            if line_number == 1 and parse_watermark_line(line) is not None:
                continue  # sanitization watermark header, not a log record
            if not line.strip():
                # Blank physical lines are malformed input records, not invisible drops.
                yield line_number, None, False
                continue
            try:
                value = json.loads(line)
            except json.JSONDecodeError:
                yield line_number, None, False
                continue
            if not isinstance(value, dict):
                yield line_number, value, False
            else:
                yield line_number, value, True


def valid_extension(path: Path) -> bool:
    name = path.name.lower()
    if name.endswith(".gz"):
        return True
    return name.endswith(".jsonl") or name.endswith(".log")


def parse_window_time(parser: argparse.ArgumentParser, flag: str, raw: str | None) -> datetime | None:
    if raw is None:
        return None
    text = raw.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        value = datetime.fromisoformat(text)
    except ValueError:
        parser.error(f"{flag} is not an ISO-8601 timestamp: {raw!r}")
    if value.tzinfo is None or value.utcoffset() is None:
        parser.error(f"{flag} needs an explicit UTC offset or Z; refusing to assume a timezone: {raw!r}")
    return value.astimezone(timezone.utc)


def make_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Stream verified-cleansed mongod JSON-lines process logs (.jsonl/.log, optionally .gz) "
            "into a compact, redacted JSON summary. A valid sanitizer stamp is mandatory. Offline only: "
            "no Atlas login, network, or database connection."
        ),
        epilog=(
            "Example: python3 summarize_mongod_logs.py --slow-ms 100 ./mongodb.log.gz\n"
            "The threshold is a heuristic, not a universal definition of slow. Output refuses existing files."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("files", nargs="+", help="one or more .jsonl, .log, or .gz files")
    parser.add_argument("--slow-ms", type=float, default=100.0, help="slow-operation heuristic threshold in milliseconds (default: 100; pass explicitly to mark user-selected)")
    parser.add_argument("--top-messages", type=int, default=20, help="number of redacted repeated message labels to report (default: 20; max: 100)")
    parser.add_argument("--include-namespaces", action="store_true", help="include already-synthetic namespace aliases from cleansed data")
    parser.add_argument("-o", "--output", help="write JSON to a new file; refuses existing paths and input paths (default: stdout)")
    parser.add_argument("--start", help="analyze records at or after this ISO-8601 time; an explicit offset or Z is required (e.g. 2026-01-15T14:00:00Z)")
    parser.add_argument("--end", help="analyze records before this ISO-8601 time (exclusive); an explicit offset or Z is required")
    parser.add_argument("--top-shapes", type=int, default=20, help="number of query shapes to report, ranked by total time (default: 20; max: 2000). Use a large value for baseline comparisons.")
    parser.add_argument("--include-plan-keys", action="store_true", help="also report planSummary text with index key patterns (may reveal schema field names); default reports plan types only")
    parser.add_argument("--breadth-min", type=int, default=DEFAULT_BREADTH_MIN, help=f"distinct shapes over threshold in one minute that flags shared pressure (default: {DEFAULT_BREADTH_MIN}; heuristic)")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = make_parser()
    args = parser.parse_args(argv)
    raw_argv = sys.argv[1:] if argv is None else argv
    threshold_selected = any(arg == "--slow-ms" or arg.startswith("--slow-ms=") for arg in raw_argv)
    if not math.isfinite(args.slow_ms) or args.slow_ms < 0:
        parser.error("--slow-ms must be a finite non-negative number")
    if args.top_messages < 1 or args.top_messages > 100:
        parser.error("--top-messages must be between 1 and 100")
    if args.top_shapes < 1 or args.top_shapes > MAX_SHAPES:
        parser.error(f"--top-shapes must be between 1 and {MAX_SHAPES}")
    if args.breadth_min < 2 or args.breadth_min > 1000:
        parser.error("--breadth-min must be between 2 and 1000")
    window_start = parse_window_time(parser, "--start", args.start)
    window_end = parse_window_time(parser, "--end", args.end)
    if window_start is not None and window_end is not None and window_start >= window_end:
        parser.error("--start must be earlier than --end")

    inputs: list[Path] = []
    for filename in args.files:
        path = Path(filename)
        if not valid_extension(path):
            parser.error(f"unsupported input extension: {path.name!r}; use .jsonl, .log, or .gz")
        if not path.is_file():
            parser.error(f"input is not a readable regular file: {path}")
        if not path.exists() or not path.is_file():
            parser.error(f"input does not exist or is not a file: {path}")
        try:
            with path.open("rb") as check:
                check.read(1)
        except OSError as exc:
            parser.error(f"cannot read input {path}: {exc.strerror or exc}")
        inputs.append(path)

    output_path: Path | None = Path(args.output) if args.output else None
    if output_path is not None:
        try:
            output_resolved = output_path.resolve()
            input_resolved = {p.resolve() for p in inputs}
        except OSError as exc:
            parser.error(f"cannot resolve output/input path: {exc}")
        if output_resolved in input_resolved:
            parser.error("output path is also an input; refusing to overwrite input")
        if output_path.exists():
            parser.error(f"output already exists; refusing to overwrite: {output_path}")
        if not output_path.parent.is_dir():
            parser.error(f"output directory does not exist: {output_path.parent}")

    stamp_manifests = []
    for index, path in enumerate(inputs, 1):
        verified, detail, mark = verify_cleansed(path)
        if not verified or mark is None:
            parser.exit(3, f"{REFUSAL_MESSAGE}\ninput {index} failed the required sanitization-watermark gate: {detail}\n")
        stamp_manifests.append(mark)

    if len(inputs) > 1:
        batch_ids = {manifest.get("batch_id") for manifest in stamp_manifests}
        batch_counts = {manifest.get("batch_count") for manifest in stamp_manifests}
        batch_indexes = [manifest.get("batch_index") for manifest in stamp_manifests]
        if (len(batch_ids) != 1 or batch_counts != {len(inputs)}
                or sorted(batch_indexes) != list(range(1, len(inputs) + 1))):
            parser.error("multiple inputs must be the complete set from one shared sanitizer batch; re-sanitize them together")

    analyzer = Analyzer(args.slow_ms, threshold_selected, args.top_messages, args.include_namespaces,
                        top_shapes=args.top_shapes, include_plan_keys=args.include_plan_keys,
                        breadth_min=args.breadth_min, window_start=window_start, window_end=window_end)
    versions = sorted({str(m.get("sanitizer_version")) for m in stamp_manifests})
    analyzer.sanitization = {
        "batch_id": stamp_manifests[0].get("batch_id") if stamp_manifests else None,
        "batch_count": stamp_manifests[0].get("batch_count") if stamp_manifests else None,
        "sanitizer_versions": versions,
        "warnings": [LEGACY_ACCEPTED_VERSIONS[v] for v in versions if v in LEGACY_ACCEPTED_VERSIONS],
    }
    for path in inputs:
        file_stat: dict[str, Any] = {
            "name": f"input-{len(analyzer.per_file) + 1}",
            "total_records": 0,
            "valid_records": 0,
            "malformed_records": 0,
            "_times": [None, None],
        }
        try:
            for _line_number, record, parsed_as_object in iter_records(path):
                if not parsed_as_object:
                    analyzer.malformed(file_stat)
                else:
                    analyzer.consume(record, file_stat)
        except (OSError, EOFError, UnicodeError) as exc:
            parser.error(f"failed while reading {path.name}: {exc}")
        analyzer.per_file.append(file_stat)

    rendered = json.dumps(analyzer.summary(), indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    if output_path is None:
        sys.stdout.write(rendered)
    else:
        try:
            with output_path.open("x", encoding="utf-8", newline="\n") as stream:
                stream.write(rendered)
        except FileExistsError:
            parser.error(f"output already exists; refusing to overwrite: {output_path}")
        except OSError as exc:
            parser.error(f"cannot write output {output_path}: {exc.strerror or exc}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
