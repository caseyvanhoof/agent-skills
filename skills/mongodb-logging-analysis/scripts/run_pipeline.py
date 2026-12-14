#!/usr/bin/env python3
"""One-command local pipeline: sanitize -> verify -> summarize -> (compare) -> compact brief.

Run this on the machine that holds the logs. The AI assistant reads only the
brief it writes (``brief.md``), never the raw or cleansed log lines.

* Offline and standard-library only: no network, Atlas login or database connection.
* Inputs are opened read-only and never modified; every output is a new file inside
  a new output directory (an existing directory is refused).
* Error messages name the failing stage and argument position only; they never
  print log lines, exception text derived from log content, or input file names.
* The brief contains only aggregates and allowlisted, re-redacted fields. Free-text
  fields such as ``errmsg``, query bodies, namespaces, users and addresses are never
  copied into it. A residual known-pattern scan runs on the brief before it is written.
"""
from __future__ import annotations

import argparse
import json
import math
import re
import shutil
import statistics
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from sanitize_mongod_logs import (  # noqa: E402
    LEGACY_ACCEPTED_VERSIONS, REFUSAL_MESSAGE, residual_findings, sanitize_batch, verify_cleansed,
)
from summarize_mongod_logs import (  # noqa: E402
    DEFAULT_BREADTH_MIN, DURATION_FIELDS, MAX_SHAPES, SYNTHETIC_APP_RE, Analyzer, extract_waits,
    first_value, get_attributes, iter_records, looks_like_operation, message_value, numeric,
    operation_label, plan_type, record_timestamp, replan_category, safe_message, shape_identity,
    unwrap_record,
)
from compare_mongod_summaries import compare  # noqa: E402

PIPELINE_VERSION = "1.0.0"
BRIEF_SCHEMA = 1
DEFAULT_MAX_BRIEF_CHARS = 56000  # ~14k tokens at ~4 chars/token
ROLE_SHAPES = 500
MAX_LOGS = 50
MAX_IDS = 2000
MAX_CODES = 500
MAX_MINUTES = 5000
MAX_LIFECYCLE = 40
MAX_SHAPE_EXAMPLES = 2000
ACCEPTED_SUFFIXES = (".jsonl", ".log", ".txt", ".gz")  # Atlas downloads end in _mongodb.gz; on-premises logs are usually mongod.log
SEVERITIES = {"I", "W", "E", "F", "D", "T", "INFO", "WARNING", "ERROR", "FATAL", "DEBUG", "TRACE"}
WEF = {"W", "E", "F", "WARNING", "ERROR", "FATAL"}
COMPONENT_RE = re.compile(r"[A-Z][A-Z0-9_]{1,24}")
CODE_NAME_RE = re.compile(r"[A-Z][A-Za-z0-9_]{2,63}")
VERSION_RE = re.compile(r"\d{1,2}\.\d{1,2}(?:\.\d{1,3})?(?:-(?:rc|alpha|beta)\d{0,3})?(?:-ent)?")
CODE_NAME_KEYS = ("codeName", "errName", "errorCodeName")
EXCERPT_NUMERIC = (
    "durationMillis", "workingMillis", "millis", "docsExamined", "keysExamined", "nreturned", "numYields",
    "reslen", "planningTimeMicros", "nShards", "nMatched", "nModified", "ninserted", "ndeleted", "keysInserted",
    "keysDeleted", "sortSpills", "sortSpilledBytes", "usedDisk", "code", "errCode", "connectionCount",
)
TOKEN_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,39}")


class Progress:
    """Writes <out>/progress.json (stage, counts, timestamps only; never log content)."""

    def __init__(self, out: Path, total_files: int) -> None:
        self.path = out / "progress.json"
        self.state: dict[str, Any] = {"status": "running", "stage": "starting", "files_total": total_files,
                                      "started_utc": iso(datetime.now(timezone.utc))}
        self.write()

    def write(self) -> None:
        self.state["updated_utc"] = iso(datetime.now(timezone.utc))
        temp = self.path.with_name(".progress.tmp")
        temp.write_text(json.dumps(self.state, sort_keys=True), encoding="utf-8")
        temp.replace(self.path)

    def update(self, **fields: Any) -> None:
        self.state.update(fields)
        self.write()


class PipelineError(Exception):
    """Failure with a message that is safe to print (no log content)."""

    def __init__(self, stage: str, message: str, code: int = 2) -> None:
        super().__init__(f"{stage}: {message}")
        self.stage, self.message, self.code = stage, message, code


# --------------------------------------------------------------------------- helpers

def iso(instant: datetime | None) -> str | None:
    if instant is None:
        return None
    return instant.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def minute_key(instant: datetime) -> str:
    return instant.replace(second=0, microsecond=0).isoformat().replace("+00:00", "Z")


def parse_window(flag: str, raw: str | None) -> datetime | None:
    if raw is None:
        return None
    text = raw.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        value = datetime.fromisoformat(text)
    except ValueError:
        raise PipelineError("arguments", f"{flag} is not an ISO-8601 timestamp")
    if value.tzinfo is None or value.utcoffset() is None:
        raise PipelineError("arguments", f"{flag} needs an explicit offset or Z; refusing to assume a timezone")
    return value.astimezone(timezone.utc)


def severity_of(record: dict[str, Any], attrs: dict[str, Any]) -> str:
    value = first_value((record, attrs), ("s", "severity", "level"))
    label = str(value).upper() if value is not None else "__unknown__"
    return label if label in SEVERITIES else ("__other__" if value is not None else "__unknown__")


def component_of(record: dict[str, Any], attrs: dict[str, Any]) -> str:
    value = first_value((record, attrs), ("c", "component", "subsystem"))
    if value is None:
        return "__unknown__"
    label = str(value).upper()
    return label if COMPONENT_RE.fullmatch(label) else "__other__"


def message_id(record: dict[str, Any]) -> int | None:
    value = record.get("id")
    if isinstance(value, bool):
        return None
    if isinstance(value, int) and 0 <= value < 10**10:
        return value
    if isinstance(value, str) and re.fullmatch(r"\d{1,10}", value):
        return int(value)
    return None


def label(msg: Any) -> str:
    return safe_message(msg)[:80]


def find_code_names(attrs: dict[str, Any], record: dict[str, Any]) -> list[str]:
    """Collect allowlisted codeName-like tokens up to three levels deep."""
    found: list[str] = []

    def walk(value: Any, depth: int) -> None:
        if depth > 3 or not isinstance(value, dict) or len(found) >= 5:
            return
        for key, item in value.items():
            if key in CODE_NAME_KEYS and isinstance(item, str) and CODE_NAME_RE.fullmatch(item):
                if item not in found:
                    found.append(item)
            elif isinstance(item, dict) and key not in {"command", "filter", "pipeline", "query", "originatingCommand"}:
                walk(item, depth + 1)

    walk(attrs, 0)
    for key in CODE_NAME_KEYS:
        item = record.get(key)
        if isinstance(item, str) and CODE_NAME_RE.fullmatch(item) and item not in found:
            found.append(item)
    return found


def find_version(record: dict[str, Any], attrs: dict[str, Any], msg: Any) -> str | None:
    build = attrs.get("buildInfo")
    candidate = build.get("version") if isinstance(build, dict) else None
    if candidate is None and isinstance(msg, str) and re.search(r"(?i)build info|mongodb starting|db version", msg):
        candidate = attrs.get("version")
    if isinstance(candidate, str) and VERSION_RE.fullmatch(candidate.strip()):
        return candidate.strip()
    return None


def lifecycle_kind(mid: int | None, msg: Any) -> str | None:
    text = msg.lower() if isinstance(msg, str) else ""
    if mid == 4615611 or text.startswith("mongodb starting"):
        return "startup"
    if mid == 21358:
        return "replica_state_change"
    if mid in {23138, 4784900} or text.startswith(("shutting down", "now exiting", "dbexit")):
        return "shutdown"
    if re.search(r"transition to (primary|secondary)|stepping down|step.?down|election succeeded|starting an election", text):
        return "replica_state_change"
    return None


def durations(record: dict[str, Any], attrs: dict[str, Any]) -> tuple[float | None, list[tuple[str, float]]]:
    fields = []
    for name in DURATION_FIELDS:
        value = numeric(first_value((attrs, record), (name,)))
        if value is not None:
            fields.append((name, value))
    if not fields:
        return None, fields
    primary = next(((n, v) for n, v in fields if n != "workingMillis"), fields[0])
    return primary[1], fields


def excerpt(record: dict[str, Any], attrs: dict[str, Any], instant: datetime | None, file_label: str,
            severity: str, component: str, mid: int | None, msg: Any) -> dict[str, Any]:
    """Build an allowlisted excerpt: no free text except the re-redacted message label."""
    out: dict[str, Any] = {"t": iso(instant), "file": file_label, "s": severity, "c": component}
    if mid is not None:
        out["id"] = mid
    out["msg"] = label(msg)
    proc = first_value((record, attrs), ("process", "processName"))
    if isinstance(proc, str) and proc.lower() in {"mongod", "mongos"}:
        out["process"] = proc.lower()
    a: dict[str, Any] = {}
    op = operation_label(attrs)
    if op != "__unknown__":
        a["op"] = op
    op_type = attrs.get("type")
    if isinstance(op_type, str) and TOKEN_RE.fullmatch(op_type):
        a["type"] = op_type
    for key in EXCERPT_NUMERIC:
        value = attrs.get(key)
        if isinstance(value, bool):
            a[key] = value
        elif isinstance(value, (int, float)) and math.isfinite(value):
            a[key] = value
    plan = plan_type(attrs.get("planSummary"))
    if plan:
        a["planType"] = plan
    codes = find_code_names(attrs, record)
    if codes:
        a["codeName"] = codes[0] if len(codes) == 1 else codes
    app = first_value((attrs, record), ("appName",))
    if isinstance(app, str) and SYNTHETIC_APP_RE.fullmatch(app):
        a["appName"] = app
    if attrs.get("replanned") is True:
        a["replanned"] = True
        a["replanReason"] = replan_category(attrs.get("replanReason"))
    waits = {k: round(v, 3) for k, v in extract_waits(attrs).items()}
    if waits:
        a["waits_ms"] = waits
    shape_kind = None
    for field in ("queryShapeHash", "planCacheShapeHash", "queryHash"):
        value = attrs.get(field)
        if isinstance(value, str) and re.fullmatch(r"[0-9A-Fa-f]{8,64}", value):
            a[field] = value.upper()[:16]
            shape_kind = field
            break
    if shape_kind is None and "queryShapeHash" in attrs:
        a["queryShapeHash"] = "__not_hex__"
    if a:
        out["attr"] = a
    return out


# --------------------------------------------------------------------------- extraction

class Extractor:
    """Second, allowlist-only view over sanitized records (fills gaps the summary omits)."""

    def __init__(self, window_start: datetime | None, window_end: datetime | None) -> None:
        self.window_start, self.window_end = window_start, window_end
        self.versions: dict[str, dict[str, Any]] = {}
        self.lifecycle: list[dict[str, Any]] = []
        self.lifecycle_overflow = 0
        self.ids: dict[int, dict[str, Any]] = {}
        self.ids_overflow = 0
        self.codes: dict[str, dict[str, Any]] = {}
        self.codes_overflow = 0
        self.minutes: dict[str, list[int]] = {}
        self.minutes_overflow = 0
        self.shape_examples: dict[str, tuple[float, dict[str, Any]]] = {}
        self.records_without_id = 0
        self.records_without_aware_time = 0
        self.records = 0

    def _in_window(self, instant: datetime | None) -> bool:
        if self.window_start is None and self.window_end is None:
            return True
        if instant is None:
            return False
        if self.window_start is not None and instant < self.window_start:
            return False
        return not (self.window_end is not None and instant >= self.window_end)

    @staticmethod
    def _seen(slot: dict[str, Any], instant: datetime | None) -> None:
        if instant is None:
            return
        if slot["first"] is None or instant < slot["first"]:
            slot["first"] = instant
        if slot["last"] is None or instant > slot["last"]:
            slot["last"] = instant

    def consume(self, raw: dict[str, Any], file_label: str) -> None:
        record = unwrap_record(raw)
        attrs = get_attributes(record)
        instant, _zone = record_timestamp(record)
        if not self._in_window(instant):
            return
        self.records += 1
        if instant is None:
            self.records_without_aware_time += 1
        severity = severity_of(record, attrs)
        component = component_of(record, attrs)
        msg = message_value(record, attrs)
        mid = message_id(record)
        is_wef = severity in WEF

        if instant is not None:
            key = minute_key(instant)
            slot = self.minutes.get(key)
            if slot is None:
                if len(self.minutes) < MAX_MINUTES:
                    slot = self.minutes[key] = [0, 0, 0.0]
                else:
                    self.minutes_overflow += 1
            if slot is not None:
                slot[0] += 1
                slot[1] += int(is_wef)

        version = find_version(record, attrs, msg)
        if version:
            v = self.versions.setdefault(version, {"count": 0, "first": None, "last": None, "files": Counter()})
            v["count"] += 1
            v["files"][file_label] += 1
            self._seen(v, instant)

        kind = lifecycle_kind(mid, msg)
        if kind:
            if len(self.lifecycle) < MAX_LIFECYCLE:
                self.lifecycle.append({"t": iso(instant), "file": file_label, "event": kind, "id": mid})
            else:
                self.lifecycle_overflow += 1

        need_excerpt = False
        if mid is None:
            self.records_without_id += 1
        else:
            slot = self.ids.get(mid)
            if slot is None:
                if len(self.ids) < MAX_IDS:
                    slot = self.ids[mid] = {"count": 0, "first": None, "last": None, "sev": Counter(),
                                            "comp": Counter(), "labels": Counter(), "files": Counter(),
                                            "first_ex": None, "last_ex": None, "first_ex_t": None, "last_ex_t": None}
                else:
                    self.ids_overflow += 1
            if slot is not None:
                slot["count"] += 1
                slot["sev"][severity] += 1
                slot["comp"][component] += 1
                slot["files"][file_label] += 1
                if len(slot["labels"]) < 5 or label(msg) in slot["labels"]:
                    slot["labels"][label(msg)] += 1
                self._seen(slot, instant)
                need_excerpt = is_wef

        codes = find_code_names(attrs, record)
        for code in codes:
            slot_c = self.codes.get(code)
            if slot_c is None:
                if len(self.codes) < MAX_CODES:
                    slot_c = self.codes[code] = {"count": 0, "first": None, "last": None, "sev": Counter(),
                                                 "ids": Counter(), "files": Counter()}
                else:
                    self.codes_overflow += 1
                    continue
            slot_c["count"] += 1
            slot_c["sev"][severity] += 1
            slot_c["files"][file_label] += 1
            if mid is not None:
                slot_c["ids"][mid] += 1
            self._seen(slot_c, instant)

        ex: dict[str, Any] | None = None
        if need_excerpt and mid is not None:
            slot = self.ids[mid]
            if slot["first_ex"] is None or (instant is not None and slot["first_ex_t"] is not None and instant < slot["first_ex_t"]):
                ex = excerpt(record, attrs, instant, file_label, severity, component, mid, msg)
                slot["first_ex"], slot["first_ex_t"] = ex, instant
            if instant is not None and (slot["last_ex_t"] is None or instant >= slot["last_ex_t"]):
                ex = ex or excerpt(record, attrs, instant, file_label, severity, component, mid, msg)
                slot["last_ex"], slot["last_ex_t"] = ex, instant

        if looks_like_operation(attrs, msg):
            primary, fields = durations(record, attrs)
            if primary is not None and instant is not None and minute_key(instant) in self.minutes:
                self.minutes[minute_key(instant)][2] += primary
            if primary is not None:
                shape_id, _kind = shape_identity(attrs, record, operation_label(attrs), plan_type(attrs.get("planSummary")))
                best = self.shape_examples.get(shape_id)
                if best is None and len(self.shape_examples) >= MAX_SHAPE_EXAMPLES:
                    return
                if best is None or primary > best[0]:
                    self.shape_examples[shape_id] = (primary, ex or excerpt(record, attrs, instant, file_label,
                                                                            severity, component, mid, msg))


# --------------------------------------------------------------------------- running a role

def run_role(role: str, files: list[tuple[str, Path]], args: argparse.Namespace, window: tuple[datetime | None, datetime | None],
             marks: dict[str, dict[str, Any]], threshold_selected: bool) -> dict[str, Any]:
    start, end = window

    def analyzer(top: int) -> Analyzer:
        a = Analyzer(args.slow_ms, threshold_selected, 20, False, top_shapes=top, include_plan_keys=False,
                     breadth_min=args.breadth_min, window_start=start, window_end=end)
        versions = sorted({str(marks[name].get("sanitizer_version")) for name, _ in files})
        a.sanitization = {
            "batch_id": marks[files[0][0]].get("batch_id"),
            "batch_count": marks[files[0][0]].get("batch_count"),
            "sanitizer_versions": versions,
            "warnings": [LEGACY_ACCEPTED_VERSIONS[v] for v in versions if v in LEGACY_ACCEPTED_VERSIONS],
        }
        return a

    combined = analyzer(ROLE_SHAPES)
    per_file = {name: analyzer(5) for name, _ in files} if len(files) > 1 else {}
    extractor = Extractor(start, end)
    for name, path in files:
        stat = {"name": name, "total_records": 0, "valid_records": 0, "malformed_records": 0, "_times": [None, None]}
        own = {"name": name, "total_records": 0, "valid_records": 0, "malformed_records": 0, "_times": [None, None]}
        try:
            for _line, record, ok in iter_records(path):
                if not ok:
                    combined.malformed(stat)
                    if per_file:
                        per_file[name].malformed(own)
                    continue
                combined.consume(record, stat)
                if per_file:
                    per_file[name].consume(record, own)
                extractor.consume(record, name)
        except (OSError, EOFError, UnicodeError, ValueError) as exc:
            raise PipelineError("summarize", f"could not read sanitized {name} ({type(exc).__name__})")
        combined.per_file.append(stat)
        if per_file:
            per_file[name].per_file.append(own)
    return {
        "role": role,
        "files": [name for name, _ in files],
        "summary": combined.summary(),
        "per_file": {name: a.summary() for name, a in per_file.items()},
        "extract": extractor,
    }


# --------------------------------------------------------------------------- brief rendering

def fmt(value: Any, digits: int = 1) -> str:
    if value is None:
        return "–"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, float):
        if value.is_integer() and abs(value) < 1e12:
            return str(int(value))
        return f"{value:.{digits}f}"
    return str(value)


def cell(value: Any) -> str:
    return fmt(value).replace("|", "\\|").replace("\n", " ")


def counts(counter: dict[str, Any] | Counter, limit: int = 6) -> str:
    def weight(value: Any) -> float:
        return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else 0.0
    items = sorted(counter.items(), key=lambda kv: (-weight(kv[1]), str(kv[0])))[:limit]
    text = ", ".join(f"{k}:{fmt(v)}" for k, v in items)
    if len(counter) > limit:
        text += f", +{len(counter) - limit} more"
    return text or "–"


def table(headers: list[str], rows: list[list[Any]]) -> list[str]:
    if not rows:
        return ["_none_", ""]
    lines = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    lines += ["| " + " | ".join(cell(v) for v in row) + " |" for row in rows]
    return lines + [""]


def short_id(shape_id: Any) -> str:
    text = str(shape_id or "")
    return text if len(text) <= 18 else text[:10] + "…" + text[-6:]


def anomalous_minutes(summary: dict[str, Any], ex: Extractor, breadth_min: int, limit: int) -> dict[str, Any]:
    """Flag minutes far above this window's own medians; merge adjacent flagged minutes into periods."""
    buckets = {b["minute_utc"]: b for b in summary.get("time_buckets_utc_minute", []) if b.get("minute_utc") != "__other__"}
    keys = sorted(set(buckets) | set(ex.minutes))
    if not keys:
        return {"minutes": [], "periods": [], "gaps": [], "base": {}}
    empty = [0, 0, 0.0]
    rec = {k: (buckets.get(k) or {}).get("records", (ex.minutes.get(k) or empty)[0]) for k in keys}
    slow = {k: (buckets.get(k) or {}).get("slow_candidate_records", 0) for k in keys}
    wef = {k: (ex.minutes.get(k) or empty)[1] for k in keys}
    dur = {k: (ex.minutes.get(k) or empty)[2] for k in keys}
    shp = {k: (buckets.get(k) or {}).get("distinct_shapes_over_threshold") or 0 for k in keys}
    med = {name: statistics.median(series.values()) for name, series in
           (("records", rec), ("slow", slow), ("wef", wef), ("dur", dur), ("shapes", shp))}
    rules = (  # (reason, series, floor, multiplier)
        ("volume", rec, 10, 3), ("slow_ops", slow, 3, 3), ("warn_error", wef, 3, 3),
        ("latency", dur, 1000.0, 3), ("multi_shape_slowdown", shp, breadth_min, 2),
    )
    flagged = []
    for k in keys:
        reasons, score = [], 0.0
        for reason, series, floor, mult in rules:
            base = med["records" if series is rec else "slow" if series is slow else "wef" if series is wef else "dur" if series is dur else "shapes"]
            if series[k] >= max(floor, mult * base):
                reasons.append(reason)
                score += series[k] / max(base, 1)
        if reasons:
            flagged.append({"minute": k, "records": rec[k], "slow": slow[k], "wef": wef[k], "slow_ms": round(dur[k], 1),
                            "shapes_over": shp[k], "waits": (buckets.get(k) or {}).get("wait_ms_sums") or {},
                            "reasons": reasons, "score": score})
    periods: list[dict[str, Any]] = []
    for item in flagged:  # flagged is in time order here
        t = datetime.fromisoformat(item["minute"].replace("Z", "+00:00"))
        if periods and (t - periods[-1]["_end"]).total_seconds() <= 120:
            p = periods[-1]
        else:
            p = {"start": item["minute"], "_end": t, "minutes": 0, "records": 0, "slow": 0, "wef": 0, "slow_ms": 0.0,
                 "reasons": Counter(), "score": 0.0, "peak": item}
            periods.append(p)
        p["_end"] = t
        p["end"] = item["minute"]
        p["minutes"] += 1
        for field in ("records", "slow", "wef", "slow_ms"):
            p[field] += item[field]
        p["reasons"].update(item["reasons"])
        p["score"] += item["score"]
        if item["score"] > p["peak"]["score"]:
            p["peak"] = item
    periods.sort(key=lambda p: (-p["score"], p["start"]))
    shown = sorted(sorted(flagged, key=lambda r: (-r["score"], r["minute"]))[:limit], key=lambda r: r["minute"])
    gaps = []
    if med["records"] >= 5 and len(keys) > 1:
        for prev, cur in zip(keys, keys[1:]):
            p_ = datetime.fromisoformat(prev.replace("Z", "+00:00"))
            c_ = datetime.fromisoformat(cur.replace("Z", "+00:00"))
            missing = int((c_ - p_).total_seconds() // 60) - 1
            if missing >= 5:
                gaps.append(f"{prev} → {cur} ({missing} empty minutes)")
    base = {"median_records_per_min": med["records"], "median_slow_per_min": med["slow"], "median_warn_error_per_min": med["wef"],
            "median_slow_ms_per_min": med["dur"], "median_shapes_over_per_min": med["shapes"],
            "minutes_observed": len(keys), "minutes_flagged": len(flagged)}
    return {"minutes": shown, "periods": periods[: max(3, limit // 2)], "periods_total": len(periods), "gaps": gaps[:10], "base": base}


def coverage_notes(role: dict[str, Any], args: argparse.Namespace) -> list[str]:
    s = role["summary"]["summary"]
    ex: Extractor = role["extract"]
    notes = []
    total, valid, bad = s.get("total_records", 0), s.get("valid_records", 0), s.get("malformed_records", 0)
    notes.append(f"{total} physical lines after the watermark; {valid} parsed as JSON records, {bad} malformed/non-JSON (legacy plain-text lines count here and are not analyzed).")
    tw = s.get("time_window") or {}
    if tw.get("applied"):
        notes.append(f"Window [{tw.get('start_utc_inclusive')}, {tw.get('end_utc_exclusive')}) applied: {tw.get('records_in_window')} records in, "
                     f"{tw.get('records_outside_window')} outside, {tw.get('records_excluded_without_offset_aware_timestamp')} excluded for lacking an offset-aware timestamp.")
    else:
        notes.append("No time window applied; the whole file(s) were analyzed.")
    cov = s.get("time_coverage_utc") or {}
    notes.append(f"Offset-aware timestamp coverage (UTC): {cov.get('start')} → {cov.get('end')}; source offsets/status: {counts(s.get('timestamp_records_by_source_timezone_or_status') or {})}.")
    if ex.records_without_aware_time:
        notes.append(f"{ex.records_without_aware_time} analyzed records have no offset-aware timestamp; they are counted but missing from timelines and first/last-seen values.")
    if ex.records_without_id:
        notes.append(f"{ex.records_without_id} records carry no numeric message `id` (older/non-structured format); message-ID tables undercount them.")
    sa = s.get("shape_analysis") or {}
    if sa.get("shapes_truncated"):
        notes.append(f"Query shapes: {sa.get('shapes_tracked_total')} tracked, top {sa.get('shapes_reported')} kept in the summary JSON (ranked by total ms).")
    if sa.get("operations_beyond_shape_cap"):
        notes.append(f"{sa.get('operations_beyond_shape_cap')} operations exceeded the shape-tracking cap and are not attributed to a shape.")
    kinds = sa.get("shape_key_kinds") or {}
    if kinds.get("weak_fallback"):
        notes.append(f"{kinds['weak_fallback']} operations had no server shape hash; they are grouped by a weak op/plan/namespace-alias fallback that is only valid inside this sanitizer batch.")
    for warning in (s.get("sanitization") or {}).get("warnings", []):
        notes.append(f"Sanitizer warning: {warning}")
    for label_, value in (("message IDs", ex.ids_overflow), ("codeNames", ex.codes_overflow), ("minutes", ex.minutes_overflow), ("lifecycle events", ex.lifecycle_overflow)):
        if value:
            notes.append(f"Bounded tracking: {value} records beyond the {label_} cap were counted only in totals.")
    if not ex.versions:
        notes.append("No server version seen (no startup `Build Info` event in scope); state the version as unknown or ask the user.")
    notes.append(f"Slow-operation threshold: {s.get('slow_ms_threshold')} ms ({(s.get('slow_operations') or {}).get('threshold_kind')}). Fields and log verbosity vary by server version; absence of an event is not proof it did not happen.")
    notes.append("Only fields the server logged are visible: operations faster than the server's slowms are usually not in the log at all.")
    return notes


def render_role(role: dict[str, Any], args: argparse.Namespace, lim: dict[str, int]) -> list[str]:
    s = role["summary"]["summary"]
    ex: Extractor = role["extract"]
    name = role["role"]
    out = [f"## {name.capitalize()} window", ""]
    out += [f"Files: {', '.join(role['files'])}. Records analyzed: {s.get('analyzed_records')}. "
            f"Severity: {counts(s.get('counts_by_severity') or {})}. Components: {counts(s.get('counts_by_component') or {}, 8)}. "
            f"Processes: {counts(s.get('counts_by_process') or {})}.", ""]
    so = s.get("slow_operations") or {}
    out += [f"Operations with a duration: {so.get('candidate_records_with_duration')}; over {s.get('slow_ms_threshold')} ms: {so.get('candidate_records_over_threshold')}.",
            f"Heuristic event signals (overlapping, triage only): {counts((s.get('event_signals') or {}).get('counts_by_heuristic_category') or {}, 10)}.", ""]

    out += ["### Coverage notes", ""] + [f"- {n}" for n in coverage_notes(role, args)] + [""]

    out += ["### Server version and lifecycle", ""]
    rows = [[v, d["count"], iso(d["first"]), iso(d["last"]), counts(d["files"])] for v, d in sorted(ex.versions.items())]
    out += table(["version", "Build Info events", "first seen", "last seen", "files"], rows)
    if ex.lifecycle:
        out += ["Lifecycle events: " + "; ".join(f"{e['t']} {e['file']} {e['event']}" for e in sorted(ex.lifecycle, key=lambda e: (e["t"] or "~", e["file"]))[: lim["lifecycle"]]), ""]

    sa = s.get("shape_analysis") or {}
    shapes = sa.get("top_shapes", [])[: lim["shapes"]]
    out += [f"### Top query shapes (by total ms; {len(shapes)} of {sa.get('shapes_tracked_total')})", ""]
    rows = []
    for sh in shapes:
        waits = sh.get("wait_ms_sums") or {}
        top_wait = max(waits.items(), key=lambda kv: kv[1]) if waits else None
        rows.append([sh.get("rank_by_total_ms"), short_id(sh.get("shape_id")), sh.get("key_kind"), "/".join(sorted(sh.get("operation_labels") or {})[:2]) or "–",
                     sh.get("count"), sh.get("over_threshold_count"), sh.get("p50_ms"), sh.get("p95_ms"), sh.get("max_ms"),
                     sh.get("total_ms"), sh.get("docs_examined_per_returned"), "→".join(p.get("plan_type") or "?" for p in sh.get("plans", [])),
                     fmt(sh.get("collscan_share"), 2), sh.get("replanned_count"), f"{top_wait[0]} {fmt(top_wait[1])}" if top_wait else "–",
                     counts(sh.get("app_aliases") or {}, 2)])
    out += table(["#", "shape", "key", "op", "ops", ">thr", "p50", "p95", "max", "total ms", "docs/ret", "plans", "collscan", "replans", "top wait ms", "apps"], rows)

    pc = s.get("plan_changes") or {}
    changes = pc.get("shapes_with_multiple_plan_types") or []
    out += ["### Plan changes", "", f"Replanned operations: {pc.get('replanned_operations')}. Shapes with more than one plan type: {len(changes)}.", ""]
    out += table(["shape", "plans in order", "p95 ratio slowest/fastest", "latency differs"],
                 [[short_id(c.get("shape_id")), " → ".join(c.get("plan_types_in_first_seen_order") or []),
                   c.get("p95_ratio_slowest_to_fastest_plan"), c.get("latency_differs_heuristic")] for c in changes[: lim["plan_changes"]]])

    wb = s.get("wait_breakdown") or {}
    wrows = [[k, f.get("ops_with_field"), f.get("ops_with_positive_value"), f.get("sum_ms"), f.get("max_ms")]
             for k, f in sorted((wb.get("fields") or {}).items()) if f.get("ops_with_field")]
    wl = s.get("write_latency_breakdown") or {}
    out += ["### Waits and write latency", ""] + table(["wait field", "ops with field", "ops > 0", "sum ms", "max ms"], wrows)
    if wl.get("write_operations_with_duration"):
        out += [f"Writes: {wl.get('write_operations_with_duration')} ops, total {fmt(wl.get('total_duration_ms'))} ms; flow control {fmt(wl.get('flow_control_ms_sum'))} ms "
                f"({wl.get('ops_with_positive_flow_control')} ops); write-concern wait {fmt(wl.get('write_concern_wait_ms_sum'))} ms "
                f"({wl.get('ops_with_positive_write_concern_wait')} ops); execution estimate {fmt(wl.get('execution_ms_estimate'))} ms; w values {counts(wl.get('write_concern_w_values') or {})}.", ""]

    an = anomalous_minutes(s, ex, args.breadth_min, lim["minutes"])
    base = an["base"]
    out += ["### Anomalous periods and minutes (UTC)", "",
            f"Flags compare each minute with this window's own medians per minute: records {fmt(base.get('median_records_per_min'))}, "
            f"slow ops {fmt(base.get('median_slow_per_min'))}, slow-op ms {fmt(base.get('median_slow_ms_per_min'))}, "
            f"warn/error {fmt(base.get('median_warn_error_per_min'))}, distinct shapes over threshold {fmt(base.get('median_shapes_over_per_min'))}; "
            f"{base.get('minutes_flagged', 0)} of {base.get('minutes_observed', 0)} minutes flagged in {an.get('periods_total', 0)} period(s). "
            "A flat window flags little; a window that is uniformly bad needs a baseline comparison.", ""]
    out += table(["period start", "end", "minutes", "records", "slow ops", "slow-op ms", "W/E/F", "peak minute", "why (minutes)"],
                 [[p["start"], p["end"], p["minutes"], p["records"], p["slow"], round(p["slow_ms"]), p["wef"], p["peak"]["minute"],
                   counts(p["reasons"], 5)] for p in an["periods"]])
    out += table(["top minute", "records", "slow ops", "slow-op ms", "W/E/F", "shapes > thr", "wait ms sums", "why"],
                 [[m["minute"], m["records"], m["slow"], round(m["slow_ms"]), m["wef"], m["shapes_over"], counts(m["waits"], 3),
                   ", ".join(m["reasons"])] for m in an["minutes"]])
    if an["gaps"]:
        out += ["Log gaps (no records while the median rate is ≥5/min): " + "; ".join(an["gaps"]), ""]

    codes = sorted(ex.codes.items(), key=lambda kv: (-kv[1]["count"], kv[0]))
    out += [f"### Error codeNames ({len(codes)} distinct)", ""]
    out += table(["codeName", "count", "severity", "message ids", "first seen", "last seen", "files"],
                 [[c, d["count"], counts(d["sev"]), counts(d["ids"], 3), iso(d["first"]), iso(d["last"]), counts(d["files"], 3)] for c, d in codes[: lim["codes"]]])

    ids = list(ex.ids.items())
    wef_ids = sorted([kv for kv in ids if any(s_ in WEF for s_ in kv[1]["sev"])], key=lambda kv: (-kv[1]["count"], kv[0]))
    info_ids = sorted([kv for kv in ids if not any(s_ in WEF for s_ in kv[1]["sev"])], key=lambda kv: (-kv[1]["count"], kv[0]))

    def id_row(mid: int, d: dict[str, Any]) -> list[Any]:
        return [mid, d["labels"].most_common(1)[0][0] if d["labels"] else "–", counts(d["sev"]), counts(d["comp"], 2),
                d["count"], iso(d["first"]), iso(d["last"]), counts(d["files"], 3)]

    headers = ["id", "message label", "severity", "component", "count", "first seen", "last seen", "files"]
    out += [f"### Warning/error/fatal message IDs ({len(wef_ids)} distinct)", ""] + table(headers, [id_row(m, d) for m, d in wef_ids[: lim["wef_ids"]]])
    out += [f"### Highest-volume informational message IDs ({len(info_ids)} distinct)", ""] + table(headers, [id_row(m, d) for m, d in info_ids[: lim["info_ids"]]])

    out += ["### Evidence excerpts (allowlisted fields only)", "",
            "Each line is rebuilt from allowlisted fields of the sanitized record (no error-message text, query, namespace, user or address).", ""]
    ex_lines = []
    for mid, d in wef_ids[: lim["excerpt_ids"]]:
        for tag, item in (("first", d["first_ex"]), ("last", d["last_ex"])):
            if item is not None and (tag == "first" or item is not d["first_ex"]):
                ex_lines.append(f"- id {mid} {tag}: `{json.dumps(item, sort_keys=True, ensure_ascii=False)[:420]}`")
    for sh in shapes[: lim["excerpt_shapes"]]:
        found = ex.shape_examples.get(sh.get("shape_id"))
        if found:
            ex_lines.append(f"- shape {short_id(sh.get('shape_id'))} slowest: `{json.dumps(found[1], sort_keys=True, ensure_ascii=False)[:420]}`")
    out += (ex_lines or ["_none_"]) + [""]

    if role["per_file"]:
        out += ["### Per-file breakdown", ""]
        rows = []
        for fname, summ in role["per_file"].items():
            fs = summ["summary"]
            fshapes = (fs.get("shape_analysis") or {}).get("top_shapes", [])[: lim["per_file_shapes"]]
            fcodes = sorted(((c, d["files"].get(fname, 0)) for c, d in ex.codes.items() if d["files"].get(fname)), key=lambda kv: -kv[1])
            fvers = [v for v, d in ex.versions.items() if d["files"].get(fname)]
            cov = fs.get("time_coverage_utc") or {}
            rows.append([fname, fs.get("analyzed_records"), fs.get("malformed_records"), f"{cov.get('start')} → {cov.get('end')}",
                         ", ".join(fvers) or "–", counts(fs.get("counts_by_severity") or {}, 4), counts(fs.get("counts_by_process") or {}, 2),
                         (fs.get("slow_operations") or {}).get("candidate_records_over_threshold"),
                         "; ".join(f"{short_id(x.get('shape_id'))} n={x.get('count')} p95={fmt(x.get('p95_ms'))}" for x in fshapes) or "–",
                         counts(dict(fcodes), 3), counts((fs.get("event_signals") or {}).get("counts_by_heuristic_category") or {}, 4)])
        out += table(["file", "records", "malformed", "coverage UTC", "version", "severity", "process", "> thr", "top shapes", "codeNames", "signals"], rows)
    return out


def render_comparison(cmp: dict[str, Any], lim: dict[str, int]) -> list[str]:
    out = ["## Baseline vs. incident", ""]
    w = cmp.get("windows") or {}
    out += [f"Baseline minutes: {fmt((w.get('baseline') or {}).get('minutes'))}; incident minutes: {fmt((w.get('incident') or {}).get('minutes'))}; "
            f"same sanitizer batch: {fmt(w.get('same_sanitizer_batch'))}.", ""]
    sh = cmp.get("shapes") or {}
    changed = sh.get("changed") or []
    out += ["### Changed shapes (largest total-ms increase first)", ""]
    out += table(["shape", "count b→i", "rate/min b→i", "p95 b→i (ratio)", "Δ total ms", "docs/ret ratio", "plans b → i", "new plans"],
                 [[short_id(c["shape_id"]), f"{fmt(c['count']['baseline'])}→{fmt(c['count']['incident'])}",
                   f"{fmt(c['rate_per_min']['baseline'], 2)}→{fmt(c['rate_per_min']['incident'], 2)}",
                   f"{fmt(c['p95_ms']['baseline'])}→{fmt(c['p95_ms']['incident'])} ({fmt(c['p95_ms']['ratio'], 2)})",
                   c["total_ms"]["delta"], c["docs_examined_per_returned"]["ratio"],
                   f"{'+'.join(c['plan_types']['baseline']) or '–'} → {'+'.join(c['plan_types']['incident']) or '–'}",
                   ", ".join(c["plan_types"]["new_plan_types_in_incident"]) or "–"] for c in changed[: lim["cmp_shapes"]]])
    appeared = sh.get("appeared") or []
    out += [f"### Shapes in incident but not baseline ({len(appeared)})", ""]
    out += table(["shape", "status", "count", "rate/min", "p95", "total ms", "plans", "collscan"],
                 [[short_id(a["shape_id"]), a["status"], a["incident_count"], a["incident_rate_per_min"], a["incident_p95_ms"],
                   a["incident_total_ms"], "+".join(a["incident_plan_types"]) or "–", fmt(a["incident_collscan_share"], 2)] for a in appeared[: lim["cmp_shapes"]]])
    out += [f"Shapes in baseline but not incident: {len(sh.get('disappeared') or [])}. Incident shapes not comparable across batches: {sh.get('incident_shapes_not_comparable_across_batches')}.", ""]
    waits = [[k, v.get("baseline_avg_ms_per_op"), v.get("incident_avg_ms_per_op"), v.get("ratio")]
             for k, v in sorted((cmp.get("wait_time_per_operation") or {}).items())
             if v.get("baseline_avg_ms_per_op") is not None or v.get("incident_avg_ms_per_op") is not None]
    out += ["### Wait time per operation", ""] + table(["wait", "baseline avg ms/op", "incident avg ms/op", "ratio"], waits)
    rates = [[k, v.get("baseline_per_min"), v.get("incident_per_min"), v.get("ratio")] for k, v in sorted((cmp.get("event_signal_rates") or {}).items())]
    out += ["### Event-signal rates per minute", ""] + table(["signal", "baseline", "incident", "ratio"], rates)
    wl = cmp.get("write_latency") or {}
    out += ["Write latency: " + "; ".join(f"{k} {json.dumps(v, sort_keys=True)}" for k, v in wl.items()), ""]
    out += ["Caveats:"] + [f"- {c}" for c in cmp.get("caveats", [])] + [""]
    return out


LIMITS = [
    {"shapes": 10, "plan_changes": 10, "minutes": 15, "codes": 20, "wef_ids": 20, "info_ids": 10, "excerpt_ids": 10,
     "excerpt_shapes": 5, "per_file_shapes": 3, "cmp_shapes": 10, "lifecycle": 20},
    {"shapes": 6, "plan_changes": 5, "minutes": 10, "codes": 12, "wef_ids": 12, "info_ids": 6, "excerpt_ids": 6,
     "excerpt_shapes": 3, "per_file_shapes": 2, "cmp_shapes": 6, "lifecycle": 10},
    {"shapes": 3, "plan_changes": 3, "minutes": 5, "codes": 6, "wef_ids": 6, "info_ids": 3, "excerpt_ids": 3,
     "excerpt_shapes": 1, "per_file_shapes": 1, "cmp_shapes": 3, "lifecycle": 5},
]


def render_brief(roles: list[dict[str, Any]], cmp: dict[str, Any] | None, gate_rows: list[list[Any]], args: argparse.Namespace,
                 lim: dict[str, int], level: int) -> str:
    lines = [
        "# MongoDB log analysis brief",
        "",
        f"Generated locally by `run_pipeline.py` {PIPELINE_VERSION} (brief schema {BRIEF_SCHEMA}, detail level {level}). "
        "Every input was sanitized and its watermark verified before analysis. This brief holds only aggregates and "
        "allowlisted, re-redacted fields: the assistant should read this file and not the raw or cleansed logs. "
        "Counts are heuristics over version-dependent fields; treat findings as leads to corroborate.",
        "",
        "## Sanitization gate and inputs",
        "",
    ]
    lines += table(["file", "role", "watermark", "sanitizer", "batch", "lines sanitized", "JSON lines", "plain-text lines"], gate_rows)
    for role in roles:
        lines += render_role(role, args, lim)
    if cmp is not None:
        lines += render_comparison(cmp, lim)
    lines += ["## Files for deeper (still sanitized) detail", "",
              "- `summaries/<role>.summary.json` – full summarizer output (all tracked shapes, minute buckets, distributions).",
              "- `summaries/per-file/input-NNN.<role>.summary.json` – per-file summaries when a role has several files.",
              "- `comparison.json` – baseline vs. incident comparison (comparison runs only).",
              "- Open these only for a specific detail missing from the brief; do not open `cleansed/` log files.", ""]
    return "\n".join(lines)


# --------------------------------------------------------------------------- CLI

def make_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=("Local, offline pipeline: sanitize -> verify watermark -> summarize -> compare (optional) -> brief.md. "
                     "The AI reads only brief.md. Inputs are never modified; the output directory must not exist."),
        epilog=("Examples:\n"
                "  run_pipeline.py ./mongodb.log.gz --out ./mongod-brief\n"
                "  run_pipeline.py ./mongodb.log.gz --start 2026-01-15T14:00:00Z --end 2026-01-15T15:00:00Z --out ./brief-1400\n"
                "  run_pipeline.py ./incident.log.gz --baseline ./normal-day.log.gz --out ./brief-cmp\n"
                "  run_pipeline.py ./mongodb.log.gz --baseline-start 2026-01-15T13:00:00Z --baseline-end 2026-01-15T13:30:00Z \\\n"
                "      --start 2026-01-15T14:00:00Z --end 2026-01-15T14:30:00Z --out ./brief-same-file\n"
                "Exit codes: 0 ok, 2 usage/stage error, 3 sanitization gate failed, 4 brief failed its residual scan."),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("logs", nargs="+", help="incident/primary log files (.jsonl, .log, optionally .gz); several related files are one batch")
    parser.add_argument("--baseline", nargs="+", default=[], help="optional baseline (normal-period) log files to compare against")
    parser.add_argument("--out", required=True, help="new output directory (refused if it already exists)")
    parser.add_argument("--start", help="incident window start, ISO-8601 with offset or Z (inclusive)")
    parser.add_argument("--end", help="incident window end, ISO-8601 with offset or Z (exclusive)")
    parser.add_argument("--baseline-start", help="baseline window start; with no --baseline files the incident files are reused")
    parser.add_argument("--baseline-end", help="baseline window end (exclusive)")
    parser.add_argument("--slow-ms", type=float, default=100.0, help="slow-operation heuristic threshold in ms (default 100)")
    parser.add_argument("--breadth-min", type=int, default=DEFAULT_BREADTH_MIN, help="distinct slow shapes per minute that flags shared pressure")
    parser.add_argument("--max-brief-chars", type=int, default=DEFAULT_MAX_BRIEF_CHARS, help=f"brief size budget in characters (default {DEFAULT_MAX_BRIEF_CHARS}, about 14k tokens)")
    return parser


def check_inputs(raw: list[str], role: str, offset: int) -> list[Path]:
    paths = []
    for index, item in enumerate(raw, 1):
        position = f"{role} log argument {index}"
        path = Path(item)
        if not path.name.lower().endswith(ACCEPTED_SUFFIXES):
            raise PipelineError("arguments", f"{position}: unsupported extension; use .jsonl, .log, .txt or .gz")
        if not path.is_file():
            raise PipelineError("arguments", f"{position}: not an existing regular file")
        try:
            with path.open("rb") as stream:
                stream.read(1)
        except OSError:
            raise PipelineError("arguments", f"{position}: cannot be opened for reading")
        paths.append(path.resolve())
    return paths


def run(argv: list[str] | None = None) -> int:
    parser = make_parser()
    args = parser.parse_args(argv)
    raw_argv = sys.argv[1:] if argv is None else argv
    threshold_selected = any(a == "--slow-ms" or a.startswith("--slow-ms=") for a in raw_argv)
    if not math.isfinite(args.slow_ms) or args.slow_ms < 0:
        raise PipelineError("arguments", "--slow-ms must be a finite non-negative number")
    if not 2 <= args.breadth_min <= 1000:
        raise PipelineError("arguments", "--breadth-min must be between 2 and 1000")
    if args.max_brief_chars < 8000:
        raise PipelineError("arguments", "--max-brief-chars must be at least 8000")
    windows = {"incident": (parse_window("--start", args.start), parse_window("--end", args.end)),
               "baseline": (parse_window("--baseline-start", args.baseline_start), parse_window("--baseline-end", args.baseline_end))}
    for name, (s, e) in windows.items():
        if s is not None and e is not None and s >= e:
            raise PipelineError("arguments", f"{name} window start must be earlier than its end")
    incident_paths = check_inputs(args.logs, "incident", 0)
    baseline_paths = check_inputs(args.baseline, "baseline", len(incident_paths))
    all_paths = incident_paths + baseline_paths
    if len(all_paths) > MAX_LOGS:
        raise PipelineError("arguments", f"at most {MAX_LOGS} log files per run")
    if len(set(all_paths)) != len(all_paths):
        raise PipelineError("arguments", "the same file was given more than once")
    compare_mode = bool(baseline_paths) or windows["baseline"] != (None, None)
    if not baseline_paths and compare_mode and windows["incident"] == (None, None):
        raise PipelineError("arguments", "same-file comparison needs --start/--end for the incident window too")

    out = Path(args.out)
    if out.exists():
        raise PipelineError("arguments", "--out already exists; refusing to overwrite (choose a new directory)")
    if not out.parent.resolve().is_dir():
        raise PipelineError("arguments", "the parent of --out does not exist")
    out_resolved = out.resolve()
    for path in all_paths:
        if out_resolved == path or out_resolved in path.parents:
            raise PipelineError("arguments", "--out must not contain or equal an input path")
    out.mkdir()
    try:
        progress = Progress(out, len(all_paths))
        return _stages(args, out, all_paths, incident_paths, baseline_paths, windows, compare_mode, threshold_selected, progress)
    except BaseException:
        shutil.rmtree(out, ignore_errors=True)  # only the new directory this run created
        raise


def _stages(args: argparse.Namespace, out: Path, all_paths: list[Path], incident_paths: list[Path], baseline_paths: list[Path],
            windows: dict[str, tuple[datetime | None, datetime | None]], compare_mode: bool, threshold_selected: bool,
            progress: Progress) -> int:
    (out / "summaries").mkdir()

    # 1. sanitize (one batch so aliases are comparable across files and windows)
    progress.update(stage="sanitize")
    try:
        results = sanitize_batch(all_paths, out / "cleansed",
                                 progress=lambda index, lines: progress.update(file_index=index, lines_sanitized=lines))
    except FileExistsError:
        raise PipelineError("sanitize", "a cleansed output already exists; refusing to overwrite")
    except ValueError as exc:
        text = str(exc)
        if re.fullmatch(r"known-pattern residual scan found \d+ possible sensitive value\(s\); no output or stamp was published", text):
            raise PipelineError("sanitize", text + ". The input contains a pattern the sanitizer could not neutralize; "
                                "pre-clean it locally or report the field name (not the value) so the sanitizer can be extended", code=4)
        raise PipelineError("sanitize", f"sanitizer failed ({type(exc).__name__}); inputs were not modified")
    except Exception as exc:  # never echo exception text: it may quote input
        raise PipelineError("sanitize", f"sanitizer failed ({type(exc).__name__}); inputs were not modified")
    progress.update(stage="verify", lines_sanitized=sum(r["lines_processed"] for r in results))
    names = [f"input-{i:03d}" for i in range(1, len(all_paths) + 1)]
    cleansed = {name: Path(r["output"]) for name, r in zip(names, results)}

    # 2. verify every output (mandatory gate)
    marks: dict[str, dict[str, Any]] = {}
    for name in names:
        ok, detail, mark = verify_cleansed(cleansed[name])
        if not ok or mark is None:
            print(REFUSAL_MESSAGE, file=sys.stderr)
            raise PipelineError("verify", f"{name} failed the sanitization-watermark gate: {detail}", code=3)
        marks[name] = mark
    if len({m.get("batch_id") for m in marks.values()}) != 1:
        raise PipelineError("verify", "cleansed outputs do not share one sanitizer batch")

    role_files = {"incident": [(n, cleansed[n]) for n in names[: len(incident_paths)]]}
    if compare_mode:
        role_files["baseline"] = [(n, cleansed[n]) for n in names[len(incident_paths):]] or role_files["incident"]

    # 3. summarize (+ allowlisted extraction) per role, in one pass per role
    roles = []
    for role in ("baseline", "incident"):
        if role not in role_files:
            continue
        progress.update(stage=f"summarize {role}")
        data = run_role(role, role_files[role], args, windows[role], marks, threshold_selected)
        with (out / "summaries" / f"{role}.summary.json").open("x", encoding="utf-8") as stream:
            json.dump(data["summary"], stream, indent=2, sort_keys=True, ensure_ascii=False)
        if data["per_file"]:
            (out / "summaries" / "per-file").mkdir(exist_ok=True)
            for fname, summ in data["per_file"].items():
                target = out / "summaries" / "per-file" / f"{fname}.{role}.summary.json"
                with target.open("x", encoding="utf-8") as stream:
                    json.dump(summ, stream, indent=2, sort_keys=True, ensure_ascii=False)
        roles.append(data)

    # 4. compare
    cmp = None
    if compare_mode:
        by_role = {r["role"]: r for r in roles}
        cmp = compare(by_role["baseline"]["summary"]["summary"], by_role["incident"]["summary"]["summary"], 1)
        with (out / "comparison.json").open("x", encoding="utf-8") as stream:
            json.dump(cmp, stream, indent=2, sort_keys=True, ensure_ascii=False)

    # 5. brief (shrink detail until it fits the budget)
    progress.update(stage="brief")
    role_of = {n: "incident" for n in names[: len(incident_paths)]}
    role_of.update({n: "baseline" for n in names[len(incident_paths):]})
    if compare_mode and not baseline_paths:
        role_of = {n: "incident + baseline (windows)" for n in names}
    gate_rows = [[n, role_of[n], "verified", marks[n].get("sanitizer_version"), str(marks[n].get("batch_id"))[:8],
                  r["lines_processed"], r["json_lines_sanitized"], r["plain_text_lines_sanitized"]] for n, r in zip(names, results)]
    ordered = sorted(roles, key=lambda r: 0 if r["role"] == "incident" else 1)
    brief = ""
    for level, lim in enumerate(LIMITS):
        brief = render_brief(ordered, cmp, gate_rows, args, lim, level)
        if len(brief) <= args.max_brief_chars:
            break
    if len(brief) > args.max_brief_chars:
        cut = brief.rfind("\n", 0, args.max_brief_chars - 200)
        brief = brief[: max(cut, 0)] + "\n\n_Brief truncated to fit the size budget; see summaries/*.json for the rest._\n"
    findings = residual_findings(brief)
    if findings:
        raise PipelineError("brief", f"residual scan flagged {findings} possible sensitive value(s); brief not written", code=4)
    with (out / "brief.md").open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(brief)
    manifest = {
        "pipeline_version": PIPELINE_VERSION, "brief_schema": BRIEF_SCHEMA, "mode": "comparison" if compare_mode else "single",
        "files": [{"name": n, "role": role_of[n], "argument_position": i + 1} for i, n in enumerate(names)],
        "stages": ["sanitize", "verify", "summarize", *(["compare"] if compare_mode else []), "brief"],
        "brief_chars": len(brief), "brief_tokens_estimate": len(brief) // 4,
    }
    with (out / "pipeline-manifest.json").open("x", encoding="utf-8") as stream:
        json.dump(manifest, stream, indent=2, sort_keys=True)
    progress.update(status="done", stage="done", brief_chars=len(brief))
    print(json.dumps({"status": "ok", "brief": str((out / "brief.md").resolve()), "brief_chars": len(brief),
                      "brief_tokens_estimate": len(brief) // 4, "files": manifest["files"],
                      "next_step": "Read only brief.md; do not open the input or cleansed log files."}, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    try:
        return run(argv)
    except PipelineError as exc:
        print(f"run_pipeline: {exc.stage} failed: {exc.message}", file=sys.stderr)
        return exc.code
    except KeyboardInterrupt:
        print("run_pipeline: interrupted", file=sys.stderr)
        return 130
    except Exception as exc:  # last resort: type only, never the message (could quote log content)
        print(f"run_pipeline: unexpected {type(exc).__name__}; no log content is shown. Re-run with a smaller file to isolate.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
