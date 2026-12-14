#!/usr/bin/env python3
"""Compare a baseline and an incident summary produced by summarize_mongod_logs.py.

Offline and standard-library only. Reads two summary JSON files (never raw logs),
refuses summaries that did not pass the sanitization-watermark gate, and reports
what changed between the windows: new/missing shapes, per-shape latency and
examination changes, plan-type changes, wait-time and write-latency shifts, and
per-minute event-signal rates. Every output is a heuristic clue, not proof.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

SUPPORTED_SCHEMA = 2
SERVER_HASH_KINDS = {"query_shape_hash", "plan_cache_shape_hash"}


class SummaryError(ValueError):
    pass


def load_summary(path: Path, label: str) -> dict[str, Any]:
    if not path.is_file():
        raise SummaryError(f"{label} summary is not a readable file")
    try:
        with path.open("r", encoding="utf-8") as stream:
            data = json.load(stream)
    except (OSError, json.JSONDecodeError):
        raise SummaryError(f"{label} summary is not valid JSON")
    if not isinstance(data, dict) or data.get("summary_schema_version") != SUPPORTED_SCHEMA:
        raise SummaryError(f"{label} summary has an unsupported schema; re-run the current summarize_mongod_logs.py")
    summary = data.get("summary")
    if not isinstance(summary, dict) or summary.get("sanitization_watermark_verified") is not True:
        raise SummaryError(f"{label} summary was not produced from watermark-verified (sanitized) logs; please run the sanitized script first")
    return summary


def _parse(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def window_minutes(summary: dict[str, Any]) -> float | None:
    window = summary.get("time_window") or {}
    start = _parse(window.get("start_utc_inclusive")) if window.get("applied") else None
    end = _parse(window.get("end_utc_exclusive")) if window.get("applied") else None
    coverage = summary.get("time_coverage_utc") or {}
    start = start or _parse(coverage.get("start"))
    end = end or _parse(coverage.get("end"))
    if start is None or end is None or end <= start:
        return None
    return max((end - start).total_seconds() / 60.0, 1.0)


def rate(count: Any, minutes: float | None) -> float | None:
    if not isinstance(count, (int, float)) or minutes is None:
        return None
    return round(count / minutes, 4)


def ratio(new: Any, old: Any) -> float | None:
    if not isinstance(new, (int, float)) or not isinstance(old, (int, float)) or old <= 0:
        return None
    return round(new / old, 3)


def plan_types(shape: dict[str, Any]) -> list[str]:
    return [p.get("plan_type") for p in shape.get("plans", []) if p.get("plan_type") != "__not_logged__"]


def compare(base: dict[str, Any], inc: dict[str, Any], min_count: int) -> dict[str, Any]:
    base_min, inc_min = window_minutes(base), window_minutes(inc)
    base_batch = (base.get("sanitization") or {}).get("batch_id")
    inc_batch = (inc.get("sanitization") or {}).get("batch_id")
    same_batch = bool(base_batch) and base_batch == inc_batch
    caveats = [
        "Correlation between windows is not causation; corroborate with server metrics, explain output and application telemetry.",
        "Rates are normalized per minute of each window; windows of very different length or load can still mislead.",
    ]
    if not same_batch:
        caveats.append("Summaries come from different sanitizer batches: weak_fallback shapes, namespace and app aliases are NOT comparable; only server-computed shape hashes are matched.")
    if base.get("slow_ms_threshold") != inc.get("slow_ms_threshold"):
        caveats.append("The two summaries used different --slow-ms thresholds; over-threshold counts are not directly comparable.")
    for label, s in (("baseline", base), ("incident", inc)):
        for warning in (s.get("sanitization") or {}).get("warnings", []):
            caveats.append(f"{label}: {warning}")

    def comparable(shape: dict[str, Any]) -> bool:
        return shape.get("key_kind") in SERVER_HASH_KINDS or same_batch

    def index(summary: dict[str, Any]) -> dict[tuple[str, str], dict[str, Any]]:
        shapes = (summary.get("shape_analysis") or {}).get("top_shapes", [])
        return {(s.get("key_kind"), s.get("shape_id")): s for s in shapes if comparable(s)}

    base_idx, inc_idx = index(base), index(inc)
    base_truncated = bool((base.get("shape_analysis") or {}).get("shapes_truncated"))
    inc_truncated = bool((inc.get("shape_analysis") or {}).get("shapes_truncated"))
    skipped = sum(1 for s in (inc.get("shape_analysis") or {}).get("top_shapes", []) if not comparable(s))

    changed, appeared, disappeared = [], [], []
    for key, shape in inc_idx.items():
        if shape.get("count", 0) < min_count:
            continue
        old = base_idx.get(key)
        if old is None:
            appeared.append({
                "shape_id": shape.get("shape_id"), "key_kind": shape.get("key_kind"),
                "status": "not_in_baseline_top_shapes" if base_truncated else "new_in_incident",
                "incident_count": shape.get("count"), "incident_rate_per_min": rate(shape.get("count"), inc_min),
                "incident_total_ms": shape.get("total_ms"), "incident_p95_ms": shape.get("p95_ms"),
                "incident_plan_types": plan_types(shape), "incident_collscan_share": shape.get("collscan_share"),
            })
            continue
        base_plans, inc_plans = plan_types(old), plan_types(shape)
        changed.append({
            "shape_id": shape.get("shape_id"), "key_kind": shape.get("key_kind"),
            "count": {"baseline": old.get("count"), "incident": shape.get("count")},
            "rate_per_min": {"baseline": rate(old.get("count"), base_min), "incident": rate(shape.get("count"), inc_min)},
            "p95_ms": {"baseline": old.get("p95_ms"), "incident": shape.get("p95_ms"), "ratio": ratio(shape.get("p95_ms"), old.get("p95_ms"))},
            "total_ms": {"baseline": old.get("total_ms"), "incident": shape.get("total_ms"),
                         "delta": round((shape.get("total_ms") or 0) - (old.get("total_ms") or 0), 3)},
            "docs_examined_per_returned": {"baseline": old.get("docs_examined_per_returned"), "incident": shape.get("docs_examined_per_returned"),
                                           "ratio": ratio(shape.get("docs_examined_per_returned"), old.get("docs_examined_per_returned"))},
            "collscan_share": {"baseline": old.get("collscan_share"), "incident": shape.get("collscan_share")},
            "plan_types": {"baseline": base_plans, "incident": inc_plans,
                           "new_plan_types_in_incident": sorted(set(inc_plans) - set(base_plans))},
            "replanned_count": {"baseline": old.get("replanned_count"), "incident": shape.get("replanned_count")},
        })
    for key, shape in base_idx.items():
        if key not in inc_idx and shape.get("count", 0) >= min_count:
            disappeared.append({
                "shape_id": shape.get("shape_id"), "key_kind": shape.get("key_kind"),
                "status": "not_in_incident_top_shapes" if inc_truncated else "absent_in_incident",
                "baseline_count": shape.get("count"), "baseline_p95_ms": shape.get("p95_ms"),
            })
    changed.sort(key=lambda c: (-(c["total_ms"]["delta"]), c["shape_id"] or ""))
    appeared.sort(key=lambda c: (-(c.get("incident_total_ms") or 0), c["shape_id"] or ""))

    def signal_rates() -> dict[str, Any]:
        b = ((base.get("event_signals") or {}).get("counts_by_heuristic_category") or {})
        i = ((inc.get("event_signals") or {}).get("counts_by_heuristic_category") or {})
        out = {}
        for name in sorted(set(b) | set(i)):
            br, ir = rate(b.get(name, 0), base_min), rate(i.get(name, 0), inc_min)
            out[name] = {"baseline_per_min": br, "incident_per_min": ir, "ratio": ratio(ir, br)}
        return out

    def wait_avgs(summary: dict[str, Any]) -> dict[str, Any]:
        wb = summary.get("wait_breakdown") or {}
        ops = wb.get("operations_with_duration") or 0
        return {name: (round(f["sum_ms"] / ops, 3) if ops and f.get("sum_ms") is not None else None)
                for name, f in (wb.get("fields") or {}).items()}

    bw, iw = wait_avgs(base), wait_avgs(inc)
    waits = {name: {"baseline_avg_ms_per_op": bw.get(name), "incident_avg_ms_per_op": iw.get(name),
                    "ratio": ratio(iw.get(name), bw.get(name))} for name in sorted(set(bw) | set(iw))}

    def write_view(summary: dict[str, Any]) -> dict[str, Any]:
        w = summary.get("write_latency_breakdown") or {}
        n = w.get("write_operations_with_duration") or 0
        def avg(field: str) -> float | None:
            value = w.get(field)
            return round(value / n, 3) if n and isinstance(value, (int, float)) else None
        return {"write_ops": n, "avg_duration_ms": avg("total_duration_ms"), "avg_flow_control_ms": avg("flow_control_ms_sum"),
                "avg_write_concern_wait_ms": avg("write_concern_wait_ms_sum"), "avg_execution_ms_estimate": avg("execution_ms_estimate")}

    breadth = {
        "baseline_minutes_flagged": (base.get("contention_breadth") or {}).get("minutes_flagged"),
        "incident_minutes_flagged": (inc.get("contention_breadth") or {}).get("minutes_flagged"),
        "incident_top_minutes": ((inc.get("contention_breadth") or {}).get("minutes_with_multi_shape_slowdown") or [])[:10],
    }
    return {
        "comparison_schema_version": 1,
        "windows": {
            "baseline": {"minutes": round(base_min, 3) if base_min else None, "coverage_utc": base.get("time_coverage_utc"),
                         "time_window": base.get("time_window"), "analyzed_records": base.get("analyzed_records")},
            "incident": {"minutes": round(inc_min, 3) if inc_min else None, "coverage_utc": inc.get("time_coverage_utc"),
                         "time_window": inc.get("time_window"), "analyzed_records": inc.get("analyzed_records")},
            "same_sanitizer_batch": same_batch,
        },
        "shapes": {
            "changed": changed,
            "appeared": appeared,
            "disappeared": disappeared,
            "incident_shapes_not_comparable_across_batches": skipped,
            "baseline_shapes_truncated": base_truncated,
            "incident_shapes_truncated": inc_truncated,
            "min_count": min_count,
        },
        "wait_time_per_operation": waits,
        "write_latency": {"baseline": write_view(base), "incident": write_view(inc)},
        "contention_breadth": breadth,
        "event_signal_rates": signal_rates(),
        "caveats": caveats,
    }


def make_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=("Compare baseline vs. incident summaries from summarize_mongod_logs.py. Offline only; reads summary JSON, "
                     "never raw logs, and refuses summaries not built from watermark-verified sanitized logs."),
        epilog=("Example:\n"
                "  summarize_mongod_logs.py --slow-ms 100 --top-shapes 500 --start 2026-01-15T13:00:00Z --end 2026-01-15T13:30:00Z -o base.json ./cleansed/*\n"
                "  summarize_mongod_logs.py --slow-ms 100 --top-shapes 500 --start 2026-01-15T14:00:00Z --end 2026-01-15T14:30:00Z -o inc.json ./cleansed/*\n"
                "  compare_mongod_summaries.py --baseline base.json --incident inc.json\n"
                "Use the same --slow-ms and a large --top-shapes for both windows."),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--baseline", required=True, type=Path, help="summary JSON for the normal/baseline window")
    parser.add_argument("--incident", required=True, type=Path, help="summary JSON for the incident window")
    parser.add_argument("--min-count", type=int, default=1, help="ignore shapes with fewer operations than this (default: 1)")
    parser.add_argument("-o", "--output", type=Path, help="write comparison JSON to a new file; refuses existing paths (default: stdout)")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = make_parser()
    args = parser.parse_args(argv)
    if args.min_count < 1:
        parser.error("--min-count must be at least 1")
    if args.output is not None:
        if args.output.exists():
            parser.error("output already exists; refusing to overwrite")
        if args.output.resolve() in {args.baseline.resolve(), args.incident.resolve()}:
            parser.error("output path is also an input; refusing to overwrite input")
    try:
        result = compare(load_summary(args.baseline, "baseline"), load_summary(args.incident, "incident"), args.min_count)
    except SummaryError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    rendered = json.dumps(result, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    if args.output is None:
        sys.stdout.write(rendered)
        return 0
    try:
        with args.output.open("x", encoding="utf-8", newline="\n") as stream:
            stream.write(rendered)
    except OSError as exc:
        print(f"error: cannot write output: {exc.strerror or exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
