# Local pipeline and the analysis brief

`scripts/run_pipeline.py` runs every stage offline with the standard library only: sanitize (one batch) → verify every watermark → summarize → compare (with a baseline) → `brief.md`. It runs wherever the file is: on the user's machine (local coding agent) or in a chat tool's sandbox on an uploaded file (for example Glean). The assistant reads the brief, not the logs. Atlas download names such as `<host>_<start>_<end>_mongodb.gz` are accepted (`.jsonl`, `.log`, `.txt`, any `.gz`).

## Output directory (`--out`, must not exist)

| Path | Contents | Assistant may read |
|---|---|---|
| `brief.md` | Compact report, size-bounded (default ≤56,000 chars, about 14k tokens; `--max-brief-chars`) | Yes, first and usually only |
| `summaries/incident.summary.json`, `baseline.summary.json` | Full summarizer output (up to 500 shapes, minute buckets) | Only for a specific missing detail |
| `summaries/per-file/input-NNN.<role>.summary.json` | Per-file summaries (multi-file roles) | Only if needed |
| `comparison.json` | `compare_mongod_summaries.py` output | Only if needed |
| `pipeline-manifest.json` | Stages, file labels with argument position, brief size | Yes |
| `progress.json` | Live stage, lines sanitized, timestamps (for background runs) | Yes |
| `cleansed/` | Watermarked sanitized logs | **No.** They exist so the user can re-run tools or share them |

Files are labelled `input-001…` in argument order (incident files first, then baseline). Paths and names are never written. Ask the user which argument was which if it matters.

## Brief sections

- **Sanitization gate and inputs:** per-file watermark status, sanitizer version, batch prefix, and line counts (JSON vs. plain text).
- **Coverage notes:** parsed vs. malformed lines, window in/out/excluded counts, UTC coverage and source offsets, records without aware timestamps or message `id`s, shape truncation, weak-fallback shapes, bounded-tracking overflow, missing server version, threshold kind. Read these before any conclusion.
- **Server version and lifecycle:** `buildInfo.version` from startup `Build Info` events with first/last seen per file; startup, shutdown, and replica-state events in time order. Without a Build Info event in scope, the version is unknown.
- **Top query shapes, plan changes, waits and write latency:** from the summarizer (see [performance-patterns.md](performance-patterns.md)). Shape IDs are shortened (`first10…last6`); full IDs are in the summary JSON.
- **Anomalous periods and minutes:** minutes far above *this window's own* medians (volume ≥3×, slow ops ≥3×, slow-op ms ≥3×, warn/error ≥3×, or distinct slow shapes ≥2× and ≥`--breadth-min`). Adjacent flagged minutes (≤2 min apart) merge into periods ranked by score. Gaps of ≥5 empty minutes are listed when the median rate is ≥5/min. A uniformly bad window flags little, so use a baseline.
- **Error codeNames:** allowlisted `codeName`/`errName` tokens (nested up to three levels, never inside command/filter bodies) with counts, severities, message ids, first/last seen, and files.
- **Message IDs:** warning/error/fatal IDs and the highest-volume informational IDs with a re-redacted message label, severity, component, count, first/last seen, and files.
- **Evidence excerpts:** for warning/error IDs, the first and last occurrence; for top shapes, the slowest operation. Each is *rebuilt* from allowlisted fields: time, file label, severity, component, id, redacted label, mongod/mongos, op/type, numeric metrics, plan type (stages only), codeName, synthetic app alias, replan category, waits, and shortened shape hash. No `errmsg`, query, filter, namespace, user, host, or address is copied. Cite these as short excerpts in reports.
- **Per-file breakdown:** records, coverage, version, severity, process, slow counts, top shapes, codeNames, and signals per file. Use it to separate mongos from shards or one host from another.
- **Baseline vs. incident:** changed, new, and missing shapes, waits per op, signal rates per minute, write latency, and caveats.

If the brief exceeds the budget, detail levels shrink (fewer rows per table) before a last-resort truncation, which is noted in the brief.

## Safety properties (tested)

- Inputs are hashed before and after and are unchanged. An existing `--out` is refused; a failed run removes only the directory it created.
- Error messages name the stage and argument position, never log lines, file names, or exception text (exception *type* only).
- Exit 3 means the sanitization gate failed: give the standard "Please run the sanitized script" reply. Exit 4 means the sanitizer's or the brief's residual known-pattern scan found a value it could not neutralize, and nothing was published.
- No network, Atlas, or database access; no third-party imports.

## Limits

The extraction is heuristic and version-dependent. Legacy plain-text lines are sanitized but counted as malformed and not analyzed. Message labels pass through the summarizer's redactor, which is best-effort. Organization-specific values can survive sanitization, so the brief should be reviewed before it is shared outside the team. Throughput is roughly 1,500–2,000 lines/s (a 50k-line, 4-hour synthetic Atlas shard log took about 29 s). Use the background pattern in `SKILL.md` when a run could exceed a tool's command time limit.
