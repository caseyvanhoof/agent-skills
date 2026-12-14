---
name: mongodb-logging-analysis
description: Analyze user-provided or explicitly retrieved mongod logs (on-premises Enterprise Advanced and Atlas) for performance, security, authentication/audit, client connectivity, memory/disk spill, replication, storage, and operational incidents. Trigger phrases include “analyze mongod logs,” “investigate slow queries,” “review MongoDB audit/access logs,” “troubleshoot mongod connection errors,” and “investigate MongoDB security warnings.” Unsanitized log files (uploaded or local path) are sanitized automatically by the bundled pipeline before analysis; the assistant reads only the resulting brief.
---

# mongod logging analysis

Use this skill to investigate evidence in mongod logs from on-premises (Enterprise Advanced) and Atlas deployments. Analyze the supplied evidence; do not imply access to a deployment or to Atlas unless an approved retrieval actually succeeded.

## Default path: sanitize automatically, then read only the brief

Unsanitized logs are **not** refused when they arrive as a file. Run [run_pipeline.py](scripts/run_pipeline.py) on the file and read **only** the brief it writes. It sanitizes every input as one batch, verifies each watermark, summarizes, compares when a baseline is given, and writes only aggregates and allowlisted, re-redacted fields. Inputs are never modified, and an existing `--out` is refused. Already-watermarked files go through the same command.

**Where the file is:**
- **Uploaded in a chat tool with a sandbox (for example Glean):** use the staged sandbox path listed for the attachment (for example `/home/user/<filename>`). Do **not** read the log with a document reader, `cat`/`head`/`tail`/`grep`/`less`, or Python, and do not open any extracted-text copy (such as `*.parsed.txt`). Pass the path to the script only.
- **Local coding agent (Claude Code, Codex, Cursor, Copilot agent):** use the path the user gave. Do not open it first.
- **Several files** (mongos + shards, or several nodes): pass them all in one run so aliases stay consistent.

```sh
SK=<directory containing this SKILL.md>
OUT=/home/user/mongod-run-$(date -u +%Y%m%dT%H%M%SZ)     # new dir; outside any folder shown to users
python3 "$SK/scripts/run_pipeline.py" <LOG> [<RELATED_LOG> ...] --out "$OUT"                    # one window
python3 "$SK/scripts/run_pipeline.py" <INCIDENT_LOG> --baseline <NORMAL_LOG> --out "$OUT"       # comparison
python3 "$SK/scripts/run_pipeline.py" <LOG> --start <ISO+offset> --end <ISO+offset> \
    [--baseline-start <ISO+offset> --baseline-end <ISO+offset>] --out "$OUT"                    # windows of one file
```

**Large files and command time limits.** Throughput is roughly 1,500–2,000 lines/s. For uploads over about 50 MB uncompressed (or 10 MB `.gz`), or if a command could hit the tool's time limit, run it in the background and poll:

```sh
nohup python3 "$SK/scripts/run_pipeline.py" <LOG> --out "$OUT" > "$OUT.status.json" 2> "$OUT.err" &
cat "$OUT/progress.json"      # repeat until "status":"done"; contains stage and counts only
cat "$OUT.err"                # if it stops early: stage message only, never log content
```

**Then:**
- Read `$OUT/brief.md` (about 3–15k tokens). For a detail it lacks, open `$OUT/summaries/*.json` or `$OUT/comparison.json` (sanitized aggregates) or re-run with a narrower window. Never open the input or `$OUT/cleansed/`.
- If the user wants the brief as a file, copy only `brief.md` to the output folder.
- **Exit codes:**
  - 0: success.
  - 2: argument or stage error. Report the printed stage message; it never contains log content. For an unsupported extension, `cp` the file to a `.log` (or `.gz` if compressed) name in the sandbox and re-run; copying does not read it into context.
  - 3: a watermark failed after sanitizing. Reply "Please run the sanitized script" (see [privacy-cleansing-gate.md](references/privacy-cleansing-gate.md)).
  - 4: the sanitizer or brief residual scan found a value it could not neutralize, and nothing was published. Tell the user and do not read the file to find out why.
- **Text pasted into the message** is already in context and cannot be safely re-sanitized (it would have to be echoed). Ask for it as a file instead, unless its first line is a verified watermark (see the gate).
- Section meanings and limits: [pipeline-brief.md](references/pipeline-brief.md). Tests: [test_run_pipeline.py](scripts/tests/test_run_pipeline.py).

## Read the right references

- Load [log-sources.md](references/log-sources.md) to choose between process logs, database audit logs, database access history, Atlas activity feeds, Query Profiler, and `system.profile`.
- Load [privacy-cleansing-gate.md](references/privacy-cleansing-gate.md) before reading, summarizing, parsing, quoting, retrieving, or asking the user to upload logs. It defines the watermark, the verification command, and the exact refusal reply. Raw logs can contain query bodies, namespaces, usernames, IPs, session IDs, and secrets; only analyze logs whose sanitization watermark verifies.
- Run [sanitize_mongod_logs.py](scripts/sanitize_mongod_logs.py) `--verify` to check the watermark; users run it without `--verify` locally to sanitize and watermark their logs. Its tests are in [test_sanitize_mongod_logs.py](scripts/tests/test_sanitize_mongod_logs.py).
- Load [retrieval-and-access.md](references/retrieval-and-access.md) before retrieving or guiding the user to retrieve log data; it has access, version, retention, and redaction guardrails plus placeholder commands.
- Load [interpreting-mongodb-log-events.md](references/interpreting-mongodb-log-events.md) when interpreting structured events, slow-operation fields, sharded deployments, or profiler evidence.
- Load [investigation-playbooks.md](references/investigation-playbooks.md) for synthetic worked examples and the evidence-first report pattern.
- Load [security-and-operational-signals.md](references/security-and-operational-signals.md) for security/authentication, TLS and client connections, query memory limits and disk spill, storage, replication, transaction, startup, and warning/error triage.
- Load [performance-patterns.md](references/performance-patterns.md) for "why is it slow?" questions: worst query shapes and COLLSCAN, baseline vs. incident comparison, plan changes and replanning, lock/ticket/queue pressure, and flow-control/write-concern waits. It explains the summarizer's performance sections.
- Run [compare_mongod_summaries.py](scripts/compare_mongod_summaries.py) on two summarizer outputs (baseline and incident windows, same `--slow-ms`) to see what changed. It reads summary JSON only and refuses summaries not built from watermark-verified logs. Tests: [test_compare_mongod_summaries.py](scripts/tests/test_compare_mongod_summaries.py) and [test_performance_patterns.py](scripts/tests/test_performance_patterns.py).
- Load [failure-class-playbooks.md](references/failure-class-playbooks.md) for evidence-first diagnosis of slow-query pressure, replication/failover, pool exhaustion, sharding/routing, network instability, cross-process correlation, confidence, and next checks.
- Run [summarize_mongod_logs.py](scripts/summarize_mongod_logs.py) only on structured JSON-lines process logs (`.jsonl` or JSON-formatted `.log`, optionally gzip-compressed). It refuses any input without a valid watermark and produces a redacted inventory, heuristic signals, and performance sections (ranked query shapes, plan changes, wait breakdown, multi-shape contention minutes, write-latency split). `--start`/`--end` take ISO-8601 times with an explicit offset; `--top-shapes`, `--breadth-min` and opt-in `--include-plan-keys` tune it; non-JSON legacy text lines count as malformed. For historical/plain-text or mixed captures, analyze lines with the event/correlation playbooks and state the parser coverage limitation; do not treat the parser's malformed count as proof the log contains no useful evidence. Run the [unittest suite](scripts/tests/test_summarize_mongod_logs.py) only as a package check; fixtures are synthetic, never customer evidence.

## Investigation workflow

0. **Enforce the sanitization watermark gate (mandatory, every time).** For any log file (uploaded or local path), run the pipeline above; it sanitizes automatically and its brief records per-file watermark verification. For anything else (pasted text, retrieved content, a file you must open directly), before reading, summarizing, parsing, or quoting any log content, check for the watermark. A sanitized log's **first line** is a single JSON object whose only key is `atlasLogCleansingWatermark` with `"stamp":"ATLAS_LOGS_CLEANSED_V2"`. For a file, run `python3 scripts/sanitize_mongod_logs.py --verify <FILE>` (read-only; prints `SANITIZED` and exits 0, or exits 2). For pasted text, check only the first line; if the header is present, save the paste to a sandbox file and run `--verify`. If the header is missing, invalid, older (`V1`), or verification fails, **do not analyze anything**, do not echo or summarize the content, and reply: **"Please run the sanitized script"**, followed by the command in [privacy-cleansing-gate.md](references/privacy-cleansing-gate.md). A user's statement such as "it's already clean," a filename containing "cleansed," or a sidecar without the header is not a watermark. Verify every file in a bundle; one failure blocks the whole analysis. Do not fetch raw logs first and scrub afterward.
1. **Scope the incident.** Establish symptom, approximate start/end and timezone, deployment type (on-premises or Atlas), cluster/deployment (and Atlas project if applicable), affected host/process (`mongod` or `mongos`), log family (process, audit, access history, or Atlas activity), and requested output. Ask only for missing details that block a reliable analysis. Never infer a timezone. Normalize aware timestamps to UTC and preserve the source timezone/offset in notes; flag naive or ambiguous timestamps instead of assigning a zone.
2. **Select evidence by question.** Use process logs for server activity and logged slow operations; audit logs for configured, selected database events; access history for database authentication attempts; and project/organization activity for Atlas control-plane changes. These sources are not interchangeable. In sharded deployments, inspect relevant routers and shards separately. State gaps in coverage. See [log-sources.md](references/log-sources.md).
3. **Retrieve only with authorization, scope, and pre-model sanitization.** Prefer supplied cleansed/stamped files. Retrieve only through an approved existing Atlas integration/CLI/API path and only after the user identifies project, deployment/process, log family, and time range/timezone. Confirm installed CLI version and current official syntax; check current eligibility, least-privilege role, and retention/window limits. Never request/store API secrets, database passwords, connection strings, or private keys. If retrieval is unavailable, provide the safe manual UI path in the retrieval reference. Never claim a fetch succeeded unless it did. Any retrieval path must sanitize before log content enters model context.
4. **Preserve and parse.** Keep original evidence unchanged. Accept JSON-lines records and `.gz`; tolerate wrappers/schema variation and count malformed lines rather than silently dropping them. The bundled parser is offline and standard-library-only. Review its coverage, per-file record counts, malformed count, timestamp assumptions, and field availability before drawing conclusions. Never upload logs automatically.
5. **Analyze by failure class and corroborate.** For latency questions, follow the triage order in [performance-patterns.md](references/performance-patterns.md): one shape or many, what changed against a baseline, plan change, where the time went, write waits. Always try to get a baseline window; a slow line without one is weak evidence. Load [failure-class-playbooks.md](references/failure-class-playbooks.md) for slow-query pressure, replication/failover, connection-pool exhaustion, sharding/routing, and network instability. Build per-process UTC timelines; map roles from evidence; correlate only with appropriately scoped IDs or clearly labeled weaker time/shape matches. Separate observations from hypotheses and test each against application symptoms, relevant Atlas metrics/events, and neighboring processes. Load [security-and-operational-signals.md](references/security-and-operational-signals.md) for authentication, audit, transport, memory/spill, storage, and transaction events. Version/configuration affect which records exist; parser categories and thresholds are heuristics, ratios are clues, and no single metric proves cause. Never infer malicious intent from a log pattern alone.
6. **Protect sensitive data.** Treat query bodies, namespaces, usernames, client IPs, command arguments, tokens, and audit attributes as sensitive. Minimize excerpts; redact identifiers and query literals in summaries and examples. Do not echo full raw commands or audit payloads by default. The parser omits query bodies, users, client addresses, and raw namespaces from its default summary.
7. **Report evidence first.** State observations separately from hypotheses. For important findings cite exact UTC time, source file/log family, host/process if available, event/message and field names; quote only short redacted excerpts. Give confidence, impact/scope, missing evidence, safe next checks, and mitigations clearly separated from changes actually made (normally none). Include timezone, version, sampling, retention, and coverage caveats. Do not infer root cause from one metric.
8. **Keep diagnosis read-only.** Do not enable/disable auditing or profiling, change verbosity/cluster settings, execute database writes, or modify a deployment. Explain when a suggested step would change production behavior and obtain explicit authorization before any such action; prefer a read-only alternative.

## Minimum report structure

- Sanitization watermark status for each input (verified/batch; from the brief's gate table when the pipeline ran)
- Executive summary and confidence
- Scope, timezone, input sources, files, coverage and parse counts
- UTC timeline with host/process and concise event/field evidence
- Observations vs. ranked hypotheses
- Impact/scope and evidence gaps
- Safe next checks; proposed mitigations (not performed)
- Explicit statement of any changes made (normally none)
