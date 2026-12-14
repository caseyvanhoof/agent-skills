# Cleansing gate and stamp verification

## Mandatory analysis gate

The skill analyzes **only sanitized logs**. "Sanitized" means the content carries a valid watermark written by `scripts/sanitize_mongod_logs.py`. Check for the watermark before reading, summarizing, classifying, quoting, or retrieving log content.

**Who may read raw content.** The AI never reads raw log content; a script may. `scripts/run_pipeline.py` reads the raw file, sanitizes it, verifies the watermark, and writes a brief of aggregates and allowlisted, re-redacted fields. The AI reads only that brief (and, if needed, the sanitized summary JSON next to it), never the raw or cleansed log lines. This applies to a local path and to a file uploaded into a chat sandbox: in both cases the file is passed to the script without being opened. Unsanitized *files* are therefore sanitized automatically instead of refused. The refusal below remains for pasted text, for retrieval paths that would put unsanitized content into context, and for any watermark that fails after sanitizing.

**Upload caveat.** With an upload, the raw file has already left the user's machine and is stored by the chat platform before the script runs; the assistant only avoids *reading* it. Whether customer logs may be uploaded at all is a data-handling policy decision for the user's organization. Running the pipeline locally keeps raw logs on the user's machine.

### The watermark

Every sanitized file starts with one header line, a JSON object with exactly one key:

```json
{"atlasLogCleansingWatermark":{"batch_count":1,"batch_id":"<32 hex>","batch_index":1,"body_lines":5,"body_sha256":"<64 hex>","created_utc":"<UTC>","known_pattern_scan":"passed","notice":"SANITIZED by sanitize_mongod_logs.py (best-effort). Editing any line below invalidates this watermark.","sanitizer":"sanitize_mongod_logs.py","sanitizer_version":"2.1.0","schema_version":2,"stamp":"ATLAS_LOGS_CLEANSED_V2"}}
```

`body_sha256` hashes every line after the header. The hash ignores line endings, trailing spaces, and trailing blank lines, so a pasted copy still verifies. Any edited, added, removed, or reordered log line breaks it, and copying a header onto a raw log fails. The sanitizer also writes an optional `OUTPUT.stamp.json` sidecar with the exact-byte hash. If the sidecar is supplied, it must match too, but **the in-file header is what makes a log count as sanitized**.

### Decision procedure

0. **Any log file, local path or upload (default):** run `python3 scripts/run_pipeline.py <PATH> --out <NEW_DIR>` and read only `<NEW_DIR>/brief.md`. This sanitizes unsanitized files automatically. Do not open the file first, with a document reader or otherwise. Exit 3 means a cleansed output failed verification: reply with the refusal below.
1. **A file you must open directly (not through the pipeline):** run `python3 scripts/sanitize_mongod_logs.py --verify <FILE>` before opening it. This check is read-only and prints no log content. `SANITIZED:` with exit 0 passes; anything else fails.
2. **Pasted text:** look only at the first line. If it is not the watermark header, fail. If it is, write the paste to a sandbox file and run `--verify`.
3. **MCP, CLI, or API retrieval:** retrieved content must already be watermarked before it reaches the model, through an approved upstream sanitizer that runs this script. Otherwise do not retrieve it; ask the user to download, sanitize, and upload.
4. **Bundle:** verify every file. All files must come from one sanitizer batch, with the same `batch_id`, a complete set of `batch_index` values, and matching `batch_count`. One failure blocks the whole bundle.
5. **On failure:** stop. Do not analyze, summarize, quote, classify, or "partially review" the content, and do not offer conclusions from what you saw. Reply with:

> Please run the sanitized script. These logs are not sanitized (reason: <short reason from --verify, e.g. "no sanitization watermark found">), so I can't analyze them. Run `python3 scripts/sanitize_mongod_logs.py <INPUT> --output <INPUT>.cleansed.jsonl` (or several related files with `--output-dir ./cleansed/`), then share the `.cleansed` output. Or run `python3 scripts/run_pipeline.py <INPUT> --out ./mongod-brief` and share only `brief.md`.

**Sanitizer versions.** The current sanitizer is 2.1.0. It keeps server-computed shape hashes (`queryShapeHash`, `planCacheShapeHash`, `queryHash`, `planCacheKey`) when they are plain hex. These are computed by MongoDB from the query's structure, not query values. It also replaces client `appName` and `application.name` values with `synthetic-app-NNNN` aliases. Output from 2.0.0 is still accepted, but `--verify` and the summarizer warn that per-shape and per-app analysis may be incomplete. Mention the warning in the report and suggest re-sanitizing. Any other version is rejected.

These are **not** a watermark: the user saying the logs are clean; the word "cleansed" in a filename; a sidecar without the header; a `V1` stamp from the earlier sidecar-only version; or a header whose hash fails. The summarizer enforces the same gate: it exits with status 3 and the same "Please run the sanitized script" message.

Even when the watermark verifies, stop and ask for re-sanitization if the content still visibly contains personal or confidential values. A passing watermark does not override obvious exposure.

## Run locally (offline)

```sh
# One file
python3 scripts/sanitize_mongod_logs.py ./<input>.jsonl.gz --output ./<output>.cleansed.jsonl
python3 scripts/sanitize_mongod_logs.py --verify ./<output>.cleansed.jsonl

# Related files: one run preserves synthetic aliases consistently across files
python3 scripts/sanitize_mongod_logs.py ./mongos.log ./shard.log.gz --output-dir ./cleansed/
for f in ./cleansed/input-*.cleansed.*; do
  case "$f" in *.stamp.json) continue;; esac  # sidecars are optional extras
  python3 scripts/sanitize_mongod_logs.py --verify "$f" || exit 1
done
```

The input is never modified. Output and stamp are new files; existing destinations are refused. Use `--output-dir` for related files so they share a bounded synthetic-alias map; the summarizer requires a complete same-batch set for multi-file analysis. Each output starts with its own watermark header and also gets a hash-bound sidecar. The script streams `.jsonl`, `.log`, `.txt`, and gzip input, preserves aware event timestamps and operational metrics, and replaces common secret, identity, address, host, namespace, connection/session identifier, and query-literal values with stable synthetic aliases within that run. It conservatively removes a query-bearing tail from plain-text lines; this can discard useful text after that point. JSON structure and field names are mostly retained to support diagnosis. Use only synthetic examples in tests.

Simplest option: run `python3 scripts/run_pipeline.py <INPUT> --out ./mongod-brief` and share only `./mongod-brief/brief.md`. Otherwise share the cleansed output files (sidecars optional) after verification. The agent verifies the in-file watermark (and any sidecar) before analysis, then applies normal source-selection and evidence-first workflows. Do not send original files, credentials, connection strings, or the sanitizer's local temporary artifacts.

## What the watermark means—and does not mean

The watermark proves only that the body matches the hash recorded by the sanitizer and that the bundled scanner found no supported high-confidence patterns at sanitization/verification time. It is not signed provenance, does not prove that a particular person/tool produced the file, and does **not** prove that every PII or proprietary value was found. No generic regex scrubber can recognize every customer-specific identifier, secret format, free-form name, embedded binary/encoded payload, or organization-specific sensitive field. Organization-specific values may need a local allowlist/denylist or manual review before sharing. Treat the output as sensitive until reviewed and approved for the intended recipient.

Never include original values, source paths, usernames, IPs, queries, or secrets in the manifest, summary, test fixtures, command output, or final report. The sanitizer never makes network calls, authenticates to Atlas, connects to MongoDB, or writes to an external system. Its synthetic aliases preserve equality within a run for grouping; they are not real customer values. Keep raw input under the customer's control and delete/retain files only according to their policies.

## Tests

Run only the synthetic fixtures and offline tests:

```sh
python3 -m unittest discover -s scripts/tests -v
```

The tests cover common sensitive-field and text patterns, gzip/plain input, stamps, tamper detection, no-overwrite behavior, and parser refusal of un-stamped data. Passing tests validate the known cases, not the completeness of PII detection.
