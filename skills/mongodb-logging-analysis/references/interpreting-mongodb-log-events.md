# Interpreting MongoDB log events

## Structured process log records

A current structured MongoDB process log commonly has fields such as `t` (time), `s` (severity), `c` (component), `ctx` (context), `msg` (message), and `attr` (event attributes). Historical formats, wrappers, field presence, units, and message content vary. Treat these as common patterns, not a guaranteed schema. Use the deployed server version's [MongoDB Log Messages reference](https://www.mongodb.com/docs/manual/reference/log-messages/).

**Synthetic illustration only; not a guaranteed schema:**

```json
{"t":{"$date":"2026-01-15T14:03:12.400Z"},"s":"I","c":"COMMAND","ctx":"conn42","msg":"Slow query","attr":{"type":"command","ns":"sample.orders","durationMillis":187,"docsExamined":1200,"keysExamined":1200,"nreturned":8,"planSummary":"IXSCAN { customerId: 1 }"}}
```

Report this only as a **slow-operation candidate**. 1,200 documents examined for 8 returned (150:1) merits investigation, but does not prove an index is wrong. A recommendation requires the query shape, schema, workload, representative explain execution statistics, and relevant write/latency constraints. Do not echo literal query bodies.

## Slow-operation evidence

Fields are optional and server-version/operation dependent. Inspect whichever are present:

- **Elapsed/working time:** `durationMillis`, `millis`, and `workingMillis` are not interchangeable. Starting in MongoDB 8.0, slow-operation logging is based on time spent working, while `durationMillis` can reflect total latency. Compare them with queue/wait metrics; on sharded queries, `remoteOpWaitMillis` can help distinguish waiting on shards from merge work.
- **Examination/result counts:** `docsExamined`, `keysExamined`, and `nreturned`. Ratios are clues only; cursor/getmore behavior, writes/retries, filtering, query shape, and workload context matter.
- **Plan/shape:** `planSummary`, `queryHash`, and `planCacheShapeHash` where available. Shape identifiers and names vary by server version; do not infer a full query from an identifier.
- **Resource/waits:** queue, lock, storage, CPU, spill, and network/shard-wait fields when present. Their availability and semantics change across releases.
- **Newer slow-operation fields** (version-dependent): `queryShapeHash` (8.0+), `planCacheShapeHash` (`queryHash` before 8.0), `replanned`/`replanReason`, `locks.*.timeAcquiringMicros`, `queues.*.totalTimeQueuedMicros`, `storage.data.timeReadingMicros`, `storage.timeWaitingMicros.cache`, `cpuNanos`, `flowControl.timeAcquiringMicros`, `waitForWriteConcernDurationMillis`, and client `appName`. The summarizer converts the wait fields to milliseconds; see [performance-patterns.md](performance-patterns.md) for interpretation.

Never apply a universal slow threshold. State the threshold used and who selected it. `summarize_mongod_logs.py --slow-ms N` reports it as a heuristic and exposes which duration field it used. A missing field means “not available in this record,” not zero.

For slow-query diagnosis, use [Find Slow Queries](https://www.mongodb.com/docs/manual/tutorial/find-slow-queries-with-database-profiler/) and [Explain Slow Queries](https://www.mongodb.com/docs/manual/tutorial/explain-slow-queries/) as interpretation references, not authorization to enable profiling. Enabling or changing profiler level can affect performance, storage, and exposure of query data; it is outside this skill's read-only workflow.

## Keep the profiler concepts separate

- **Atlas Query Profiler / Query Insights** presents slow-operation evidence derived from `mongod` logs. It is not the raw log archive; displayed data may be sampled or delayed, and UI limits mean not every line is visible. Use authorized process-log downloads for raw log coverage.
- **Database profiler** records operations at its configured level in the database's capped `system.profile` collection. It is a distinct evidence stream with its own fields and overhead. Use existing records only; do not change profiling settings.
- **Diagnostic process logs** are server-emitted event records. They are not the Query Profiler UI or `system.profile` collection.

See the [Atlas Query Profiler documentation](https://www.mongodb.com/docs/atlas/tutorial/profile-database/) and [Database Profiler Output reference](https://www.mongodb.com/docs/manual/reference/database-profiler/).

## Format and correlation discipline

Structured JSON-lines are preferred because fields remain separately addressable. Historical plaintext may have only a timestamp, severity, component, context, and free-text message; do not claim JSON fields or duration metrics that are absent. Wrapped, pretty-printed, multiline, stderr, and syslog captures may not be one-record-per-line. The bundled summarizer is intentionally JSON-record oriented; unmatched plaintext is counted as malformed rather than decoded. An agent may still manually interpret supplied text, but must state which fields were recoverable and keep raw message content out of the final report unless necessary and approved.

Record event time in UTC, original source offset/status, source file/family, host/process, component/severity, message ID when present, and relevant safe field names. Align clocks/timezone and compare a baseline interval. Treat `ctx`/connection identifiers as process-local and time-bounded; do not join them across hosts. In sharded deployments, compare `mongos` routing with relevant shard `mongod` events; a router-side symptom is not automatically a shard cause. Use a shared request ID only when present in both sources; shape hashes, matching timestamps, or a namespace are weaker correlation. Corroborate with deployment metrics/alerts, application p95/p99/error rates, neighboring logs, and safe query-shape/explain data. Separate observed facts from ranked hypotheses and list missing evidence. See [failure-class playbooks](failure-class-playbooks.md) for the major diagnosis paths.
