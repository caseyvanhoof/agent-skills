# Investigation playbooks (synthetic examples)

All values and events below are synthetic. They are training examples, not customer evidence or guaranteed mongod schemas.

## 1. “Our API latency rose around 14:00 UTC. Analyze this mongod log bundle and identify slow-operation patterns.”

1. Confirm the bundle's project/cluster, file set, host/process coverage, event window and timestamp offsets. If “14:00” has no timezone, ask; do not assume UTC. For this request it is explicitly UTC.
2. Filter/align a bounded interval around the symptom (for example 13:55–14:10 UTC) across application latency, process logs, and deployment metrics. Keep `mongos` and `mongod` timelines distinct for sharded systems. The offline parser normalizes explicit-offset log times to UTC and can report minute-level buckets.
3. Synthetic event at `2026-01-15T14:03:12.400Z`, host `synthetic-mongod-1`, process `mongod`, component `COMMAND`: message `Slow query`; `durationMillis=187`, `docsExamined=1200`, `keysExamined=1200`, `nreturned=8`, plan summary `IXSCAN`. It is a slow-operation candidate under a stated 100 ms heuristic. The examined/returned ratio is 150:1 and worth investigating; it does not establish a bad/missing index or prove this caused API latency.
4. Compare count and latency distribution before/during/after, other hosts, plan/shape identifiers, `workingMillis` versus `durationMillis`, queue/lock/storage/shard wait metrics, connections/CPU/cache/IO, and application errors/latency. Confirm with representative query shape, schema, workload, and an authorized read-only explain `executionStats` result. Explain is evidence about that query/plan, not a replacement for workload correlation.
5. Report the aligned facts, coverage gaps and alternative explanations. Propose an index/workload review only as a hypothesis until explain and workload evidence support it. Do not enable profiling or change production settings.

## 2. “Were there failed database logins from an unexpected source?”

Authentication attempts belong first in **database access history/Access Tracking** when asking about connection attempts. **Audit logs** may independently contain authentication events only if database auditing is configured and filters include them. Do not treat process logs, access history, and audit logs as interchangeable; state which source and interval were actually examined.

Synthetic example: access history has two failed attempts at `2026-01-15T14:01:03Z` and `14:02:10Z`, cluster `synthetic-cluster`, source `198.51.100.27`, status `failed`. Report “two failed attempts from a single redacted source label in this interval,” not the raw address in a default report, and do not name a person or call it malicious. Check surrounding successful attempts, expected application/NAT/CI sources, source geolocation only if approved, corresponding audit events when configured, user/role context from an approved source, and application deployment/network changes. Time-window, retention and feature-availability caveats apply.

## 3. “Did an Atlas-side change coincide with the outage?”

Use the Atlas project/organization **Activity Feed** for control-plane events. Align its timestamps with process logs and application symptoms; the feed is not a database command log.

Synthetic example: a project feed shows `synthetic cluster tier update` at `2026-01-15T14:02:10Z`; a `mongod` log on `synthetic-host-1` records an election/step-up at `14:02:13Z`; the application reports connection errors beginning `14:02:15Z`. This sequence supports temporal correlation, not proof that the tier update caused the election or outage. Verify exact activity details/actor from the authorized feed, cluster events and host coverage, election/connection logs on relevant members/routers, deployment metrics/alerts, and application timestamps. Consider independent causes and clock skew. Do not infer a database operation from an Atlas-side action.

## Evidence-first report template

- **Summary/confidence:** what is observed, what remains a hypothesis.
- **Scope/coverage:** project/deployment/process, source family/files, UTC window and original timezone/offsets, valid/malformed counts, retention/sampling gaps.
- **Timeline:** UTC timestamp; redacted host/process; source/event; concise message label and supporting field names/values.
- **Observations:** facts only, each tied to a time/source/host/process and exact fields.
- **Ranked explanations:** rationale, confidence, counter-evidence, missing evidence.
- **Impact/scope:** affected time, operations, hosts/shards/apps where known.
- **Safe next checks:** read-only corroboration and requested evidence.
- **Mitigations:** proposals only, explicitly not performed; note any production-changing action would require separate authorization.

When using a retrieved source with a stable citation/link, cite its title/link in the deliverable. For supplied logs, cite file name, line/record number if available, timestamp, host/process and relevant fields; do not expose raw payloads by default.
