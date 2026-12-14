# Performance patterns: shapes, baselines, plan changes, contention, and write waits

Load this when the question is "why is it slow?" and you have watermark-verified process logs. It explains the performance sections of `summarize_mongod_logs.py` output and the `compare_mongod_summaries.py` diff. All of it is heuristic. Field names and emission rules vary by server version, so check the deployed version against the [MongoDB Log Messages reference](https://www.mongodb.com/docs/manual/reference/log-messages/). A missing field means "not logged," never zero.

## Triage order

Answer these in order. Each answer narrows the next.

1. **Is one shape responsible, or many?** Read `shape_analysis.top_shapes` and `contention_breadth`.
2. **What changed?** Compare a baseline window with the incident window (see [Baseline vs. incident](#2-baseline-vs-incident-comparison)).
3. **Did a plan change?** Read `plan_changes`.
4. **Where did the time go?** Read `wait_breakdown` and the per-minute `wait_ms_sums`.
5. **Are writes waiting on replication?** Read `write_latency_breakdown`.

Then corroborate with deployment metrics, application telemetry and representative read-only `explain`. Use [failure-class-playbooks.md](failure-class-playbooks.md) for the full diagnosis path.

## 1. Worst query shapes and collection scans

**What the summarizer reports.** `shape_analysis.top_shapes` is ranked by **total time** (the sum of primary duration), then count. A shape that runs 2,000 times at 150 ms usually matters more than one 8-second outlier. Each shape includes:

- `shape_id` and `key_kind`:
  - `query_shape_hash` means `queryShapeHash` (MongoDB 8.0+). It is the strongest key.
  - `plan_cache_shape_hash` means `planCacheShapeHash`, or `queryHash` on older versions.
  - `weak_fallback` is a hash of operation, plan type and namespace alias. It can merge different queries and only works within one sanitizer batch. Say so whenever you rely on it.
- `count`, `over_threshold_count`, `total_ms`, `p50_ms`, `p95_ms`, `max_ms`, `first_seen_utc`, `last_seen_utc`.
- `docs_examined_sum`, `keys_examined_sum`, `nreturned_sum` and `docs_examined_per_returned`.
- `collscan_count` and `collscan_share`, based on plan *types* such as `COLLSCAN`, `IXSCAN`, `IDHACK` and `EXPRESS_IXSCAN`.
- `app_aliases`: the client-reported `appName`, as `synthetic-app-NNNN` aliases from the sanitizer. The user can map them back locally.
- `wait_ms_sums` for the shape.

**How to read it.**
- Slow logs are filtered by the server's slow threshold and sampling. "Top shape" means top among **logged** operations, not all traffic. Mention the threshold and coverage.
- **COLLSCAN is a clue.** It is expected for small collections, full exports and some analytics, and it can be acceptable for rare queries. It matters when it is frequent, slow, high-ratio, or new compared with the baseline.
- **A high `docs_examined_per_returned` ratio is a clue, not proof** of a missing or wrong index. Cursors and `getMore`, `$limit`, sorts, aggregation stages and writes all distort it. `nreturned` of 0 gives no ratio.
- `IXSCAN` with a high ratio can still be poor: an unselective index, a missing compound prefix, or an in-memory sort. Check `keys_examined_sum` against `docs_examined_sum`.
- Plan types hide index key patterns by default because they can reveal schema field names. `--include-plan-keys` adds raw `planSummary` text; use it only when the user approves.

**Next read-only checks.** Get a representative query for the top shape from the application team, not from logs. Run `explain("executionStats")` with the user's approval on a representative workload. Review Atlas Query Insights or Query Profiler, and the Performance Advisor's index suggestions as *candidates*. Check CPU, disk IOPS and cache metrics for the same window. Never recommend a specific index from logs alone. Index builds change production load.

## 2. Baseline vs. incident comparison

A slow line means little until you know whether it was slow before. Always try to get a baseline: the same weekday and hour last week, the hour before the incident, or before and after a deploy.

**How to build it.**

```sh
# Same sanitizer batch keeps aliases comparable across windows
python3 scripts/sanitize_mongod_logs.py ./mongod-a.log.gz ./mongod-b.log.gz --output-dir ./cleansed/
python3 scripts/summarize_mongod_logs.py --slow-ms 100 --top-shapes 500 \
  --start <BASELINE_START_ISO_WITH_OFFSET> --end <BASELINE_END_ISO_WITH_OFFSET> -o baseline.json ./cleansed/input-001.cleansed.gz ./cleansed/input-002.cleansed.gz
python3 scripts/summarize_mongod_logs.py --slow-ms 100 --top-shapes 500 \
  --start <INCIDENT_START_ISO_WITH_OFFSET> --end <INCIDENT_END_ISO_WITH_OFFSET> -o incident.json ./cleansed/input-001.cleansed.gz ./cleansed/input-002.cleansed.gz
python3 scripts/compare_mongod_summaries.py --baseline baseline.json --incident incident.json
```

Pass every cleansed file from the batch (the summarizer requires the complete batch), but not the `.stamp.json` sidecars. Batch outputs keep the input's last suffix, so `.log.gz` inputs become `input-NNN.cleansed.gz`. `--start` is inclusive and `--end` is exclusive. Both require an explicit `Z` or offset; naive times are refused. Records without an offset-aware timestamp are excluded and counted.

**Rules.**
- Use the **same `--slow-ms`** for both windows; the comparison flags a mismatch. Use a large `--top-shapes` so shapes aren't missing only because they were cut off. The output marks truncation as `not_in_baseline_top_shapes` instead of `new_in_incident`.
- Windows from **different sanitizer batches** can only be matched on server-computed hashes. Weak-fallback shapes, namespace aliases and app aliases differ between batches and are skipped, and the output warns about it. Sanitize both windows together when possible.
- Compare like with like: the same hosts or roles, similar traffic, and the same server version. A baseline on a different primary, or before an upgrade, needs a caveat.

**Reading the diff.** `shapes.changed` is sorted by increase in total time. Look at `p95_ms.ratio`, `docs_examined_per_returned.ratio`, `plan_types.new_plan_types_in_incident` and `replanned_count`. `shapes.appeared` shows new workload: a deploy, a new report, a batch job. `event_signal_rates` gives per-minute rates such as replication or connection activity. `wait_time_per_operation` and `write_latency` show where time moved.

## 3. Query plan changes and replanning

Sudden regressions where "nothing changed" are often plan changes. The same shape picks a different plan after the plan cache is cleared or evicted, an index is added or dropped, data distribution shifts, or a restart, failover or upgrade happens.

**What the summarizer reports.**
- `plans` lists each plan type the shape used, with count, first and last seen, and p50/p95.
- `plan_change` appears when a shape ran with two or more plan types. `latency_differs_heuristic` is true when the slowest plan's p95 is at least 1.5 times the fastest.
- `replanned_count` counts operations logged with `replanned: true`. `replan_reason_categories` groups `replanReason` text, such as `cached_plan_less_efficient_than_expected`; the raw text is never echoed.
- `plan_changes.shapes_with_multiple_plan_types` lists the flagged shapes among the top shapes.

**How to read it.**
- A plan flip that lines up with the latency step is a **strong lead**, not proof. Check what happened just before: a failover or restart (new primary, cold cache), an index build or drop, a large data load, or an upgrade. Use the Atlas Activity Feed for control-plane events and `REPL`/`INDEX`/`CONTROL` events in the process logs.
- Repeated replanning for one shape suggests a plan that swings with input values: different parameters favour different indexes. Frequent replans for many shapes after a restart can be normal warm-up.
- Plan *types* can be identical while the chosen *index* differs. Use `--include-plan-keys` (with approval) or explain to tell.

**Next read-only checks.** Compare explain for representative parameter values. Read existing plan cache entries (`$planCacheStats`, read-only) if the user approves, and check index changes in the Activity Feed and logs. Clearing the plan cache, using `hint`, or adding query settings or index filters changes production behaviour. Propose them only, with explicit authorization.

## 4. Lock, ticket, and queue pressure

When **everything** slows at once, the cause is usually shared resources, not a single bad plan.

**What the summarizer reports.**
- `wait_breakdown.fields` converts each available field to milliseconds and records its source field:

| Output | Source field (version-dependent) | Meaning |
|---|---|---|
| `lock_wait_ms` | `locks.*.timeAcquiringMicros` | waiting to acquire locks |
| `queue_ms` | `queues.*.totalTimeQueuedMicros` | queued for admission/execution tickets |
| `storage_read_ms` | `storage.data.timeReadingMicros` | reading from disk into cache |
| `storage_cache_wait_ms` | `storage.timeWaitingMicros.cache` | waiting for cache space (eviction pressure) |
| `remote_shard_wait_ms` | `remoteOpWaitMillis` | `mongos`/merging node waiting on shards |
| `cpu_ms` | `cpuNanos` | CPU consumed (Linux, recent versions) |

- `duration_minus_working_ms` is the gap between `durationMillis` and `workingMillis` (MongoDB 8.0+) when both exist. A large gap means time spent waiting rather than working.
- `contention_breadth.minutes_with_multi_shape_slowdown` lists minutes in which at least `--breadth-min` (default 3) distinct shapes went over the slow threshold, with that minute's wait sums. The per-minute timeline also includes `distinct_shapes_over_threshold` and `wait_ms_sums`.

**How to read it.**
- **Many shapes slow at once and high lock or queue waits** point to shared pressure: a long-running or blocking operation, an index build, a large batch write, ticket exhaustion, or a cache or I/O ceiling. Look for the operation that started just before the flagged minute (highest `total_ms` or `max_ms`, or a `DDL`/`INDEX` event).
- **One shape slow with low waits** points to that shape's plan or data. Go back to sections 1 and 3.
- High `storage_read_ms` or `storage_cache_wait_ms` points to a working set larger than cache, or to eviction pressure. Confirm with cache, eviction, disk IOPS and latency metrics.
- High `remote_shard_wait_ms` on `mongos` means the delay is on shards or the network. Inspect the shard logs.
- Wait fields can overlap and are **not additive** into duration.
- **Ticket exhaustion is mostly visible in deployment metrics** (queued operations, tickets available), not logs. Logs only show per-operation queue time for logged operations. Always confirm.

**Next read-only checks.** Pull deployment metrics for queues/tickets, cache usage and eviction, disk IOPS/latency and CPU for the flagged minutes. Look for long-running operations (`$currentOp` read-only, with approval), index builds and bulk jobs. Raising concurrency, scaling the tier and killing operations change production. Propose them only.

## 5. Flow control and write-concern waits

"Writes are slow but queries look fine" is a common complaint. Primaries throttle writes when majority-committed replication falls behind (flow control), and `w: "majority"` writes wait for secondaries to acknowledge.

**What the summarizer reports.** `write_latency_breakdown` covers operations whose command or type is a write: `insert`, `update`, `delete`, `findAndModify`, `bulkWrite`. It includes:

- `total_duration_ms`
- `flow_control_ms_sum` (from `flowControl.timeAcquiringMicros`)
- `write_concern_wait_ms_sum` (from `waitForWriteConcernDurationMillis`)
- `execution_ms_estimate` (duration minus both waits)
- counts of operations with positive values
- `write_concern_w_values`, the `w` values seen, such as `majority` or `1`

**How to read it.**
- Positive flow-control time means the primary was **deliberately throttling** writes because majority replication lagged. The cause is usually on the secondaries (CPU, disk, network, an index build, a resync), not the write itself.
- High write-concern wait with low flow control means secondaries acknowledged slowly without the primary throttling, for example network latency between members or regions, or a lagging member.
- A high execution estimate with low waits means a slow write on the primary: index maintenance, document size, lock contention or a poor update filter. Use sections 1 and 4.
- Logged write-concern values show what the client requested. Don't recommend lowering write concern; it trades durability for latency and is the customer's decision.

**Next read-only checks.** Go to the replication section of [failure-class-playbooks.md](failure-class-playbooks.md#2-replication-lag-election-failover-rollback-or-initial-sync). Get **secondary** process logs for the same window, replication lag and oplog window metrics, secondary CPU and disk metrics, and any index build or resync events. Compare event signal rates for `replication_or_election`.

## Reporting

For each finding give the UTC window, `shape_id` (shortened), `key_kind`, the summarizer fields used, the baseline value if available, and confidence. Say "among logged operations over `--slow-ms` N." Separate:

- **Observed:** "Shape 8D5A… switched IXSCAN→COLLSCAN at 14:02Z; p95 28→600 ms; 6 replans."
- **Hypothesis:** "Plan regression after a cache eviction or failover."
- **Missing evidence:** explain output, Activity Feed, secondary logs.
- **Proposed changes:** never applied.

## Official references

- [MongoDB Log Messages](https://www.mongodb.com/docs/manual/reference/log-messages/) — slow-operation fields such as `queryShapeHash`, `planCacheShapeHash`, `workingMillis`, `queues`, `storage` and `flowControl`, with version notes.
- [Explain Slow Queries](https://www.mongodb.com/docs/manual/tutorial/explain-slow-queries/) and [Database Profiler Output](https://www.mongodb.com/docs/manual/reference/database-profiler/) — plan, examined and wait fields.
- [Atlas Query Profiler](https://www.mongodb.com/docs/atlas/tutorial/profile-database/) — UI exploration of logged slow operations; not the raw log.
- [Atlas Activity Feed](https://www.mongodb.com/docs/atlas/tutorial/activity-feed/) — control-plane changes to align with plan flips.
