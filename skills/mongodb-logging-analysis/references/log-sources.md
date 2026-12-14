# Log sources and evidence boundaries (on-premises and Atlas)

These sources apply to both on-premises (Enterprise Advanced) and Atlas deployments unless a row says Atlas. Process logs (`mongod`, `mongos`) and the audit log exist in both; access history, the Activity Feed and Query Profiler are Atlas features. On-premises, use the member's own `mongod.log`, the configured audit log, and your monitoring or Ops Manager for metrics.

## Choose by the evidence question

| Source | What it can support | Important limits |
|---|---|---|
| **MongoDB process logs** (`mongod`, `mongos`) | Server events, connections, errors, and logged slow-operation details. Each process/host has its own log. In a sharded deployment, `mongos` records routing activity while `mongod` records shard/server activity. | A host download is not a cluster-wide event feed. A missing event in one process does not prove it did not happen elsewhere. Slow-operation logs depend on server configuration, workload, version, and retention. |
| **Database audit logs** | Database events selected by the configured audit filters, such as authentication, authorization, DDL, or other configured categories. | Only available when auditing is configured and supported for the deployment. Coverage depends on the filter/configuration and process. Absence is not proof of no event. Do not enable or change auditing during diagnosis. |
| **Database access history / Access Tracking** | Atlas database connection/authentication attempt history, including successful/failed attempts as made available by the feature. Useful for “who/where attempted to connect?” questions. | Not a complete audit trail of all database commands. UI/API availability, role, time window, and retention can vary; verify the current [Access Tracking documentation](https://www.mongodb.com/docs/atlas/access-tracking/). |
| **Atlas project/organization Activity Feed** | Atlas control-plane changes and selected project/organization events (for example, configuration or user actions shown by the feed). | Not database operation/audit records. Event coverage is selective and may differ by feed/product surface; correlate rather than treating it as proof of database activity. See [Activity Feed](https://www.mongodb.com/docs/atlas/tutorial/activity-feed/). |
| **Atlas Query Profiler / Query Insights** | Atlas presentation of slow-operation evidence derived from `mongod` logs. Useful for interactive time/host/query-shape exploration. | It is not the raw log archive and does not necessarily expose every raw entry. It can sample displayed data and have ingestion delay; bulk operations and high-volume periods can be omitted/limited. For complete evidence, retrieve the relevant process logs when authorized. See [Query Profiler](https://www.mongodb.com/docs/atlas/tutorial/profile-database/). |
| **Database profiler (`system.profile`)** | Per-database profiling records collected at the configured profiling level; inspect its own output fields. | It is distinct from Atlas Query Profiler and process logs. It may affect performance, storage, and data exposure. Do not turn it on or alter it as part of read-only diagnosis. See [Database Profiler Output](https://www.mongodb.com/docs/manual/reference/database-profiler/). |

Canonical overview: [Atlas logging guidance](https://www.mongodb.com/docs/atlas/architecture/current/logging/) and [View/download MongoDB logs](https://www.mongodb.com/docs/atlas/mongodb-logs/). Recheck current docs for deployment eligibility, roles, UI paths, retention, and feature availability; do not hard-code assumptions from an older deployment or CLI version.

## Source selection examples

- “Why did this operation take longer?” → process log for the relevant host/process; Query Profiler as an indexed/possibly sampled view; `system.profile` only if it was already configured and its records were supplied/authorized.
- “Were there failed database logins?” → database access history for connection/authentication attempts; audit logs may add configured database authentication events. State which source was actually examined and what coverage it provides.
- “Did an Atlas-side change coincide with the outage?” → Activity Feed for control-plane changes, then align its event time with process logs and application/deployment metrics. The control-plane event is correlation evidence, not a database command.

When query UI, process logs, audit, and access history disagree, check their time windows, host/process scope, sampling, configured audit filters, retention, and timezone before inferring a contradiction.
