# Retrieval, access, and handling

## Preconditions for retrieval

Prefer user-supplied files. For an on-premises (Enterprise Advanced) deployment the customer supplies the `mongod.log` (and rotated/compressed copies) from each member; there is no remote retrieval path here. Use Atlas retrieval only if an approved integration/CLI/API path is available, retrieval is in scope, and the user has identified all of: project, deployment/cluster, host/process when the log is host-specific, log family, bounded start/end, and timezone. If any detail blocks reliable scoping, ask only for that detail. Confirm the installed CLI version (`atlas --version`) and current command help (`atlas logs download --help`, and `atlas accessLogs list --help`) before using syntax. Verify current docs for deployment/cluster eligibility, role requirements, time-window limits, and retention. Do not ask for credentials or use secrets in command lines, output, examples, or logs.

If the approved retrieval path is absent or returns an error, say so and stop. Offer the UI path instead; never imply a download succeeded. Keep evidence read-only and retain the original files unchanged.

## Placeholder CLI examples

First confirm the installed CLI version and exact options in its help/current docs. These commands use placeholders only; do not paste credentials into them.

```sh
# Host-specific compressed MongoDB process log; replace every placeholder.
atlas logs download <HOSTNAME> mongodb.gz --projectId <PROJECT_ID> --start <START_UNIX_SECONDS> --end <END_UNIX_SECONDS> --out ./mongodb.log.gz

# Database access history for a cluster; verify options with the installed CLI.
atlas accessLogs list --output json --clusterName <CLUSTER_NAME>
```

These commands have different scopes: the first requests a host-specific compressed process log for a time interval; the second requests database access history. Neither command is an audit-log retrieval command. Do not assume exact syntax, eligibility, role, or history window remains constant. Check the installed CLI's `--help` and current official docs immediately before use:

- [Atlas CLI `atlas logs download`](https://www.mongodb.com/docs/atlas/cli/current/command/atlas-logs-download/)
- [Atlas CLI monitoring/logs API commands](https://www.mongodb.com/docs/atlas/cli/current/command/atlas-api-monitoringAndLogs/)
- [Atlas log-download API operation](https://www.mongodb.com/docs/api/doc/atlas-admin-api-v2/operation/operation-downloadgroupclusterlog)
- [View/download MongoDB logs, access requirements and retention](https://www.mongodb.com/docs/atlas/mongodb-logs/)
- [Database access history](https://www.mongodb.com/docs/atlas/access-tracking/)
- [Database auditing](https://www.mongodb.com/docs/atlas/database-auditing/)

An API/CLI operation’s current request parameters and exact authorization scope must be confirmed from its current reference. Use existing approved authentication, least privilege, and a bounded interval; never place API keys, passwords, private keys, connection strings, or tokens in command text or files. Audit logs exist only when auditing is configured and the requested events are in scope.

## Safe manual UI fallback

In Atlas, select the correct organization and project, then open the intended cluster/deployment and the relevant Logs/Monitoring or log-download view. Choose the specific host/process and bounded time interval for process logs. For authentication attempts use the cluster's Access Tracking/access history view; for audit evidence use configured audit-log access; for Atlas-side configuration/actions use the project or organization Activity Feed. Menu labels and feature availability change, so follow the current linked docs. Download only the requested scope and handle the result as sensitive. A UI view is not guaranteed to expose every raw process-log line.

## File handling and privacy

- Accept original `.jsonl`, `.log`, and gzip-compressed `.jsonl.gz`/`.log.gz` inputs. Never edit/decompress over the original.
- Preserve the supplied bytes. The bundled parser reads line-by-line and summarizes; it does not connect to Atlas, a database, or a network.
- Parse timestamps with explicit UTC offsets into UTC while recording observed offsets. Keep source timezone information in the report. Naive timestamps remain timezone-unknown; do not silently assign UTC or local time.
- Minimize retained copies and access. Avoid putting full raw excerpts in reports, tickets, or messages. Redact usernames, IPs, literal values, tokens, and identifying audit attributes; share only where approved.
- `--output` creates a new file and refuses existing paths or paths equal to an input. The script never uploads data. With `--include-namespaces`, raw namespace labels are included and may be sensitive; review the output before sharing.
