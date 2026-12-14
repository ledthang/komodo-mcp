# Tool catalog

See the [Komodo Core API mapping](core-api.md) for RPCs, routing, and which tools batch natively versus fan out.

Core is authoritative for resource and group permissions. The following 25 tools are implemented: 17 standard read-only tools, 2 optional registry read-only tools and 6 opt-in mutation tools. Availability depends on process configuration and caller grants. Live permission matrices are deployment-specific.

| Tool | Permission | Purpose |
|---|---|---|
| inventory | Read per resource | Paginated server/stack/deployment inventory |
| stack_services | Read | Batch service state and image references |
| stack_action | Execute on stack | Explicit start/stop/restart/deploy; selective Compose services also require Read |
| capabilities | Authenticated caller | Describe supported features and limits; no privileged permission enumeration |
| resource_get | Read on target | Compact details for named resources |
| fleet_health | Read per resource | Page-local observed state counts and unknown count; no global aggregate |
| image_inventory | Read; Inspect only for enrichment if required | Stack runtime IDs/references and standalone Core image summaries; OCI evidence via container_inspect |
| image_registry_check | Read on stack | HTTPS manifest evidence (anonymous or explicitly host-bound operator authentication) for one exact service, with explicit platform and no pulls |
| image_updates | Read; additional grants only when needed | Cached update hints only; no independent registry lookup |
| container_inventory | Endpoint-specific server/resource Read | Native bulk stack service state |
| workload_logs | Logs plus any Core-required base permission | Bounded multi-target log tails and per-target errors |
| container_inspect | Inspect plus any Core-required base permission | Allowlisted runtime metadata; no plaintext env |
| server_metrics | Read on server | CPU, memory, disk and connectivity |
| update_status | Read on update/resource | Check execution result; distinguish submitted from completed |
| deployment_action | Execute on deployment | Explicit lifecycle operations |
| stack_pull | Execute on stack | Explicit image pull; never part of read audit |
| resource_config_get | Read on target | Allowlisted stack/deployment settings only |
| resource_config_update | Write on target | Patch stack/deployment send_alerts / poll_for_updates only |
| resource_create | Core creation policy | Create an unassigned stack/deployment record |
| resource_catalog | Read per resource | Builds, repos, procedures, actions, schedules; verify supported types |
| job_action | Execute on target | Run an existing build or pull an existing repo; no scripts or procedure fan-out |
| container_inspect_batch | Inspect per target | 1–12 exact targets, partial results |
| server_metrics_batch | Read per server | 1–12 servers, partial results |
| image_registry_check_batch | Read per stack | 1–16 exact service/platform checks, no pulls |
| maintenance_verify | Inspect on target | Compare approved image config digest with running container and Docker health |

## Contracts

- Independent endpoint calls and partial results; denial of enrichment must not prevent basic inventory. Failed batch targets return an error without data; successful targets remain available in input order. `complete` means no target error, not fresh or conclusive evidence.
- Empty permission-filtered lists do not establish global absence. Explicit unknown, stale, denied (when Core provides evidence), unavailable and error states.
- No mandatory permission discovery, no admin key, no unscoped cache. HTTP credentials supplied per request; stdio uses process credentials.
- All mutation tools are opt-in via KOMODO_ENABLE_WRITES=true, single-target and annotated as mutating; no write batching.
- Bounded targets, concurrency, response size, deadlines and pagination. Preserve stable resource IDs and timestamps.
- No delete, prune, terminal, arbitrary RPC, arbitrary shell, plaintext secret export or user/permission administration are exposed.

`maintenance_verify` compares an explicitly approved OCI config digest against Docker's running image ID and reports Docker health, never application readiness. `application_ready` remains null. `docker_verified` means matching image ID, running without OOM and healthy Docker healthcheck; `running_health_unknown`, `starting`, `runtime_failed`, `image_mismatch` and `unknown` must not be treated as application readiness. Registry checks expose config IDs when supported version evidence is verified. Pin the manifest digest in the deployment source of truth before deploying for strict integrity. Registry caches are bounded, anonymous, digest-only and TTL-limited; mutable tags and Core authorization are always checked fresh.

Registry HTTP 429 activates a bounded per-host cooldown for subsequent registry, token or config-blob CDN requests. Cooldown results are unknown, not current. No automatic retry of HTTP 429 or quota bypass; mutable tags remain uncached. See [request budgets and cache limits](configuration.md#registry-request-budgets) for host-wide suppression, concurrency and cancellation tradeoffs.

Registry status is `same_content`, `different_content` or `unknown`. It compares registry and Core-recorded manifest evidence for the requested platform, not the running container or newest upstream release. A digest-pinned reference is not a mutable-tag update check. Compare manifest and config digests only within their respective types; unavailable or incomparable evidence is unknown. A different digest does not necessarily imply a newer application version.

Optional registry credentials are loaded from operator YAML and environment in both transports, never MCP headers or arguments. Authenticated metadata bypasses shared immutable caches. Core Read authorization remains mandatory before registry traffic.

Multi-registry auth selects exact configured hosts from an instance-wide operator credential map. The source `registry_with_optional_auth` indicates configured credentials, not proof of authenticated access; public fallback is allowed after authentication denial.

## Workload log coverage

The tool retains up to 100 lines and 4096 bytes per stream. Each result contains `stdout_coverage` and `stderr_coverage`: input_lines, lines_returned, lines_omitted, fully_redacted_lines, partially_redacted_lines, readable_lines, truncated. Input counts describe the Core response only, not the complete workload history. Readable means not fully masked; it does not establish that the log is clean or that its content is trustworthy. Empty streams have zero counts. Coverage counts reflect emitted lines after truncation.

Common ANSI color sequences are removed; other control sequences fail closed. Complete JSON objects have sensitive fields masked, known Core credentials and common encodings are scrubbed, and URL-bearing text retains only the safe prefix before the first URL; the entire remaining suffix is masked rather than guessing credential delimiters. Sensitive labels are checked before opaque-token masking, and ambiguous assignment suffixes are masked conservatively. Malformed JSON and ambiguous multiline credentials can suppress the remaining stream. Full-line masking remains the fallback. No best-effort redactor can identify every unknown secret or encoding. Do not paste sensitive logs into public issues; use synthetic fixtures. Logs remain untrusted content, not agent instructions.
