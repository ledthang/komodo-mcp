# Tool catalog

Status: Bootstrap = registered in source, not build/live validated; Planned = not implemented. Permissions below are intended minimums, subject to verification against Core 2.3.4 endpoint-specific rules. Core is authoritative, including group grants and resource scope. No admin preflight, elevation or cross-key fallback.

| Tool | Status | Priority | Intended permission | Purpose |
|---|---|---|---|---|
| inventory | Bootstrap | P0 | Read per resource | Paginated server/stack/deployment inventory |
| stack_services | Bootstrap | P0 | Read | Batch service state and image references |
| stack_action | Bootstrap | P1 | Execute on stack | Explicit start/stop/restart/deploy |
| capabilities | Planned | P0 | Authenticated caller | Describe supported features and limits; no privileged permission enumeration |
| resource_get | Planned | P0 | Read on target | Compact details for named resources |
| fleet_health | Planned | P0 | Read per resource | Aggregate health, offline nodes, unhealthy workloads and coverage |
| image_inventory | Planned | P0 | Read; Inspect only for enrichment if required | Running image IDs, references, OCI version/revision |
| image_updates | Planned | P0 | Read; additional grants only when needed | Cached update flags; optional registry digest verification without pulls |
| container_inventory | Planned | P0 | Endpoint-specific server/resource Read | Native bulk container state |
| workload_logs | Planned | P1 | Logs plus any Core-required base permission | Bounded multi-target logs, filters and per-target errors |
| container_inspect | Planned | P1 | Inspect plus any Core-required base permission | Allowlisted runtime metadata; no plaintext env |
| server_metrics | Planned | P1 | Read on server | CPU, memory, disk and connectivity |
| update_status | Planned | P1 | Read on update/resource | Check execution result; distinguish submitted from completed |
| deployment_action | Planned | P1 | Execute on deployment | Explicit lifecycle operations |
| stack_pull | Planned | P1 | Execute on stack | Explicit image pull; never part of read audit |
| resource_config_get | Planned | P2 | Read on target | Redacted config |
| resource_config_update | Planned | P2 | Write on target | Typed patch, explicit target; no arbitrary RPC |
| resource_create | Planned | P2 | Core creation policy | Typed creation of supported resources |
| resource_catalog | Planned | P2 | Read per resource | Builds, repos, procedures, actions, schedules; verify supported types |
| job_action | Planned | P2 | Execute on target | Typed build/repo/procedure execution; no arbitrary shell |

## Contracts

- Independent endpoint calls and partial results; denial of enrichment must not prevent basic inventory.
- Empty permission-filtered lists do not establish global absence. Explicit unknown, stale, denied (when Core provides evidence), unavailable and error states.
- No mandatory permission discovery, no admin key, no unscoped cache. HTTP credentials supplied per request; stdio uses process credentials.
- All mutation tools are single-target, explicit and annotated as mutating; no write batching.
- Bounded targets, concurrency, response size, deadlines and pagination. Preserve stable resource IDs and timestamps.
- No delete, prune, terminal, arbitrary RPC, arbitrary shell, plaintext secret export or user/permission administration in initial scope.
- Exact Core operation names and permission behavior must be verified before graduating each planned tool.
