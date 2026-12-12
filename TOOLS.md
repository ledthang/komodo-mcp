# Tool catalog

See the [Komodo Core API mapping](CORE-API-MAPPING.md) for RPCs, routing, and which tools batch natively versus fan out.

Status: Candidate = implemented, live acceptance pending. Permissions are delegated to Core and still need live coverage checks. Core is authoritative, including group grants and resource scope. No admin preflight, elevation or cross-key fallback.

| Tool | Status | Priority | Intended permission | Purpose |
|---|---|---|---|---|
| inventory | Candidate | P0 | Read per resource | Paginated server/stack/deployment inventory |
| stack_services | Candidate | P0 | Read | Batch service state and image references |
| stack_action | Candidate | P1 | Execute on stack | Explicit start/stop/restart/deploy |
| capabilities | Candidate | P0 | Authenticated caller | Describe supported features and limits; no privileged permission enumeration |
| resource_get | Candidate | P0 | Read on target | Compact details for named resources |
| fleet_health | Candidate | P0 | Read per resource | Page-local observed state counts and unknown count; no global aggregate |
| image_inventory | Candidate | P0 | Read; Inspect only for enrichment if required | Stack runtime IDs/references and standalone Core image summaries; OCI evidence via container_inspect |
| image_registry_check | Candidate (opt-in) | P1 | Read on stack | HTTPS manifest evidence (anonymous or explicitly host-bound operator authentication) for one exact service, with explicit platform and no pulls |
| image_updates | Candidate | P0 | Read; additional grants only when needed | Cached update hints only; no independent registry lookup |
| container_inventory | Candidate | P0 | Endpoint-specific server/resource Read | Native bulk stack service state |
| workload_logs | Candidate | P1 | Logs plus any Core-required base permission | Bounded multi-target log tails and per-target errors |
| container_inspect | Candidate | P1 | Inspect plus any Core-required base permission | Allowlisted runtime metadata; no plaintext env |
| server_metrics | Candidate | P1 | Read on server | CPU, memory, disk and connectivity |
| update_status | Candidate | P1 | Read on update/resource | Check execution result; distinguish submitted from completed |
| deployment_action | Candidate | P1 | Execute on deployment | Explicit lifecycle operations |
| stack_pull | Candidate | P1 | Execute on stack | Explicit image pull; never part of read audit |
| resource_config_get | Candidate | P2 | Read on target | Allowlisted stack/deployment settings only |
| resource_config_update | Candidate | P2 | Write on target | Patch stack/deployment send_alerts / poll_for_updates only |
| resource_create | Candidate | P2 | Core creation policy | Create an unassigned stack/deployment record |
| resource_catalog | Candidate | P2 | Read per resource | Builds, repos, procedures, actions, schedules; verify supported types |
| job_action | Candidate | P2 | Execute on target | Run an existing build or pull an existing repo; no scripts or procedure fan-out |

| container_inspect_batch | Candidate | P1 | Inspect per target | 1–12 exact targets, partial results |
| server_metrics_batch | Candidate | P1 | Read per server | 1–12 servers, partial results |
| image_registry_check_batch | Candidate (opt-in) | P1 | Read per stack | 1–16 exact service/platform checks, no pulls |

## Contracts

- Independent endpoint calls and partial results; denial of enrichment must not prevent basic inventory.
- Empty permission-filtered lists do not establish global absence. Explicit unknown, stale, denied (when Core provides evidence), unavailable and error states.
- No mandatory permission discovery, no admin key, no unscoped cache. HTTP credentials supplied per request; stdio uses process credentials.
- All mutation tools are opt-in via KOMODO_ENABLE_WRITES=true, single-target and annotated as mutating; no write batching.
- Bounded targets, concurrency, response size, deadlines and pagination. Preserve stable resource IDs and timestamps.
- No delete, prune, terminal, arbitrary RPC, arbitrary shell, plaintext secret export or user/permission administration in initial scope.
- Exact Core operation names and permission behavior must be verified before graduating each planned tool.

`maintenance_verify` compares an explicitly approved OCI config digest against Docker's running image ID and reports Docker health, never application readiness. Registry checks expose config IDs when supported version evidence is verified. Pin the manifest digest in the deployment source of truth before deploying for strict integrity. Registry caches are bounded, anonymous, digest-only and TTL-limited; mutable tags and Core authorization are always checked fresh.

Registry HTTP 429 activates a bounded per-host cooldown for subsequent direct registry/token requests. Cooldown results are unknown, not current. No automatic retries or quota bypass; mutable tags remain uncached.

Optional registry credentials are loaded from operator YAML and environment in both transports, never MCP headers or arguments. Authenticated metadata bypasses shared immutable caches. Core Read authorization remains mandatory before registry traffic.

Multi-registry auth selects exact configured hosts from a instance-wide operator credential map. The source `registry_with_optional_auth` indicates configured credentials, not proof of authenticated access; public fallback is allowed after authentication denial.
