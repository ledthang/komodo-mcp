# Komodo Core API mapping

Use this page to trace [MCP tools](tools.md) to the Komodo Core RPCs they call. It describes the adapter implementation, not a live compatibility or authorization result.

## Wire format

Core receives `POST /read`, `POST /execute` or `POST /write`. The operation is the JSON `type`, not a path suffix. For example, one of the three Core requests made by `inventory` with `page: 0` and `limit: 50` is:

```http
POST /read
Content-Type: application/json
X-Api-Key: <caller Core API key>
X-Api-Secret: <caller Core API secret>

{"type":"ListStacks","params":{"page":0,"limit":50}}
```

In MCP HTTP mode the caller sends both headers to `/mcp` on every request. In stdio mode the adapter reads one identity from its environment. [Core enforces access](https://komo.do/docs/configuration/permissioning) per operation; the adapter does not elevate, add an admin preflight, or retry with a shared identity.

## Read tools

All Core RPCs below use `POST /read`.

| MCP tool | Core RPC | Behavior per MCP call |
|---|---|---|
| `inventory` | `ListServers` + `ListStacks` + `ListDeployments` | Three Core calls per page, independently; default page size 25, max 50. |
| `fleet_health` | `ListServers` + `ListStacks` + `ListDeployments` | Same fan-out as inventory, with a health projection and page-local observed state counts. Missing results are not proof a resource is offline. |
| `container_inventory` | `ListAllStackServices` | Native bulk: one Core call per page. Runtime cache can omit stopped or unassigned stacks. |
| `stack_services` | `ListStackServices` | Adapter fan-out for 1–20 named stacks; one Core RPC per stack. |
| `image_inventory` | `ListAllStackServices` (stack), `ListDeployments` (deployment) | One Core call per page. Standalone deployments use a Core image summary, not runtime inspection. |
| `image_updates` | `ListStacks` + `ListDeployments` | Two Core calls per page. Reads cached hints only; no registry lookup or pull. |
| `image_registry_check` | `ListStackServices`, then HTTPS registry metadata | Optional, one exact readable stack service and platform. Anonymous or operator-configured host-bound registry authentication; no Core credentials or image pulls. |
| `workload_logs` | `GetStackLog` or `GetDeploymentLog` | Adapter fan-out for 1–4 targets, one RPC per target, tail 1–100. A stack target selects one service. |
| `container_inspect` | `InspectStackContainer` or `InspectDeploymentContainer` | One exact target. Results are allowlisted, not raw Docker inspect data. |
| `maintenance_verify` | `InspectStackContainer` or `InspectDeploymentContainer` | One exact target; compare approved config ID and Docker health, no application probe. |
| `resource_get` | `GetServer`, `GetStack` or `GetDeployment` | One resource; compact projection. |
| `resource_config_get` | `GetStack` or `GetDeployment` | One resource; exposes only send_alerts and poll_for_updates. |
| `server_metrics` | `GetSystemStats` | One server; cached metrics. |
| `update_status` | `GetUpdate` | One update ID; use to check execution completion. |
| `resource_catalog` | `ListBuilds`, `ListRepos`, `ListProcedures`, `ListActions` or `ListSchedules` | One resource kind per call; paginated. |
| `capabilities` | `GetVersion` | One Core call for version; adapter limits are local. |

Batch variants: `container_inspect_batch` (1–12), `server_metrics_batch` (1–12), and opt-in `image_registry_check_batch` (1–16) reuse the same per-target RPCs and caller credentials, with partial results and bounded concurrency. Registry uncertainty remains an explicit unknown, not a positive update result.

## Mutation tools

All mutations require `KOMODO_ENABLE_WRITES=true` and a Core identity authorized for the operation. There is no mutation batching. Execute tools report submission; verify completion with `update_status`. Verify state in Core before retrying an ambiguous result.

| MCP tool | Core route | Core RPC | Scope |
|---|---|---|---|
| `stack_action` | `/execute` | `StartStack`, `StopStack`, `RestartStack`, `DeployStack` | One stack; optional exact Compose services (not Swarm), with an additional GetStack Read check. |
| `deployment_action` | `/execute` | `StartDeployment`, `StopDeployment`, `RestartDeployment`, `Deploy` | One deployment. |
| `stack_pull` | `/execute` | `PullStack` | Explicit image pull for one stack, optionally exact Compose services with an additional GetStack Read check; not used by audit tools. |
| `job_action` | `/execute` | `RunBuild` or `PullRepo` | One existing build or repo, not arbitrary scripts. |
| `resource_config_update` | `/write` | `UpdateStack` or `UpdateDeployment` | One resource; only send_alerts and poll_for_updates; no redeploy. |
| `resource_create` | `/write` | `CreateStack` or `CreateDeployment` | One unassigned resource record; does not deploy. |

## What this means for batch audits

- Native bulk lowers both MCP and Core call counts. `ListAllStackServices` supports `stacks`, `tags`, `terms` and `state` filters in [Core 2.3.4](https://github.com/moghtech/komodo/blob/v2.3.4/client/core/rs/src/api/read/stack.rs). The adapter currently uses page/limit for bulk runtime inventory, not these filters.
- Adapter fan-out lowers MCP call count but still sends one Core RPC per target; the adapter bounds concurrent upstream calls. A full page can mean there are more results. Keep page size fixed and follow `possibly_more`.
- For update audits, separate Core's cached hint, a running image ID, the registry's platform manifest digest and the application version. One does not establish the others. Registry and OCI inspection support bounded batches as well as single-target requests. Follow the [deployment checklist](verification.md) to verify live coverage, request counts and permissions before switching clients.

Implementation: [RPC transport](../internal/core/client.go), [entry point](../cmd/komodo-mcp/main.go), [audit tools](../internal/server/audit.go), [resource operations](../internal/server/tools_extra.go), [registry evidence](../internal/registry/evidence.go).
