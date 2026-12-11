# Roadmap

Baseline: homelab incident #13 (2026-12-10/11): 46 stacks, 42 running, one standalone deployment; prior audit stopped after 22 successful MCP calls with only 12/46 stacks inspected. This was client-runtime exhaustion, not established Core failure. No exact runtime quota is assumed.

## M0 — Bootstrap (in progress, P0)
- [x] Initial Go SDK server, stdio and stateless HTTP source committed.
- [x] Document tool catalog and roadmap.
- [ ] Verify Go SDK and Core RPC schemas; fix response mappings and pagination.
- [ ] gofmt, go mod tidy, commit go.sum, compile, unit/race tests and CI.
- [ ] Verify API-key isolation, missing credentials, redirects, timeouts, response limits; remove any misleading successful empty result.
- Gate: clean build and deterministic mocked integration tests.

## M1 — Read-only fleet inventory (P0)
- [ ] Verify native bulk API availability and exact schema on Core 2.3.4; prefer it over fan-out where permission coverage is equivalent.
- [ ] inventory, stack_services, resource_get, container_inventory, fleet_health, capabilities.
- [ ] Stable pagination, explicit coverage, per-target errors, partial success; concurrency initially 4, tune using measurements.
- Gate: compare caller-visible results against granular adapter and UI; test low-privilege and mixed-resource keys.

## M2 — Image audit (P0)
- [ ] image_inventory, image_updates; distinguish configured tag, running image ID, repository digest, registry digest and actual app version.
- [ ] OCI labels are evidence, not proof of application version; missing labels remain unknown.
- [ ] Preserve Core update flag true/false/unknown and source/freshness; optional read-only registry lookup, no image pull.
- [ ] Validate platform-specific manifest digest comparisons, private registry denial and rate limits.
- Gate: benchmark all caller-visible stacks/deployments; historical baseline 46 + 1, refresh counts at test time.

## M3 — Diagnostics (P1)
- [ ] workload_logs, container_inspect, server_metrics; separate permission-sensitive enrichment from basic inventory.
- [ ] Redaction, output byte/line caps, per-target timeouts and partial errors.
- Gate: Logs/Inspect denial does not block Read workflows; secret leakage tests pass.

## M4 — Operations (P1)
- [ ] Validate stack_action, deployment_action, stack_pull, update_status.
- [ ] Explicit single-target execution, no automatic retries of uncertain mutations; report submission vs actual outcome.
- Gate: isolated test resources; Read-only key denied by Core; scoped Execute key works only on granted resources.

## M5 — Typed configuration (P2)
- [ ] resource_config_get/update, resource_create, resource_catalog, job_action.
- [ ] Verify endpoint-specific Write/create/Execute policy; explicit allowlists and patch semantics.
- Gate: no arbitrary RPC or shell; no destructive operations in initial scope.

## M6 — Release and migration (P0 release gate)
- [ ] Reproducible builds, locked dependencies, container image, non-root runtime, health endpoint, configuration examples and upgrade/rollback docs.
- [ ] Benchmark existing vs new adapter: client calls, upstream calls, wall time, payload bytes, coverage, unknowns and failure rate.
- [ ] Target 2–5 MCP calls for normal inventory; routine complete audit <=10 calls including tracker/policy reads; typical full audit <=15 excluding writes. Targets, not observed results.
- [ ] Live test distinct Read, Logs, Inspect, Execute, Write and mixed-scope identities; key A cannot receive key B data; revocation respected.
- [ ] Canary alongside existing adapter; retain rollback; replace only after explicit acceptance.
 
## Non-goals
No production replacement before gates pass. No privileged fallback, arbitrary RPC, remote shell, destructive bulk writes, or independent permission database. Preserve granular troubleshooting where useful without duplicating dozens of tools.

See [tool catalog](TOOLS.md) for scope. Priorities are engineering choices, not release dates.
