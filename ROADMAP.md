# Roadmap

The goal is to make routine audits practical without spending a separate MCP call on every workload. Fixture results validate coverage and call counts; they are not live fleet benchmarks.

| Milestone | Implemented / verified locally | Still open |
|---|---|---|
| M0 Bootstrap | Go SDK build, locked module checksums, CI workflow, mocked HTTP MCP and Core wire tests, request-scoped key isolation, missing/duplicate credentials, timeout, no redirects, response limits and partial results | Live Core schema/permission check |
| M1 Fleet reads | Inventory, targeted stack services, native bulk stack runtime services, resource details, fleet health, capabilities; synthetic fleet inventory covered by bulk-call tests | Compare live caller-visible inventory against granular adapter and UI, including down stacks, a standalone deployment and mixed grants |
| M2 Images | Cached Core hints, stack runtime IDs/references and Core-recorded digests, standalone Core image summaries and separate optional OCI metadata inspection; opt-in anonymous, allowlisted registry manifest checks with bounded batches | Live freshness and platform parity. Private registry credentials are deliberately not shared; denied lookups remain unknown |
| M3 Diagnostics | Bounded targeted logs, safe-field container inspect and server metrics with batch variants | Live Logs/Inspect permission cases and review redaction against representative logs |
| M4 Operations | Opt-in single-target stack/deployment lifecycle and pull; updates distinguish submission from success | Disposable Core tests for Read denial, scoped Execute, and operation completion |
| M5 Typed config | Opt-in stack/deployment record create and typed boolean patch, restricted catalog and build/repo actions | Live Core create/Write/Execute policy matrix; procedure execution excluded because Core uses its procedure service user for nested steps, not the caller |
| M6 Release | Digest-pinned Docker bases, non-root read-only Compose canary, HTTP header probe and live bulk/granular benchmark | Real benchmark against existing adapter, canary, and explicit approval before production replacement |

## Live acceptance order

Use the [Docker and MCP auth checklist](DEPLOY-CHECKLIST.md) for the canary.

1. Verify the deployed Core version. Run the README smoke test with two distinct, scoped read identities. Compare live counts and rows against Core and the existing adapter with the same access grants. Compare stock single-stack service results against bulk rows for several stacks; keep unknowns separate from denial and stale observations.
2. Capture workload counts, MCP calls, upstream calls, elapsed time, payload bytes, unknown rate and failures. The fixture test measures only coverage and call count; it is not a live performance claim. Targets are 2–5 MCP calls for common inventory, 10 for a routine audit including tracking/policy tools, 15 for a typical full audit excluding writes.
3. Test missing and revoked keys, mixed permissions, Log/Inspect denial, private registry and rate-limit cases without pulls. Do not grant server-wide Read or admin solely to make a test pass.
4. Exercise opt-in mutation only on disposable resources with separate scoped keys. A timeout or missing update ID is an unknown outcome; check Core before retrying.
5. Canary alongside the current adapter. Keep rollback by endpoint switch and do not replace the live adapter before acceptance.

No privileged fallback, arbitrary Core RPC, interactive terminal, destructive bulk writes, independently stored access grants, image pulls in audit paths, or production replacement before acceptance.

## Current implementation and acceptance gaps

- Batch registry checks, OCI version evidence, bounded redirect handling and selective Compose maintenance are implemented. Selective writes now require caller-visible stack mode and reject Swarm/unknown modes.
- Container inspection includes safe Docker health status when present; absence of a healthcheck does not prove application readiness.
- Registry retries are bounded and read-only; rate limits and integrity failures are not retried.
- Remaining P1: live two-identity permission matrix; digest-pinned deployment via the deployment source of truth (tag checks alone cannot eliminate TOCTOU); application-specific readiness and rollback verification. Do not infer compatibility from version labels.
- Remaining P2: private registry authorization model, direct old-adapter A/B benchmark, release versioning, exact published-digest security scans, native arm64 acceptance.

### Acceptance decision

Live two-identity permission isolation testing is deferred by the maintainer; automated isolation tests remain required. This is an accepted validation gap, not a verified security property. Version metadata is sourced from VERSION. The published amd64 digest is scanned before promotion; native arm64 runtime and scan acceptance remain open. Formal immutable release tags are not yet implemented.

Versioned publishing: CI creates a release and versioned image tag only after published-image verification, without intentionally moving existing version tags. Registry tag immutability itself is not enforced by GHCR; use the published digest as the immutable identifier. Partial publication requires manual reconciliation.

## v0.3 maintenance work

Implemented bounded digest-only metadata caches, explicit batch-deadline outcomes, and read-only image-ID/Docker-health verification. Application readiness remains external; manifest pinning must be performed in the deployment source of truth, not by arbitrary Compose mutation. No private registry credentials or arbitrary network health probes added. Live permission matrix remains waived.

Release recovery: same-commit source tags and matching version-image digests can be reused after partial publication. Conflicting tags fail closed. A rebuilt image with a different digest still requires manual reconciliation; never move an existing release tag automatically. v0.3.0 adds verification, not automatic source-of-truth pinning or arbitrary application probes.

### v0.3.1

Bounded per-HTTP-host registry cooldown following HTTP 429, with a 30-second default and local suppression capped at 15 minutes. No automatic retry of 429. The cooldown does not cover redirected CDN requests, and in-flight requests may complete. Live permission isolation remains waived. Source-of-truth digest pinning and application-specific readiness remain external integration work.

### v0.4.0

Opt-in caller-scoped private registry credentials, exact explicit host allowlisting, Basic and same-host Bearer challenge support, authenticated cache bypass. Cross-host authenticated realms and multiple registry credentials per request are not supported. Live deployment acceptance is separate from synthetic tests.

### v0.4.1

Multi-registry credential maps, legacy header compatibility, anonymous fallback after Bearer authorization rejection. No shared authenticated cache. Cross-host authenticated token realms remain unsupported.

### v0.5.0

Server-owned multi-registry YAML configuration with environment secret references replaces registry-specific client headers. Shared service-account trust boundary is explicit; Core Read remains request-scoped. Missing secrets use anonymous access. Authenticated metadata caches remain disabled.
