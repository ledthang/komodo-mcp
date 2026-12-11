# Roadmap

Historical baseline (homelab incident #13): 46 stacks, 42 running, one standalone deployment. An audit stopped after 22 successful MCP calls and 12/46 stacks. That establishes client call-budget exhaustion, not the exact platform quota or a Core server failure.

| Milestone | Implemented / verified locally | Still open |
|---|---|---|
| M0 Bootstrap | Go SDK build, locked module checksums, CI workflow, mocked HTTP MCP and Core wire tests, request-scoped key isolation, missing/duplicate credentials, timeout, no redirects, response limits and partial results | Live Core schema/permission check |
| M1 Fleet reads | Inventory, targeted stack services, native bulk stack runtime services, resource details, fleet health, capabilities; 46 fixture stack services returned in 3 client calls | Compare live caller-visible inventory against granular adapter and UI, including down stacks, a standalone deployment and mixed grants |
| M2 Images | Cached Core hints, stack runtime IDs/references and Core-recorded digests, standalone Core image summaries and separate optional OCI metadata inspection; opt-in anonymous, allowlisted registry manifest checks | Live freshness and platform parity. Private registry credentials are deliberately not shared; denied lookups remain unknown |
| M3 Diagnostics | Bounded targeted logs, safe-field container inspect, server metrics | Live Logs/Inspect permission cases and review redaction against representative logs |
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
