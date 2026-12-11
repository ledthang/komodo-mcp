# komodo-mcp

Go MCP server for Komodo, optimized for bounded fleet audits. Work in progress; not production validated.

## Project planning

- [Tool catalog and permission contracts](TOOLS.md)
- [Roadmap and acceptance gates](ROADMAP.md)

## Authentication

Stdio: KOMODO_ADDRESS, KOMODO_API_KEY, KOMODO_API_SECRET.
HTTP: set KOMODO_LISTEN (e.g. 127.0.0.1:8080). Supply X-Api-Key and X-Api-Secret on every MCP HTTP request. No shared fallback credentials in HTTP mode. Terminate HTTPS at a trusted reverse proxy; restrict network access and never log credential headers. HTTP mode is stateless. Core is the authorization authority; no admin lookup or permission preflight.

## Initial scope

- inventory: independent server, stack, deployment pages; stack update flags from ListStacks.info.services when available.
- stack_services: bounded parallel per-stack requests; partial results.
- stack_action: explicitly named lifecycle operations; Core enforces Execute. No arbitrary RPC, deletion or shell tools.
- Missing update flags are unknown, never false. Core flags are observations, not independent registry verification.

Build: go mod tidy && go test ./... && go build .
Core target: 2.3.x. See https://komo.do/docs/configuration/permissioning and https://docs.rs/komodo_client/2.3.2/komodo_client/api/.

## Acceptance backlog

- Verify pagination and permission matrix against actual Core 2.3.4.
- Add compact per-service installed image IDs, OCI app version, registry digest and freshness; no pulls.
- Add bounded log batch with secret handling.
- Benchmark all 46 historical stacks plus deployment; capture calls, latency, bytes, unknowns, coverage; compare existing adapter.
- Add locked dependencies, CI, container packaging and security tests. Do not replace production adapter until acceptance.
