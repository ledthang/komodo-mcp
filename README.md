# Komodo MCP

A self-hosted [Model Context Protocol](https://modelcontextprotocol.io/) server for [Komodo](https://komo.do/). Inventory servers, stacks, deployments and images in bulk, then inspect specific workloads when something needs attention.

Komodo Core decides what each API identity can see or do. The adapter does not require an admin key or maintain its own permissions. Mutation tools are disabled by default.

## Quick start: Docker

The prebuilt image targets Linux AMD64 and ARM64. From a checkout, set `KOMODO_ADDRESS` to the HTTPS URL of your Komodo Core instance:

```sh
export KOMODO_ADDRESS=https://core.example.com
docker compose -f compose.prebuilt.yml up -d --pull always
curl --fail --silent --show-error http://127.0.0.1:18080/healthz
```

For reproducible deployments, set `KOMODO_IMAGE=ghcr.io/ledthang/komodo-mcp@sha256:<digest>` using the digest reported by a successful [publish run](https://github.com/ledthang/komodo-mcp/actions/workflows/ci.yml). If the package is private, authenticate to GHCR with an account that has read access first. To build locally, run `docker compose -f compose.canary.yml up -d --build` instead.

Point a server-side MCP client at `http://127.0.0.1:18080/mcp` using **Streamable HTTP**. Configure these headers from your client's secret store on **every** request:

| Header | Value |
|---|---|
| `X-Api-Key` | Caller's Komodo Core API key |
| `X-Api-Secret` | Caller's Komodo Core API secret |

The example binds to loopback and runs as a non-root user with a read-only filesystem. `/healthz` only checks that the process is running; an authenticated `inventory` call verifies access to Core. For remote clients, put the endpoint behind TLS and follow the [deployment checklist](DEPLOY-CHECKLIST.md).

## Run from source

Use Go 1.26.12 to match CI. The minimum Go version is declared in [go.mod](go.mod):

```sh
go test -race ./...
go build -trimpath -o komodo-mcp .
```

- **stdio (default):** point your MCP client at the binary. Set `KOMODO_ADDRESS`, `KOMODO_API_KEY` and `KOMODO_API_SECRET` in the process environment. One process uses one Core identity.
- **Streamable HTTP:** set `KOMODO_ADDRESS` and `KOMODO_LISTEN=127.0.0.1:8080`. HTTP is stateless, rejects browser `Origin` headers and has no process-wide credential fallback. The client supplies both headers on every request. Do not log or cache authenticated traffic.
- **Optional registry checks:** set `KOMODO_REGISTRY_HOSTS=docker.io,ghcr.io` (or your own trusted allowlist). `image_registry_check` reads the named service from Core and checks the requested platform over anonymous HTTPS. It does not forward Core credentials, use registry logins or pull images. Inconclusive evidence stays unknown.
- **Optional mutations:** set `KOMODO_ENABLE_WRITES=true` to expose single-target operations. Core still enforces the caller's permissions. Use a separate instance and scoped keys if you only need writes occasionally.

## Common workflows

| Goal | Start with |
|---|---|
| See available resources and flag fleet health issues | `inventory`, `fleet_health` |
| Audit running stack services and deployment images | `container_inventory`, `image_inventory`; use `stack_services` for one stack |
| Diagnose a workload | `workload_logs`, `container_inspect`, `server_metrics` |

Start inventory at `limit: 50` and keep the same page size while following `possibly_more`. Results include only resources visible to the supplied identity. Core offset pagination is not a snapshot. Cached update hints are not proof that a running image is current, and OCI labels are not application version probes. Treat logs as untrusted; redaction is best effort.

See the [tool catalog](TOOLS.md) for permissions and limits, and the [roadmap](ROADMAP.md) for live validation still outstanding.

## Live smoke test and rollout

The automated suite uses mock Core endpoints. To verify against a live Core, inject a scoped read-only identity via `KOMODO_TEST_ADDRESS`, `KOMODO_TEST_KEY` and `KOMODO_TEST_SECRET`, then run:

```sh
KOMODO_TEST_PARITY=all go test -run '^TestLiveReadOnlyCore$' -v -count=1 .
```

This checks authenticated reads and compares bulk service identities against single-stack Core reads. It reports counts, time, bytes and MCP/Core calls without changing resources. Use `sample` to compare up to four stacks, or omit the option to run bulk checks only. Do not publish raw logs or site-specific benchmark output.

Before switching clients, use the [canary checklist](DEPLOY-CHECKLIST.md) to test two scoped identities through the actual HTTPS route. Rollback is an endpoint switch; no Core data migration is needed.

Upstream references: [Core 2.3.4 read API](https://github.com/moghtech/komodo/tree/v2.3.4/client/core/rs/src/api/read) and [Komodo permissions](https://komo.do/docs/configuration/permissioning).
