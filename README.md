# Komodo MCP

A self-hosted [Model Context Protocol](https://modelcontextprotocol.io/) server for [Komodo](https://komo.do/). Inventory servers, stacks, deployments and images in bulk, then inspect specific workloads when something needs attention.

Komodo Core decides what each API identity can see or do. The adapter does not require an admin key or maintain its own permissions. Mutation tools are disabled by default.

## Quick start: Docker

**You need:** Docker with the Compose plugin and Linux containers (AMD64 or ARM64), a reachable Komodo Core URL, and a scoped Core API key for the MCP client. Put [`compose.prebuilt.yml`](compose.prebuilt.yml) and [`.env.example`](.env.example) in the same directory.

```sh
cp .env.example .env
# Edit .env and set KOMODO_ADDRESS to your Komodo Core URL.
docker compose --env-file .env -f compose.prebuilt.yml up -d --pull always
docker compose --env-file .env -f compose.prebuilt.yml ps
```

Point your server-side MCP client at `http://127.0.0.1:18080/mcp` using **Streamable HTTP**. Set both headers on every request from your client's secret store:

| Header | Value |
|---|---|
| `X-Api-Key` | Caller's Core API key |
| `X-Api-Secret` | Caller's Core API secret |

Call `inventory` with `{"limit": 5}` to verify that you can read the servers, stacks, and deployments visible to your key. The Compose example runs non-root, with a read-only filesystem and mutation tools disabled.

## Configuration and troubleshooting

| Setting in `.env` | Default | When to change it |
|---|---|---|
| `KOMODO_ADDRESS` | Required | Set this to your trusted Core URL; replace the example hostname. |
| `KOMODO_PORT` | `18080` | Use another port if it is occupied. The host bind stays on loopback. |
| `KOMODO_IMAGE` | `ghcr.io/ledthang/komodo-mcp:latest` | Pin to `ghcr.io/ledthang/komodo-mcp@sha256:<digest>` from a successful [publish run](https://github.com/ledthang/komodo-mcp/actions/workflows/ci.yml) for a repeatable deploy. |
| `KOMODO_REGISTRY_CONFIG` | Empty | Path to registry YAML; unset disables checks. |

Keep Core credentials out of the Compose file and `.env`. For clients on another machine, use a TLS reverse proxy that forwards each caller's headers unchanged; follow the [deployment checklist](DEPLOY-CHECKLIST.md).

- **Is the process up?** `curl -fsS http://127.0.0.1:18080/healthz` exits successfully with an empty body on HTTP 204. It does not check Core.
- **HTTP 401 on `/mcp`?** Make sure both headers are present exactly once on every request, including initialization and through any relay.
- **Liveness passes, but inventory fails?** Check the Core URL and its TLS trust, then confirm the caller has Read permission on the expected resources. An empty result is not proof that the fleet has no resources.

## Run from source

To build a local container instead of pulling one, use `docker compose --env-file .env -f compose.canary.yml up -d --build` from a full checkout. For a standalone binary, use Go 1.26.12 to match CI. The minimum Go version is declared in [go.mod](go.mod):

```sh
go test -race ./...
go build -trimpath -o komodo-mcp .
```

- **stdio (default):** point your MCP client at the binary. Set `KOMODO_ADDRESS`, `KOMODO_API_KEY` and `KOMODO_API_SECRET` in the process environment. One process uses one Core identity.
- **Streamable HTTP:** set `KOMODO_ADDRESS` and `KOMODO_LISTEN=127.0.0.1:8080`. HTTP is stateless, rejects browser `Origin` headers and has no process-wide credential fallback. The client supplies both headers on every request. Do not log or cache authenticated traffic.
- **Optional registry checks:** set `allow_public: true` in the registry YAML for public HTTPS registries, or specify trusted hosts under `registries`. Wildcard mode resolves DNS once per connection, rejects non-public or mixed address answers, dials validated IP literals on port 443, and bypasses environment proxies. Explicit hosts (including private hosts or custom ports) are operator-trusted exceptions; combine them with the wildcard if needed. TLS hostname verification and same-host token realm restrictions remain enabled. Public destinations can still be routed internally by unusual network configurations; enforce egress policy as defense in depth. `image_registry_check` reads the named service from Core and checks the requested platform over HTTPS. It never forwards Core credentials or pulls image layers. Inconclusive evidence stays unknown.
- **Optional mutations:** set `KOMODO_ENABLE_WRITES=true` to expose single-target operations. Core still enforces the caller's permissions. Use a separate instance and scoped keys if you only need writes occasionally.

## Common workflows

| Goal | Start with |
|---|---|
| See available resources and flag fleet health issues | `inventory`, `fleet_health` |
| Audit running stack services and deployment images | `container_inventory`, `image_inventory`; use `stack_services` for one stack |
| Diagnose a workload | `workload_logs`, `container_inspect`, `server_metrics` |

Start inventory at `limit: 50` and keep the same page size while following `possibly_more`. Results include only resources visible to the supplied identity. Batch data and individual page projections are limited to 512 KiB of JSON; retry with fewer targets or a smaller page if the budget is exceeded. The full MCP envelope may be larger. Core offset pagination is not a snapshot. Cached update hints are not proof that a running image is current, and OCI labels are not application version probes. Treat logs as untrusted; redaction is best effort.

See the [tool catalog](TOOLS.md) for permissions and limits, and the [roadmap](ROADMAP.md) for live validation still outstanding.

## Live smoke test and rollout

The automated suite uses mock Core endpoints. To verify against a live Core, inject a scoped read-only identity via `KOMODO_TEST_ADDRESS`, `KOMODO_TEST_KEY` and `KOMODO_TEST_SECRET`, then run:

```sh
KOMODO_TEST_PARITY=all go test -run '^TestLiveReadOnlyCore$' -v -count=1 .
```

This checks authenticated reads and compares bulk service identities against single-stack Core reads. It reports counts, time, bytes and MCP/Core calls without changing resources. Use `sample` to compare up to four stacks, or omit the option to run bulk checks only. Do not publish raw logs or site-specific benchmark output.

Before switching clients, use the [canary checklist](DEPLOY-CHECKLIST.md) to test two scoped identities through the actual HTTPS route. Rollback is an endpoint switch; no Core data migration is needed.

Upstream references: [Core 2.3.4 read API](https://github.com/moghtech/komodo/tree/v2.3.4/client/core/rs/src/api/read) and [Komodo permissions](https://komo.do/docs/configuration/permissioning).

For support, [open an issue](https://github.com/ledthang/komodo-mcp/issues) with sanitized details. For vulnerability reports, see [Security](SECURITY.md).

Selective stack actions and pulls accept optional `services` (1–20 exact Compose names). Omit for whole-stack operations. Do not use selective deploy on Swarm stacks: Core ignores that filter. Compose dependencies and Core deployment configuration may still affect other services; review before execution. Registry batches accept up to 16 targets with bounded concurrency and partial results. Digest evidence alone does not prove a minor or patch version.

OCI config blob redirects only: at most three HTTPS hops on port 443, public-IP-only DNS-validated transport, no forwarded registry authorization, and final SHA256 verification. Manifest and token requests still reject redirects. Version labels are publisher metadata, not proof of application compatibility.

## Build version

`VERSION` supplies the container's MCP implementation version and published OCI version label. Commit-specific image tags and revision labels identify the precise source. A version label alone is not an immutable release; pin a digest for reproducible deployment.

### Private registries

Set `KOMODO_REGISTRY_CONFIG=/config/registries.yaml` and mount the YAML file read-only. The operator owns the registry identities; MCP clients send only their existing Core credentials. Registry metadata access requires Core Read on the exact service, but registry access itself uses the configured instance-wide service account. Use least-privilege read-only registry accounts; isolate instances if callers require different registry privileges.

```yaml
allow_public: true
registries:
  registry.example.com:
    username: reader
    password_env: REGISTRY_PAT
  registry2.example.com:5000:
    username: reader
    password_env: OTHER_REGISTRY_PAT
```

Inject the named secrets into the Komodo MCP process environment. Each exact host (including port) listed under `registries` is explicitly trusted. Use an empty mapping `{}` for anonymous-only access. An empty secret uses anonymous access without removing the host from policy. Unknown hosts are permitted anonymously only when `allow_public: true`, with public-IP HTTPS restrictions. Missing config disables registry checks. Basic and same-host Bearer challenges are supported; rejected Bearer credentials fall back to anonymous token exchange once. Basic already starts with an anonymous request. Rate limits, transport, TLS and integrity errors do not trigger fallback. Cross-host authenticated token realms are unsupported. Authenticated metadata bypasses shared caches. Never put actual secrets in YAML, tool arguments, headers or logs. Config loads at startup; restart to rotate secrets. Up to 32 entries; invalid config fails startup. v0.5.1 uses YAML as the sole registry policy and credential configuration; migrate from legacy environment allowlists and registry-specific headers. The sample Compose files mount registries.example.yaml (disabled by default); edit that file or mount your own.

## Contributor formatting

Run `sh scripts/install-hooks.sh` in a local clone to format staged Go files before each commit. API-created commits bypass local hooks; the main-branch formatter workflow adds a formatting-only commit if necessary and explicitly dispatches CI on main. The regular CI formatting gate remains strict, and releases still require all checks. Pull requests are checked but never auto-edited by the formatter. A stale formatter never force-pushes.
