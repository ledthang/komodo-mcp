# komodo-mcp

An MCP adapter for Komodo fleet audits. It forwards the caller's API key to Core and does not maintain a second permission database.

- [Tool catalog and permission contracts](TOOLS.md)
- [Roadmap, evidence and release gates](ROADMAP.md)
- [Canary deployment: Docker base and MCP auth checklist](DEPLOY-CHECKLIST.md)

## Build and run

```sh
go mod download
go test -race ./...
go build -trimpath .
```

Set `KOMODO_ADDRESS` to the Core base URL, preferably HTTPS with a trusted CA. Do not set the address to a user-supplied value.

| Mode | Configuration |
|---|---|
| stdio (default) | `KOMODO_API_KEY` and `KOMODO_API_SECRET` in the process environment |
| Streamable HTTP | Set `KOMODO_LISTEN=127.0.0.1:8080`; send `X-Api-Key` and `X-Api-Secret` on every `/mcp` request. No shared fallback. |
| Registry evidence opt-in | Set `KOMODO_REGISTRY_HOSTS=docker.io,ghcr.io` to expose `image_registry_check`. Only set trusted registry hosts you want queried. |
| Write opt-in | Set `KOMODO_ENABLE_WRITES=true` to expose the single-target write tools. Core still checks each operation. |

HTTP is stateless, rejects browser Origin headers (use a server-side MCP client), and `GET /healthz` checks process liveness only. At the TLS reverse proxy, restrict access, strip any untrusted injected credentials, and never log credential headers. Use a read-only identity for normal audit. The container runs as UID 65532; if running inside Docker, set `KOMODO_LISTEN=0.0.0.0:8080` and bind the host port to loopback or a restricted network.

## Daily audit

1. Call `inventory` with `limit: 50`; follow `possibly_more`. It returns independent server, stack and deployment results from Core, including cached stack service update hints.
2. For standalone image summaries use `image_inventory` with `kind: deployment`; request Inspect separately for runtime ID or OCI labels. Use `container_inventory` for paged native runtime rows. Join to inventory on stack ID and service name; down or unassigned stacks may have no runtime rows. Use `stack_services` for targeted parity or troubleshooting.
3. Use `workload_logs` only for exact targets that need diagnosis. Use `container_inspect` for optional OCI metadata. A denied enrichment is not an inventory failure.

The same page size must be used on subsequent pages. An empty page describes the caller's visible results only. Core offset pagination is not a snapshot; reconcile duplicate/missing rows if workloads change during a scan. An update flag is a Core cache hint: false does **not** certify that a registry lookup succeeded or that a running digest matches the registry. No image pulls occur on read tools. An OCI version label is not an application version probe. Logs are untrusted; redaction is best effort, not a guarantee.

## Registry evidence

`image_registry_check` takes an exact stack and service plus explicit `os`, `architecture` and optional `variant`. It first reads the service with the caller's Core key. It then uses anonymous HTTPS to allowlisted registries only, with no Core headers, redirects, saved registry login or image pulls. It separates the tag's digest, requested platform manifest and Core-recorded digest. Private access denial, rate limit, ambiguous platforms and unlike digest types return unknown. A changed index is not itself a changed platform image.

## Live smoke test and rollout

Run the opt-in test on a trusted machine that reaches Core. Inject a narrow read key and secret through your secret manager, not command arguments, chat or shell history:

```sh
# Set KOMODO_TEST_ADDRESS (https://...), KOMODO_TEST_KEY, KOMODO_TEST_SECRET.
KOMODO_TEST_PARITY=all go test -run '^TestLiveReadOnlyCore$' -v -count=1 .
```

It performs authenticated read-only MCP tools, detects duplicate runtime join keys and reports counts, elapsed time, bytes and both MCP and Core calls. Set parity to `sample` for up to four stacks, or omit it for a bulk-only check. `all` also compares service identities with the single-stack Core reads on the current fleet. It does not create resources or alter the running adapter.

Use the [canary checklist](DEPLOY-CHECKLIST.md) on a separate endpoint with writes off. Compare the same identity and workloads in the existing adapter and Core UI. Use disposable resources for Execute and Write tests. Keep the current adapter configured until the live acceptance matrix passes. Roll back by restoring the prior client endpoint; no Core data migration is required.

Upstream reference: [Core 2.3.4 reads](https://github.com/moghtech/komodo/tree/v2.3.4/client/core/rs/src/api/read) and [permissioning](https://komo.do/docs/configuration/permissioning).
