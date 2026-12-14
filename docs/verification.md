# Canary deploy checklist

Keep the current Komodo MCP running. Use a new local port, route and client entry. Do not test Execute or Write against production resources.

## Image and runtime

To deploy the published image instead of building locally, copy [`.env.example`](../.env.example) to `.env`, edit `KOMODO_ADDRESS`, and use [`compose.prebuilt.yml`](../compose.prebuilt.yml) with `KOMODO_PORT=18081 docker compose -p komodo-mcp-canary --env-file .env -f compose.prebuilt.yml up -d --pull always`. For acceptance testing, set `KOMODO_IMAGE` to the verified image digest. Run the remaining HTTP, runtime, and auth checks on that image.

For a local source build instead of the published image:

- [ ] Build the exact commit with `docker compose -f compose.canary.yml build --pull`. The Dockerfile pins the multi-arch OCI indexes for the official Go (builder) and Alpine (runtime) images. Both indexes must contain the target architecture; explicitly verify the target build/run if it is not the CI runner architecture.
- [ ] Confirm `docker image inspect --format '{{.Os}}/{{.Architecture}} {{.Config.User}}' komodo-mcp:canary` shows the expected platform and `65532:65532`. Record the Git commit, image ID, both base digests and target architecture. Refresh pins through a vetted commit and rebuild instead of relying on a moving tag.
For either deployment path:

- [ ] Start read-only. Keep capabilities dropped and do not mount Docker socket, host directories or Core credentials. The final Alpine stage refreshes security patches with apk upgrade, then copies the binary and CA bundle from the pinned builder. Independent rebuilds can differ; verify the released digest rather than claiming byte-for-byte reproducibility. Verify the image config and build args do not contain secrets.
- [ ] Confirm `/healthz` returns HTTP 204 and Compose shows healthy. This is process liveness only. Run the authenticated check below to prove Core connectivity. For a private CA, mount a **combined** trusted CA bundle read-only, set `SSL_CERT_FILE`, and verify both HTTPS hops. Do not use insecure TLS.
- [ ] If using a reverse proxy on the host, keep the canary published on loopback. If the proxy is a separate container, use a restricted shared network instead of publishing publicly or routing to the proxy container's own loopback. Verify only the intended clients can reach the canary. For an upstream connected over loopback, set its upstream Host to the loopback address (for example, Nginx `proxy_set_header Host 127.0.0.1:18081;`); the MCP SDK rejects a non-loopback Host on a loopback socket. Keep that protection enabled.
- [ ] Run your base/image vulnerability scan. Verify container restart, steady memory, and rollback by switching the test client back to the old endpoint. Do not attach a production client yet.

```sh
export KOMODO_ADDRESS=https://core.example.com
export KOMODO_CANARY_PORT=18081
docker compose -p komodo-mcp-canary -f compose.canary.yml up -d --build
docker compose -p komodo-mcp-canary -f compose.canary.yml ps
curl -fsS -o /dev/null http://127.0.0.1:18081/healthz
```

## Auth headers on the MCP request

Every request to `/mcp`, including initialize, notifications and subsequent tool calls, carries one of each:

```text
X-Api-Key: <caller Core API key>
X-Api-Secret: <caller Core API secret>
```

Header names are case-insensitive; keep values unchanged. HTTP mode does not read a key from the container environment, query string, cookies, session ID or `Authorization`. Let the client or relay obtain secrets from its secret store. Do not set an upstream default key in the reverse proxy or MCP relay. Every identity keeps its own header pair, even when using a shared connection/endpoint. Never include either header in access logs, traces or curl verbose output. Disable shared caching and preserve `Cache-Control: no-store`; allow the client to receive JSON or SSE.

- [ ] Direct loopback: missing key or secret (or both) → HTTP 401; unexpected browser Origin → 403. Duplicate/combined credentials are rejected. An authenticated read returns Core version; a wrong, revoked or expired secret cannot read Core. The adapter's handshake checks header presence, not whether Core will authorize a tool call.
- [ ] Repeat via the **actual** HTTPS route used by the real MCP client, including any relay. Verify the precise per-request forwarding above, no redirect, proxy TLS is trusted and no header/profile fallback on reconnect. Proxy/relay: test two keys consecutively **A → B → A**.
- [ ] Use A/B keys with distinct grants, not two keys from the same account. Confirm an A-only/B-only stack appears only to that identity, and that denied Logs/Inspect do not block basic inventory. Revoke a disposable key and verify the next request no longer reads Core.
- [ ] Write tools are absent from normal canary discovery. If testing them, use a separate write-enabled instance and disposable resources. Verify a Read key cannot write, a scoped Execute/Write key cannot reach an ungranted resource, and `update_status` verifies completion after submission. Check Core before retrying a timeout.
- [ ] If a route supports both JSON and SSE, verify responses complete through the proxy without buffering-induced timeouts. Do not cache any authenticated response.

Run the read-only probe on both routes. Inject secrets via environment from a secret store first. `KOMODO_TEST_KEY` and `KOMODO_TEST_SECRET` are identity A. Add `KOMODO_TEST_KEY_B` and `KOMODO_TEST_SECRET_B` for B. To assert real scope differences, set `KOMODO_TEST_A_VISIBLE_STACK`, `KOMODO_TEST_A_HIDDEN_STACK`, `KOMODO_TEST_B_VISIBLE_STACK`, and `KOMODO_TEST_B_HIDDEN_STACK`. The probe does not print credentials or stack names.

```sh
KOMODO_TEST_MCP_URL=http://127.0.0.1:18081/mcp python3 scripts/smoke-http.py
KOMODO_TEST_MCP_URL=https://your-canary.example/mcp python3 scripts/smoke-http.py
```

## Evidence for sign-off

- [ ] Run the read-only benchmark with `KOMODO_TEST_PARITY=all` per [Contributing](../CONTRIBUTING.md); compare to the old adapter with the same grants and a steady fleet. Capture visible stacks/deployments, coverage, call counts, bytes, latency, errors and unknowns. Do not compare permissions from different users.
- [ ] If enabling registry checks via `KOMODO_REGISTRY_CONFIG`, test a multi-arch public tag and denied private registry with disposable identities. Exercise rate limits, cancellation and cache bounds using the [synthetic fixtures](../CONTRIBUTING.md#registry-stress-checks), not by generating live registry load. Confirm update status stays unknown when evidence is unavailable, no image layers are fetched, and no Core credential is forwarded.
- [ ] Save evidence privately and reference the commit. Remove real routes, hostnames, resource names, logs and credentials from any public report. Keep the existing adapter until live checks and rollout approval are complete.

## Maintenance acceptance

Before selecting a service, confirm the stack is running and Compose mode. Selective writes require `GetStack` Read access in addition to Execute; unknown mode and Swarm are rejected. Compare approved digest to the actual running image after deployment. For strict pre-deploy integrity, pin the approved digest in the deployment source of truth; a mutable tag cannot provide that guarantee. Verify Docker health when configured and application-specific readiness independently. Never retry an unconfirmed mutation blindly.

Live A/B scoped-key checks are a deployment acceptance gate; mark them not run if unavailable, never passed on the basis of synthetic CI. Automated permission regression tests remain mandatory. Native architecture CI, registry benchmark artifacts and release verification are separate from site-specific acceptance.

- [ ] For optional private registry authentication, use read-only registry identities configured through server-side YAML and environment. Confirm correct credentials succeed, wrong or absent credentials fall back to anonymous and fail for private content, invalid YAML is rejected, and credentials never leave the explicitly trusted host. Do not expose credentials in tool arguments, traces, or response bodies.
