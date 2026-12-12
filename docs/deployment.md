# Production deployment

Start with the [quick start](../README.md) and [configuration guide](configuration.md). Keep a trusted TLS route between remote clients and the adapter, restrict ingress and egress, retain hostname verification, and do not mount Docker sockets. Use dedicated scoped Core identities.

## Verify

1. Check container health and `GET /healthz` (204 means process liveness only).
2. Call `capabilities` and `inventory` through the real client route.
3. Confirm expected allowed and denied resource access with separate scoped identities. Do not infer global absence from permission-filtered lists.
4. If enabled, check an exact public/private registry service with explicit platform; compare digest evidence, not merely tag names.
5. Verify a deployed image config ID with `maintenance_verify`; perform workload-specific readiness checks independently.

## Upgrade

Record the running image digest and revision, read release notes and confirm CI. Set `KOMODO_IMAGE` in .env to the verified manifest digest from the release. Run:

```sh
docker compose --env-file .env -f compose.prebuilt.yml config --quiet
docker compose --env-file .env -f compose.prebuilt.yml pull
docker compose --env-file .env -f compose.prebuilt.yml up -d
```

Repeat verification. Never print rendered secret-bearing configuration. On failure, restore the previous digest and configuration, redeploy and verify. No application database migration is needed. Restart after registry secret rotation.

Selective stack actions may affect Compose dependencies; inspect deployment configuration before execution. Swarm selective actions are rejected. A submitted operation is not completion; query update status.

See [advanced verification](verification.md) for detailed checks.
