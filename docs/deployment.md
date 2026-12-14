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

## Release recovery and provenance

CI uses an immutable commit-specific candidate and a version tag. A retry selects an existing candidate or version digest, rechecks the runtime labels and runs the existing vulnerability scan before publication. It never rebuilds over a known candidate. A conflicting source tag, candidate, version digest or release record stops publication. Only an explicit authenticated registry MANIFEST_UNKNOWN is treated as a missing manifest; network, authentication and other errors fail closed. The release record and version image are verified before updating latest. Retry the same commit after a partial publication; never move immutable tags to repair conflicts. A new release commit requires a new VERSION. Main CI publications are serialized across candidate preparation, native verification and finalization; registry tags are not globally atomic against unrelated external writers, so restrict package write access. A stale main run fails rather than promoting an obsolete candidate.

CI action references are pinned to commit SHAs verified against upstream major tags. Trivy is pinned to the upstream 0.69.3 GHCR index digest. Security database updates remain dynamic. Base image indexes are pinned, but apk upgrade intentionally fetches current security fixes within the stable branch; therefore independent rebuilds can differ. Retaining and revalidating the original digest is intentional rather than claiming bit-for-bit reproducibility.

Buildx embedded provenance is currently disabled to keep the existing two-platform index contract. GitHub artifact attestations could bind the initial build workflow identity to the immutable index digest without rewriting it. Do not generate a new build-provenance claim for a reused digest on a retry: the retry did not build it. A future attestation gate must create provenance for the initial build and verify/recover it before publication, and address interruption between candidate push and attestation. Current CI verifies image labels, exact platform descriptors, native AMD64 and ARM64 runtime and vulnerability scans; labels are not signed provenance.

## Native platform release gates

Both Linux architectures run the local Go/race, container runtime and vulnerability checks on native GitHub-hosted runners (ubuntu-24.04 and ubuntu-24.04-arm). Main publication first prepares or recovers one immutable index digest. Two read-only registry verification jobs resolve distinct child manifest digests from that same index, reject missing/duplicate/unexpected platforms, confirm native runner and Docker architecture, pull and run the exact child, verify OCI identity and non-root execution, and require healthz 204 and unauthenticated MCP 401. Each child is saved and scanned with the pinned Trivy image; per-platform CycloneDX SBOM and digest evidence are attached to the workflow. Finalization depends on successful completion of both verification jobs. A failed platform cannot promote latest. Reruns use the same candidate digest and retained successful job outputs; a full rerun revalidates both platforms. These are adapter runtime and supply-chain checks, not workload application readiness or live Core authorization acceptance.
