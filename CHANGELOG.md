# Changelog

## 0.6.6

- Reconcile production tool contracts, registry evidence and verification guidance; correct legacy documentation links. No tool behavior changes.

## 0.6.5

- Apply registry host cooldown to config-blob CDN redirects and normalize HTTPS default-port/case aliases.
- Avoid starting registry probes after cancellation; add concurrent 16-target stress, cache, authorization and reproducible benchmark coverage.

## 0.6.4

- Run CI natively on AMD64 and ARM64; require both published child manifests to pass runtime, identity and vulnerability gates before release promotion.
- Retain per-platform SBOM and immutable digest evidence, with workflow-level publication serialization.

## 0.6.3

- Reuse existing commit/version image digests on release retry; reject conflicting immutable artifacts and publish the release before promoting latest.
- Pin CI actions and the vulnerability scanner by verified digest; add synthetic release recovery tests.

## 0.6.2

- Preserve diagnostic context in bounded workload logs using conservative value masking and ANSI color removal.
- Add per-stream redaction and truncation coverage metadata; retain fail-closed behavior for ambiguous input.

## 0.6.1

- Separate Core RPC transport and startup configuration from MCP handlers.
- Production-first documentation and contributor commands.
- Preserve tool schemas, registry configuration and deployment compatibility.

## 0.6.0

- Separate executable, server and registry engine packages.
- Preserve runtime and registry contracts.

## 0.5.1

- Registry YAML is the sole host and credential policy; optional operator PAT references and anonymous fallback.

See [releases](https://github.com/ledthang/komodo-mcp/releases) for immutable image evidence and earlier versions.
