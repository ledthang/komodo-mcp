# Changelog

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
