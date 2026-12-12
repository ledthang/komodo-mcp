# Contributing

Use Go 1.26.12 to match CI. Run `sh scripts/install-hooks.sh` once in a clone. Use `make check` before submitting changes.

## Architecture

- cmd/komodo-mcp: executable entry point.
- internal/config: validated startup settings.
- internal/core: bounded Core RPC transport.
- internal/server: MCP transport, authorization boundary and tool handlers.
- internal/registry: OCI metadata, network policy, auth and cache.

Keep public tool schemas stable, delegate authorization to Core, and use synthetic fixtures. Never expose private infrastructure data. CI runs format checks, dependency consistency, vet, race tests, build, vulnerability and image scans. Main-branch formatter repairs formatting-only API commits; PRs are not auto-edited.

Optional live read-only test: inject KOMODO_TEST_ADDRESS, KOMODO_TEST_KEY and KOMODO_TEST_SECRET securely, then run `KOMODO_TEST_PARITY=all go test -run '^TestLiveReadOnlyCore$' -v -count=1 ./internal/server`. Do not publish site-specific output.

Track future work in GitHub Issues.
