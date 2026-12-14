# Configuration

| Variable | Default | Description |
|---|---|---|
| KOMODO_ADDRESS | Required | Trusted Core HTTP(S) URL; HTTPS recommended |
| KOMODO_LISTEN | Empty | Empty selects stdio; otherwise HTTP bind address |
| KOMODO_ENABLE_WRITES | false | Expose mutation tools only when exactly true |
| KOMODO_API_KEY / KOMODO_API_SECRET | Required in stdio | Single process Core identity; ignored for HTTP authentication |
| KOMODO_REGISTRY_CONFIG | Empty | Registry policy YAML path; absent disables checks |
| KOMODO_IMAGE | latest image | Compose image override; use a verified digest |
| KOMODO_PORT | 18080 | Compose loopback host port |
| SSL_CERT_FILE / SSL_CERT_DIR | System trust | Optional CA trust configuration for Go TLS |

HTTP uses per-request Core headers, no shared credential fallback. Stdio uses process credentials. The sample Compose mounts registry YAML read-only and explicitly disables writes. To enable writes, edit the Compose setting intentionally; Core still controls execution permission.

## Private registries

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


### Registry request budgets

Registry probes share two process-wide slots, independent of the four Core RPC slots. Batches allow up to 16 targets and have a 40-second deadline; individual registry probes have a 16-second budget and HTTP requests an 8-second timeout. A queued target without sufficient time returns unknown evidence instead of starting work. The batch complete flag indicates whether target calls returned without errors; a returned unknown registry status is not proof of freshness.

HTTP 429 is never automatically retried. The directly contacted registry, token host or config-blob CDN host receives a host-wide cooldown (default 30 seconds, bounded to 1–900 seconds). HTTPS default-port and case aliases share a cooldown. This conservatively suppresses all repositories/callers on that host, even if the quota was narrower. Requests already in flight can still finish; a CDN cooldown does not suppress unrelated registry origins or prevent an origin lookup for a later blob. The table retains at most 128 active hosts; additional hosts are not retained until capacity is available. Anonymous digest-addressed manifest and version caches retain at most 32 and 256 entries respectively for 10 minutes; mutable tags, authenticated metadata and errors are not cached. Entry counts and response-size limits bound retained metadata, not exact process RSS. Every target independently reauthorizes through Core before using registry evidence.
