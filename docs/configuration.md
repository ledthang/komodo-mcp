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


