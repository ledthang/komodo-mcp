# Security model

Core authorizes every resource request. HTTP is stateless, rejects browser Origin headers and duplicate/missing credentials; responses must not be cached. Stdio uses one process identity. No administrative preflight or cross-key fallback. Mutation tools are disabled by default; enabling them does not elevate Core permissions.

Registry credentials belong to the operator and are shared only for caller-visible services. Explicit trusted hosts may resolve privately; wildcard access validates public DNS/IP destinations on HTTPS port 443 and bypasses environment proxies. Enforce network egress restrictions as defense in depth. Core credentials never reach registry endpoints. Authenticated metadata bypasses shared caches. Token realms for authenticated registries must be same-host; config blob redirects are bounded, public HTTPS only, credential-free and digest-verified.

Logs are untrusted and redaction is best effort. Never publish raw logs, credentials or private endpoints. Report vulnerabilities via [SECURITY.md](../SECURITY.md).
