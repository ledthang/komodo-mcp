# Troubleshooting

| Symptom | Check |
|---|---|
| HTTP 401 | Both Core headers supplied exactly once, including initialization |
| HTTP 403 | Browser Origin rejected or Core permission denied; inspect the sanitized error |
| Healthy but Core calls fail | Trusted Core URL, CA chain, connectivity and scoped credentials |
| Registry tools absent | YAML configured with at least one allowed host or allow_public |
| Registry unknown | Exact service, platform, allowlist, PAT, TLS and digest evidence |
| Registry rate limited | Honor cooldown; do not retry aggressively |
| Partial batch | Inspect each result; reduce target count or page size |
| Deployment submitted | Check update_status, then container health and application readiness |

Invalid registry configuration fails startup. Missing secrets permit anonymous-only access; a private package can remain inaccessible. Restart after changing YAML or PAT. Unknown evidence is not a negative update result. Use synthetic examples for public support requests.
