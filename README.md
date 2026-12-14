# Komodo MCP

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[![CI](https://github.com/ledthang/komodo-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/ledthang/komodo-mcp/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/ledthang/komodo-mcp)](https://github.com/ledthang/komodo-mcp/releases)
[Container images](https://github.com/ledthang/komodo-mcp/pkgs/container/komodo-mcp)

Self-hosted Model Context Protocol server for [Komodo](https://komo.do/). Manage and inspect caller-visible infrastructure using scoped Core API identities.

## Features

- Bulk inventory, fleet health, image evidence, logs and runtime inspection.
- Public and private OCI registry metadata checks, without pulling image layers.
- Optional single-target maintenance operations with Core-enforced permissions.
- Stateless Streamable HTTP or stdio; read-only by default.
- Multi-platform Linux images (AMD64 and ARM64).

## Quick start

Download [compose.prebuilt.yml](compose.prebuilt.yml), [.env.example](.env.example) and [registries.example.yaml](registries.example.yaml) into one directory, then:

```sh
cp .env.example .env
# Set KOMODO_ADDRESS in .env to your trusted Core URL.
docker compose --env-file .env -f compose.prebuilt.yml up -d --pull always
curl -fsS http://127.0.0.1:18080/healthz
```

Connect a server-side MCP client to `http://127.0.0.1:18080/mcp` using Streamable HTTP. Supply the caller's Core credentials on **every request** using `X-Api-Key` and `X-Api-Secret`. Keep them in the client secret store. Call `inventory` with `{"limit":5}` to confirm scoped access.

The example uses a non-root, read-only container bound to loopback. Registry checks and mutations are disabled by default. Use TLS for remote clients; never expose the credential-bearing HTTP endpoint publicly.

## Documentation

| Guide | Contents |
|---|---|
| [Configuration](docs/configuration.md) | Environment, registry YAML, transport modes |
| [Deployment](docs/deployment.md) | Production setup, verification, upgrade and rollback |
| [Tool reference](docs/tools.md) | Permissions, operations, limits and result semantics |
| [Security](docs/security.md) | Trust boundaries and credential handling |
| [Troubleshooting](docs/troubleshooting.md) | Common errors and safe diagnostics |
| [Core API mapping](docs/core-api.md) | RPCs, permissions and fan-out |
| [Verification checklist](docs/verification.md) | Canary, scoped identities and rollout evidence |
| [Roadmap](ROADMAP.md) | Implemented capabilities and issue tracking |
| [Contributing](CONTRIBUTING.md) | Build, tests and architecture |
| [Changelog](CHANGELOG.md) | Release changes |

Core remains the authorization authority. Docker health is not application readiness, and unknown registry evidence is not proof that an image is current. Compatibility is exercised against Core 2.3.4 contracts; other versions require verification.

For support, open a [sanitized issue](https://github.com/ledthang/komodo-mcp/issues). Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE).
