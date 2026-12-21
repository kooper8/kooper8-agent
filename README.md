# kooper8 agent

[![CI](https://github.com/kooper8/kooper8-agent/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/kooper8/kooper8-agent/actions/workflows/ci.yml)
[![Release](https://github.com/kooper8/kooper8-agent/actions/workflows/release.yml/badge.svg)](https://github.com/kooper8/kooper8-agent/releases)
[![Kubernetes 1.26+](https://img.shields.io/badge/kubernetes-1.26%2B-326ce5?logo=kubernetes&logoColor=white)](https://kooper8.dev/docs#prereqs)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Docs](https://img.shields.io/badge/docs-kooper8.dev-0a7d5a)](https://kooper8.dev/docs)

The agent connects a Kubernetes cluster to [kooper8](https://kooper8.dev). It runs as one pod, connects outbound only, and is read-only until you allow more.

**[Read the setup guide →](https://kooper8.dev/docs)**

- **Streams cluster state** as allowlisted summaries over mutual TLS. Secret and ConfigMap values never leave the cluster.
- **Runs signed actions**, if you turn them on. Each command needs a valid Ed25519 signature, expires after 60 seconds, can't be replayed, and must pass the agent's local policy.
- **Reads pod logs on demand**, if you turn them on, and redacts them before they leave the cluster.

## Install

In the [console](https://console.kooper8.dev), choose **Connect a cluster** and run the Helm command it shows. Then check the agent:

```bash
kubectl -n kooper8 rollout status deploy/kooper8
```

The setup guide covers the rest: [requirements](https://kooper8.dev/docs#prereqs), [production config](https://kooper8.dev/docs#production), [logs and actions](https://kooper8.dev/docs#capabilities), [upgrades and uninstall](https://kooper8.dev/docs#day2), and [troubleshooting](https://kooper8.dev/docs#troubleshoot). To install without Helm, use the [plain manifests](deploy/manifests/README.md).

## Verify a release

Images and charts are signed with cosign, and each GitHub release carries the image's SBOM. Releases made while this repository is public also carry SLSA provenance. See [how to verify them](docs/verify-release.md).

## Reference

| Document | What it covers |
|---|---|
| [Deployment runbook](docs/deploy-runbook.md) | Every Helm value, recipes and day-2 operations |
| [Configuration](docs/configuration.md) | Every environment variable and its Helm value |
| [RBAC](docs/rbac.md) | The exact permissions in each tier, and why |
| [Impersonation](docs/impersonation.md) | Running actions as the person who asked |
| [Threat model](docs/threat-model.md) | What the agent defends against, and what it does not |
| [Development](docs/development.md) | Code layout, tests and running your own build |

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE)
