# oper8 agent

[![CI](https://github.com/oper8-live/oper8-agent/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/oper8-live/oper8-agent/actions/workflows/ci.yml)
[![Release](https://github.com/oper8-live/oper8-agent/actions/workflows/release.yml/badge.svg)](https://github.com/oper8-live/oper8-agent/releases)
[![Kubernetes 1.26+](https://img.shields.io/badge/kubernetes-1.26%2B-326ce5?logo=kubernetes&logoColor=white)](https://oper8.live/docs#prereqs)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Docs](https://img.shields.io/badge/docs-oper8.live-0a7d5a)](https://oper8.live/docs)

The agent connects a Kubernetes cluster to [oper8](https://oper8.live). It runs as one pod, connects outbound only, and is read-only until you allow more.

**[Read the setup guide →](https://oper8.live/docs)**

- **Streams cluster state** as allowlisted summaries over mutual TLS. Secret and ConfigMap values never leave the cluster.
- **Runs signed actions**, if you turn them on. Each command needs a valid Ed25519 signature, expires after 60 seconds, can't be replayed, and must pass the agent's local policy.
- **Reads pod logs on demand**, if you turn them on, and redacts them before they leave the cluster.

## Install

In the [console](https://console.oper8.live), choose **Connect a cluster** and run the Helm command it shows. Then check the agent:

```bash
kubectl -n oper8 rollout status deploy/oper8
```

The setup guide covers the rest: [requirements](https://oper8.live/docs#prereqs), [production config](https://oper8.live/docs#production), [logs and actions](https://oper8.live/docs#capabilities), [upgrades and uninstall](https://oper8.live/docs#day2), and [troubleshooting](https://oper8.live/docs#troubleshoot). To install without Helm, use the [plain manifests](deploy/manifests/README.md).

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
