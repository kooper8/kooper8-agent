# Agent configuration

The agent reads all of its settings from the environment ([`internal/config/config.go`](../internal/config/config.go)). It refuses to start when a value is invalid. If you install with Helm, set the chart values instead: they are documented in [`values.yaml`](../deploy/helm/kooper8-agent/values.yaml) and the [deployment runbook](deploy-runbook.md#5-helm-values-reference). The **Chart value** column is the Helm value that sets it; the chart always sets the file paths and the variables marked *(chart sets)* itself.

## Identity and connection

| Variable | Default | Chart value | Purpose |
|---|---|---|---|
| `CLUSTER_ID` | **required** | `clusterId` | The cluster's identity. DNS-1123 label (lowercase letters, digits, `-`, at most 63 chars). Must match the cluster the join token was created for and the CN of the agent's certificate |
| `BACKEND_URL` | **required** | `backend.url` | Agent gateway websocket, e.g. `wss://gateway.example.com/agent`. Must start with `wss://` |
| `BACKEND_CA_FILE` | `/etc/agent/tls/backend-ca.crt` | `backend.caBundle` (mounted at `/etc/agent/trust/backend-ca.crt`) | PEM CA the agent pins for the gateway and enrollment endpoints. System roots are not trusted |
| `COMMAND_PUBKEY_FILE` | `/etc/agent/signing/command-pub.pem` | `commandSigning.publicKeys` (mounted at `/etc/agent/trust/command-pub.pem`) | PEM Ed25519 public key(s) commands must be signed with. Several keys are allowed, for rotation. Their key IDs are reported in the hello, so the control plane can tell when every cluster trusts a new key |
| `HTTPS_PROXY` / `NO_PROXY` | unset | `proxy.httpsProxy` / `proxy.noProxy` | Corporate egress proxy (HTTP CONNECT), used for the gateway and enrollment. A TLS-intercepting proxy breaks mutual TLS |
| `KUBECONFIG` | standard kubeconfig loading | — | Out of cluster only. In a pod the agent uses its ServiceAccount; outside one it falls back to `KUBECONFIG` (or `~/.kube/config`) and the current context |

## Enrollment and credentials

| Variable | Default | Chart value | Purpose |
|---|---|---|---|
| `ENROLL_URL` | unset | `backend.enrollUrl` | Enrollment endpoint, e.g. `https://enroll.example.com`. Must start with `https://`. When set, the agent creates its own key and obtains and renews its certificate. When unset, it uses `TLS_CERT_FILE`/`TLS_KEY_FILE` as they are |
| `JOIN_TOKEN` | unset | `joinToken` | One-time join token. Needed only until the first certificate is stored |
| `JOIN_TOKEN_FILE` | unset | *(chart sets)* `/etc/agent/join/token`, from `joinToken` or `existingJoinTokenSecret` | Reads the token from a file instead, so it never shows in `kubectl describe`. Takes precedence over `JOIN_TOKEN`; a missing file is ignored |
| `CRED_SECRET_NAME` | unset | *(chart sets)* | Store credentials in this Secret (in-cluster). Needs `POD_NAMESPACE`. With `ENROLL_URL`, set exactly one of `CRED_SECRET_NAME` and `CRED_DIR` |
| `POD_NAMESPACE` | unset | *(chart sets, from the downward API)* | Namespace of that Secret |
| `CRED_DIR` | unset | — | Store credentials as `tls.crt`/`tls.key` in this directory instead (local development) |
| `TLS_CERT_FILE` | `/etc/agent/tls/tls.crt` | — | Client certificate, when not enrolling (`ENROLL_URL` unset) |
| `TLS_KEY_FILE` | `/etc/agent/tls/tls.key` | — | Its private key |

## Writes (signed actions)

| Variable | Default | Chart value | Purpose |
|---|---|---|---|
| `ENABLE_WRITE` | `false` | `write.mode` ≠ `none` | Master switch for mutating actions |
| `IMPERSONATE_ACTORS` | `false` | `write.mode=impersonate` | Run actions as the requesting human via Kubernetes impersonation |
| `WRITE_NAMESPACES` | all namespaces | `write.namespaces` | Comma-separated namespaces writes are allowed in. Setting it disables node actions |
| `MAX_REPLICAS` | `50` | `write.maxReplicas` | Upper bound for `scale_deployment` and `scale_statefulset` (non-negative integer) |
| `ENABLE_APPLY` | `false` | `write.apply` | Also allow `apply_manifest` for a fixed set of namespaced kinds. Needs `ENABLE_WRITE` |
| `ENABLE_DEBUG` | `false` | `write.debug.enabled` (with `write.mode=direct`) | Just-in-time debug sessions (`debug_pod`). Needs `ENABLE_WRITE` and `IMPERSONATE_ACTORS=false` |
| `DEBUG_IMAGES` | `busybox:1.37` | `write.debug.images` | Comma-separated images a debug container may run |
| `DEBUG_MAX_MINUTES` | `60` | `write.debug.maxMinutes` | Longest debug session, 1 to 60 |
| `DEBUG_NAMESPACES` | `WRITE_NAMESPACES` | `write.debug.namespaces` | Comma-separated namespaces debug sessions may run in (empty: all) |
| `ENABLE_HELM` | `false` | `helm.enabled` (with `write.mode=impersonate`) | Chart installs (`helm_install`, `helm_uninstall`) as the person. Needs `ENABLE_WRITE` and `IMPERSONATE_ACTORS` |
| `HELM_NAMESPACES` | `WRITE_NAMESPACES` | `helm.namespaces` | Namespaces charts may be installed into (`*`: any). Required with `ENABLE_HELM` |
| `HELM_ALLOW_CLUSTER_SCOPED` | `false` | `helm.allowClusterScoped` | Let charts create cluster-scoped objects and CRDs |
| `HELM_CHART_HOSTS` | any public host | `helm.chartHosts` | Comma-separated hosts charts may be fetched from (a private address must be listed) |
| `HELM_MAX_CHART_MIB` | `10` | `helm.maxChartMiB` | Largest chart archive (1-100) |
| `HELM_CREDENTIALS_FILE`, `HELM_REGISTRY_CONFIG` | unset | `helm.credentialsSecret` | Logins for private repositories and registries, from a mounted Secret |

## Logs

| Variable | Default | Chart value | Purpose |
|---|---|---|---|
| `ENABLE_LOGS` | `false` | `logs.enabled` | The read-logs tier: on-demand, redacted pod logs |
| `LOG_NAMESPACES` | all namespaces | `logs.namespaces` | Comma-separated namespaces logs may be read in |
| `LOG_REDACT_PATTERNS` | unset | `logs.redactPatterns` | Extra RE2 patterns to redact, **one per line**, on top of the built-in ones |

Logs are off by default. To turn them on for an installed agent:

```bash
helm upgrade kooper8 oci://ghcr.io/kooper8/charts/kooper8-agent --version X.Y.Z -n kooper8 \
  --reuse-values --set logs.enabled=true
```

The value is `logs.enabled`, plural. Helm accepts a misspelled key such as `log.enabled` without complaint and the chart ignores it, so the agent stays without logs. Check what the release actually has with `helm get values kooper8 -n kooper8`.

## Collection

| Variable | Default | Chart value | Purpose |
|---|---|---|---|
| `COLLECT_EXCLUDE` | unset | `collect.exclude` | Comma-separated kinds not to collect, e.g. `ReplicaSet,Job` |
| `COLLECT_CONFIGMAPS` | `false` | `collect.configMapMetadata` | ConfigMap names, labels, owners and data keys, never values |
| `COLLECT_SECRETS` | `false` | `collect.secretMetadata` | Secret names, labels, owners, type and data keys, never values |
| `COLLECT_HELM_RELEASES` | `false` | `collect.helmReleases` | Helm release Secrets as `HelmRevision`, metadata only |
| `HELM_HISTORY` | `false` | `collect.helmHistory` | On request (`helm_history`), decode a release's Secrets and send what changed between revisions: values as key paths only, ConfigMap/Secret data as keys only, the rest redacted |
| `COLLECT_RBAC` | `false` | `collect.rbac` | Roles, ClusterRoles and their bindings, for the RBAC analyzer |
| `COLLECT_EXTRA` | unset | `collect.extraResources` | Comma-separated custom resources as `group/resource`, metadata only (at most 32) |
| `METRICS_INTERVAL` | `30s` | `metricsInterval` | `metrics.k8s.io` poll interval, at least `5s` |

`collect.apiServerMetrics` and `collect.vulnerabilityReports` have no variable: they only add RBAC (API server `/metrics`, Trivy Operator's `VulnerabilityReports`) that the agent uses when asked.

## Process

| Variable | Default | Chart value | Purpose |
|---|---|---|---|
| `HEALTH_ADDR` | `:8081` | — | Listener for `/healthz` (alive) and `/readyz` (ready once the collector has started) |
| `METRICS_ADDR` | unset (off) | `metrics.enabled`, `metrics.port` | Listener for the agent's own Prometheus metrics, e.g. `:9090` |
| `AGENT_VERSION` | `dev` | *(chart sets)* `image.tag` or the chart's `appVersion` | Reported to the control plane and in the Kubernetes user agent |

## High availability

The chart sets all of these when `ha.enabled` is true.

| Variable | Default | Purpose |
|---|---|---|
| `LEADER_ELECT` | `false` | Elect a leader among replicas with a Lease. Needs the three variables below, `POD_NAMESPACE`, and `CRED_SECRET_NAME` when enrolling |
| `POD_NAME` | unset | This replica's identity (from the downward API) |
| `LEASE_NAME` | unset | The Lease replicas compete for |
| `COMMAND_JOURNAL` | unset | ConfigMap where the leader records accepted commands, so the next leader refuses replays |

## Logging

The agent logs JSON to stdout. The chart's `logLevel` value is not read by the agent yet.
