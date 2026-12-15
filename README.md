# oper8 agent

The agent runs inside a customer's Kubernetes cluster and **only connects outbound**. Nothing needs to reach the cluster.

What it does:

- **Watches the cluster** with client-go informers (namespaces, nodes, workloads, services, ingresses, storage, autoscalers, PDBs, network policies, and optional extras). It sends each object as a pruned, allowlisted summary, never Secret or ConfigMap data. See `internal/collector`.
- **Polls metrics** from `metrics.k8s.io` (needs metrics-server) every `METRICS_INTERVAL`.
- **Streams it all** over one outbound websocket (`wss://`, TLS 1.3, mutual TLS) to the control plane's agent gateway. It reconnects with jitter, buffers in a bounded outbox, and sends a full snapshot on every reconnect. See `internal/transport`.
- **Enrolls itself**: it generates its own key in the cluster, exchanges a one-time join token for a short-lived client certificate, stores it in a Secret, and renews it before expiry. See `internal/enroll`.
- **Runs signed commands**, if you turn writes on. Every command must carry an Ed25519 signature from the tenant's signing key, be fresh (60 s TTL), not be a replay, and pass local policy (allowlisted actions, namespaces, replica caps). Actions can run as the agent's ServiceAccount or as the requesting human through Kubernetes impersonation. See `internal/commands`.
- **Reads pod logs on demand** (optional tier): one container at a time, redacted in the agent before anything leaves the cluster.

Everything security-relevant defaults to the safe value: read-only, no impersonation, no logs, no Secret metadata, and `wss://` only.

Security: [SECURITY.md](SECURITY.md) (how to report a vulnerability), [docs/threat-model.md](docs/threat-model.md) (what the agent defends against, and what it does not), [docs/rbac.md](docs/rbac.md) (its exact RBAC in every tier, and why).

## Layout

| Path | What |
|---|---|
| `cmd/agent` | `main.go`: loads config, builds clients, starts the collector, enrollment, health server and transport |
| `internal/config` | Reads every setting from environment variables (the full list is [below](#environment-variables)) |
| `internal/collector` | Collection profiles, pruning and summaries |
| `internal/transport` | Outbound mTLS websocket client and outbox |
| `internal/enroll` | Join-token enrollment, renewal, Secret or directory credential store |
| `internal/commands` | Signature, freshness and replay checks, policy, allowlisted actions |
| `scripts/` | `release.sh` (publish the image and chart) and `helm-test.sh` (chart lint, renders and refusals) |
| `Dockerfile` | Distroless, static, non-root (uid 65532) image |

The wire protocol the agent speaks, and the log redactor, are in their own module, [oper8-protocol](https://github.com/oper8-live/oper8-protocol), which the control plane also uses.

Deployment files live in this module, under [`deploy/`](deploy):

- [`deploy/helm/oper8-agent`](deploy/helm/oper8-agent): the Helm chart (recommended install)
- [`deploy/manifests`](deploy/manifests): plain manifests generated from the chart (`scripts/manifests.sh`, checked in CI), read-only by default, write variants in `optional/`

## Run on a live cluster

You need `kubectl` and `helm` pointed at the cluster, and an oper8 account (its console gives you the install command).

### With the install command from the console (normal path)

1. In the web console, open **Connect a cluster** and choose a cluster ID. Or call the API yourself: `POST /join-tokens` with `{"clusterId":"prod-eu-1"}`; the response carries `install.command`.
2. Run the command it gives you. It looks like this:

   ```bash
   helm upgrade --install oper8 oci://ghcr.io/<owner>/charts/oper8-agent --version 0.3.0 \
     -n oper8 --create-namespace -f - <<'EOF'
   backend:
     caBundle: |
       -----BEGIN CERTIFICATE-----
       ...
     enrollUrl: https://enroll.example.com
     url: wss://gateway.example.com/agent
   clusterId: prod-eu-1
   commandSigning:
     publicKeys: |
       -----BEGIN PUBLIC KEY-----
       ...
   joinToken: op8t_...
   EOF
   ```

3. Check it:

   ```bash
   kubectl -n oper8 get pods
   kubectl -n oper8 logs deploy/oper8 | grep -E 'agent started|enroll'
   ```

   The cluster shows as connected in the console within a few seconds.

The join token is single-use. After the first start the agent's credentials live in a Secret, so later upgrades can leave `joinToken` empty.

The agent is read-only until you add capabilities, for example:

```bash
helm upgrade oper8 oci://ghcr.io/<owner>/charts/oper8-agent --version 0.3.0 -n oper8 --reuse-values \
  --set write.mode=impersonate \
  --set 'write.impersonate.groups={sre}' \
  --set logs.enabled=true
```

`write.mode` is `none` (default), `direct` (the agent's ServiceAccount gets patch/delete for the allowlisted actions) or `impersonate` (actions run as the requesting human; list the exact users and groups the agent may impersonate). The chart renders only the RBAC each setting needs. All chart values are documented in [`values.yaml`](deploy/helm/oper8-agent/values.yaml).

### From this repository's chart

Useful for a cluster you control, or a control plane without a published chart:

```bash
helm upgrade --install oper8 deploy/helm/oper8-agent -n oper8 --create-namespace \
  --set clusterId=prod-eu-1 \
  --set backend.url=wss://gateway.example.com/agent \
  --set backend.enrollUrl=https://enroll.example.com \
  --set-file backend.caBundle=ca.crt \
  --set-file commandSigning.publicKeys=command-pub.pem \
  --set joinToken=op8t_... \
  --set image.repository=registry.example.com/acme/oper8-agent --set image.digest=sha256:...
```

Get `command-pub.pem` from the control plane: `GET /signing-key?format=pem`.

### Without Helm

Without Helm, apply the plain manifests in `deploy/manifests/`, generated from the chart so they carry the same RBAC and hardening: `oper8-agent.yaml` is read-only; a file from `deploy/manifests/optional/` replaces it to allow writes. Replace their `CHANGE-ME` values and create the join token Secret first ([`deploy/manifests/README.md`](deploy/manifests/README.md)). The agent must still enroll with a join token: the gateway refuses certificates of clusters that never enrolled.

### Uninstall

```bash
helm uninstall oper8 -n oper8
kubectl delete namespace oper8      # also removes the agent's credentials Secret (oper8-credentials)
```

Revoke the cluster in the console too, so its certificate stops being accepted.

## Verify a release

Every release (tag `vX.Y.Z`) publishes the image for linux/amd64 and linux/arm64 and the chart as an OCI artifact, whose default image is that image pinned by digest. Both are signed with cosign, keyless: the signature names this repository's release workflow and the tag that ran it.

```bash
cosign verify ghcr.io/oper8-live/oper8-agent@sha256:<image digest> \
  --certificate-identity-regexp 'https://github.com/oper8-live/oper8-agent/.github/workflows/release.yml@refs/tags/v.+' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
cosign verify ghcr.io/oper8-live/charts/oper8-agent@sha256:<chart digest> \
  --certificate-identity-regexp 'https://github.com/oper8-live/oper8-agent/.github/workflows/release.yml@refs/tags/v.+' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

`helm show values oci://ghcr.io/oper8-live/charts/oper8-agent --version X.Y.Z` shows the image digest a chart pins. To read the code a release runs, check out its tag.

Each release image also carries an **SBOM** (SPDX, made by syft from the published image) and **SLSA build provenance** (which workflow, commit and runner built it), and the chart carries provenance too. The same release workflow attests them all to the registry. Verify them with the GitHub CLI:

```bash
# Provenance: built by this repository's release workflow, from a v* tag.
gh attestation verify oci://ghcr.io/oper8-live/oper8-agent@sha256:<image digest> \
  --repo oper8-live/oper8-agent --signer-workflow oper8-live/oper8-agent/.github/workflows/release.yml
gh attestation verify oci://ghcr.io/oper8-live/charts/oper8-agent@sha256:<chart digest> \
  --repo oper8-live/oper8-agent
# The SBOM, verified, then its packages.
gh attestation verify oci://ghcr.io/oper8-live/oper8-agent@sha256:<image digest> \
  --repo oper8-live/oper8-agent --predicate-type https://spdx.dev/Document/v2.3 --format json |
  jq -r '.[0].verificationResult.statement.predicate.packages[] | "\(.name) \(.versionInfo // "")"'
```

The SBOM is also attached to the release on GitHub, as `oper8-agent-X.Y.Z.spdx.json`.

## Develop

### Build and test

```bash
go vet ./... && go test ./...      # unit tests, including the command verifier and the collector's pruning
scripts/helm-test.sh               # chart lint, renders, and the refusals of unsafe values
docker build -t oper8-agent:dev .
```

CI (`.github/workflows/ci.yml`) runs the same, plus gofmt.

End-to-end tests (enrollment, every signed action, HA failover with a replay
attempt, impersonation, a 10-minute gateway outage, a 2,000-pod footprint)
run on kind from the control plane's CI, against this repository's chart and
image, on Kubernetes 1.26 to the latest. They need the control plane, so they
do not run here.

### Run your build against a control plane

The agent needs a control plane to talk to. Create a join token in the console (**Connect a cluster**): the install command it shows carries every value below in its Helm values (`backend.url`, `backend.enrollUrl`, `backend.caBundle`, `commandSigning.publicKeys`, `clusterId`, `joinToken`). Save the two PEM blocks to files.

**As a process on your machine**, the fastest loop. The agent uses your current `KUBECONFIG` context (any dev cluster: kind, minikube, Docker Desktop) and keeps its enrolled credentials in a directory instead of a Secret:

```bash
CLUSTER_ID=dev-laptop \
BACKEND_URL=wss://gateway.example.com/agent \
ENROLL_URL=https://enroll.example.com \
BACKEND_CA_FILE=ca.crt \
COMMAND_PUBKEY_FILE=command-pub.pem \
CRED_DIR=./creds \
JOIN_TOKEN=op8t_... \
go run ./cmd/agent
```

- On later runs, leave out `JOIN_TOKEN`: the credentials in `CRED_DIR` are reused and renewed. Delete that directory to enroll again with a new token.
- With `ENABLE_WRITE=true`, actions run with your kubeconfig user's permissions, not a ServiceAccount's.
- After a code change, Ctrl-C and run the same command.

**In a local cluster** (kind or minikube), closest to production: the real image, chart, RBAC and Secret store.

```bash
kind create cluster --name oper8-dev
docker build -t ghcr.io/oper8-live/oper8-agent:dev .
kind load docker-image ghcr.io/oper8-live/oper8-agent:dev --name oper8-dev
#   minikube: minikube image load ghcr.io/oper8-live/oper8-agent:dev

# the console's install command, with this repository's chart and your image:
helm upgrade --install oper8 deploy/helm/oper8-agent -n oper8 --create-namespace -f values-prod.yaml \
  --set image.tag=dev --set image.pullPolicy=Never
```

`values.yaml` is the values block from the install command. After a code change: rebuild, `kind load` (or `minikube image load`) again, then `kubectl -n oper8 rollout restart deploy/oper8`. The tag stays `dev`, so the cluster won't notice a rebuilt image until the pod restarts.

If the pod is stuck in `ImagePullBackOff` with `pull access denied` for `docker.io/...`, the image is in your Mac's Docker but not in the cluster. kind and minikube run their own container runtime and can't see your Docker's images, so the kubelet tried to pull from a registry instead. Load the image (`kind load docker-image …` or `minikube image load …`), check that it's there (`minikube image ls | grep oper8`), then `kubectl -n oper8 delete pod -l app.kubernetes.io/name=oper8-agent`. With minikube you can also build straight into the cluster's runtime: `eval $(minikube docker-env) && docker build -t ghcr.io/oper8-live/oper8-agent:dev .`. Use the same repository and tag in the build, the load and the Helm values: if `image.repository` is set to something else, the kubelet looks for an image that was never loaded.

To test `write.mode=impersonate` against a control plane in dev mode (no Clerk), allow the dev caller's Kubernetes name and give it RBAC. Dev mode has no verified email, so the user is `oper8:dev` (`oper8:dev:<name>` with `X-Dev-User: <name>`), with no groups:

```bash
helm upgrade oper8 deploy/helm/oper8-agent -n oper8 --reuse-values \
  --set write.mode=impersonate --set 'write.impersonate.users={oper8:dev}'
kubectl create clusterrolebinding oper8-dev-edit --clusterrole=edit --user=oper8:dev
```

Never bind RBAC to `oper8:` names on a real cluster. [`docs/deploy-runbook.md`](docs/deploy-runbook.md) (5.3, 6.3) covers impersonation with a real identity provider. [`docs/impersonation.md`](docs/impersonation.md) lists every operation that runs impersonated, the RBAC each needs, and the risks of wider grants.

oper8 team members can also run a control plane locally; see the oper8-controlplane repository.

## Environment variables

The agent reads all of its settings from the environment (`internal/config/config.go`). It refuses to start when a value is invalid. The **Chart value** column is the Helm value that sets it; the chart always sets the file paths and the variables marked *(chart sets)* itself.

### Identity and connection

| Variable | Default | Chart value | Purpose |
|---|---|---|---|
| `CLUSTER_ID` | **required** | `clusterId` | The cluster's identity. DNS-1123 label (lowercase letters, digits, `-`, at most 63 chars). Must match the cluster the join token was created for and the CN of the agent's certificate |
| `BACKEND_URL` | **required** | `backend.url` | Agent gateway websocket, e.g. `wss://gateway.example.com/agent`. Must start with `wss://` |
| `BACKEND_CA_FILE` | `/etc/agent/tls/backend-ca.crt` | `backend.caBundle` (mounted at `/etc/agent/trust/backend-ca.crt`) | PEM CA the agent pins for the gateway and enrollment endpoints. System roots are not trusted |
| `COMMAND_PUBKEY_FILE` | `/etc/agent/signing/command-pub.pem` | `commandSigning.publicKeys` (mounted at `/etc/agent/trust/command-pub.pem`) | PEM Ed25519 public key(s) commands must be signed with. Several keys are allowed, for rotation. Their key IDs are reported in the hello, so the control plane can tell when every cluster trusts a new key |
| `HTTPS_PROXY` / `NO_PROXY` | unset | `proxy.httpsProxy` / `proxy.noProxy` | Corporate egress proxy (HTTP CONNECT), used for the gateway and enrollment. A TLS-intercepting proxy breaks mutual TLS |
| `KUBECONFIG` | standard kubeconfig loading | — | Out of cluster only. In a pod the agent uses its ServiceAccount; outside one it falls back to `KUBECONFIG` (or `~/.kube/config`) and the current context |

### Enrollment and credentials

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

### Writes (signed actions)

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

### Logs

| Variable | Default | Chart value | Purpose |
|---|---|---|---|
| `ENABLE_LOGS` | `false` | `logs.enabled` | The read-logs tier: on-demand, redacted pod logs |
| `LOG_NAMESPACES` | all namespaces | `logs.namespaces` | Comma-separated namespaces logs may be read in |
| `LOG_REDACT_PATTERNS` | unset | `logs.redactPatterns` | Extra RE2 patterns to redact, **one per line**, on top of the built-in ones |

Logs are off by default. To turn them on for an installed agent:

```bash
helm upgrade oper8 deploy/helm/oper8-agent -n oper8 --reuse-values --set logs.enabled=true
```

The value is `logs.enabled`, plural. Helm accepts a misspelled key such as `log.enabled` without complaint and the chart ignores it, so the agent stays without logs. Check what the release actually has with `helm get values oper8 -n oper8`.

### Collection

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

### Process

| Variable | Default | Chart value | Purpose |
|---|---|---|---|
| `HEALTH_ADDR` | `:8081` | — | Listener for `/healthz` (alive) and `/readyz` (ready once the collector has started) |
| `AGENT_VERSION` | `dev` | *(chart sets)* `image.tag` or the chart's `appVersion` | Reported to the control plane and in the Kubernetes user agent |

The agent logs JSON to stdout. The chart's `logLevel` value is not read by the agent yet.

## License

Apache-2.0; see [LICENSE](LICENSE).
