# Deploying the kooper8 agent: customer runbook

This runbook is for the platform or SRE team that installs the kooper8 agent in their own Kubernetes cluster. It takes you from an empty cluster to a connected, hardened agent, explains every Helm value the chart accepts, and covers day-2 operations: upgrades, key rotation, re-enrollment and removal.

Applies to: chart `kooper8-agent`, Kubernetes 1.26 or later.

---

## Contents

1. [What you are installing](#1-what-you-are-installing)
2. [Prerequisites](#2-prerequisites)
3. [Decisions to make before you install](#3-decisions-to-make-before-you-install)
4. [Installation, step by step](#4-installation-step-by-step)
5. [Helm values reference (every value)](#5-helm-values-reference)
6. [Configuration recipes](#6-configuration-recipes)
7. [What each value grants in RBAC](#7-what-each-value-grants-in-rbac)
8. [Day-2 operations](#8-day-2-operations)
9. [Alerts: investigations from your monitoring](#9-alerts-investigations-from-your-monitoring)
10. [Troubleshooting](#10-troubleshooting)
11. [Appendix: objects the chart creates](#11-appendix-objects-the-chart-creates)

---

## 1. What you are installing

The agent is one pod (a single-replica Deployment) that runs in your cluster and **only connects outbound**. You open no inbound ports, load balancers or tunnels.

It does three things:

| Function | Default | What leaves your cluster |
|---|---|---|
| **Collects cluster state**: namespaces, nodes, workloads, services, ingresses, storage, autoscalers, PDBs, network policies, events, and metrics from metrics-server | On | Allowlisted summaries of each object. Never Secret or ConfigMap data |
| **Runs actions** (restart, scale, roll back, cordon/drain, apply a manifest, debug a pod) | **Off** | Only the result of each action |
| **Reads pod logs** on demand, one container at a time | **Off** | At most 256 KiB per read, redacted inside the cluster first |

The safeguards below hold whatever you configure:

- **Mutual TLS, pinned CA.** The agent trusts only the CA bundle you install it with, not the system roots. A TLS-intercepting proxy cannot read or alter the traffic.
- **Signed commands.** Every action must carry an Ed25519 signature from your tenant's signing key, be fresh (60-second validity), not be a replay, and pass the agent's local policy: an allowlist of actions, namespaces and replica caps.
- **Identity is created in the cluster.** The agent generates its private key itself and exchanges a one-time join token for a short-lived client certificate (24 hours by default). It renews the certificate automatically and stores it in a Secret in its own namespace. The private key never leaves the cluster.
- **Least privilege by construction.** The chart renders only the RBAC that your chosen values need. Section 7 lists exactly what each value grants.
- **A hardened pod.** It runs as non-root (UID 65532) with a read-only root filesystem, all capabilities dropped, the RuntimeDefault seccomp profile and no privilege escalation, so it satisfies the `restricted` Pod Security Standard.

---

## 2. Prerequisites

### Tools on your workstation

| Tool | Version | Why |
|---|---|---|
| `kubectl` | Matching your cluster | Verification and troubleshooting |
| `helm` | **3.8 or later** | Installing from an OCI registry (`oci://`) needs 3.8+ |
| `cosign` | Optional, 2.x | Verifying that the image and chart are genuine (step 4.2) |

### Cluster

| Requirement | Detail |
|---|---|
| Kubernetes version | **1.26 or later** (the chart enforces `kubeVersion: >=1.26.0-0`) |
| Install permissions | Enough to create **ClusterRoles and ClusterRoleBindings**: in practice cluster-admin, or a role that holds every permission the agent will be granted. Kubernetes stops you from granting permissions you do not hold yourself |
| Node architecture | `linux/amd64` or `linux/arm64` |
| Resources | Requests 50m CPU and 128 MiB memory; limit 512 MiB memory (adjustable) |
| metrics-server | **Recommended.** Without it, CPU and memory figures are missing and the agent logs `metrics.k8s.io unavailable (is metrics-server installed?)`. Everything else works |
| Trivy Operator | Optional. Needed only if you turn on `collect.vulnerabilityReports`. Installation and the known issues with Java images: [6.10](#610-vulnerability-scanning-with-trivy-operator) |
| A NetworkPolicy-capable CNI | Optional. The chart creates a NetworkPolicy by default; without a CNI that enforces it, the policy has no effect (the agent still works) |

### Network egress from the agent pod

| Destination | Port (typical) | Protocol | Purpose |
|---|---|---|---|
| Cluster DNS | 53 UDP/TCP | DNS | Name resolution |
| Kubernetes API server | 443 or 6443 | HTTPS | Watching resources and running actions |
| kooper8 agent gateway (`backend.url`) | 443 or 8443 | WSS with mutual TLS | The agent's stream |
| kooper8 enrollment endpoint (`backend.enrollUrl`) | 443 or 8444 | HTTPS | First enrollment and certificate renewal |

The exact hostnames and ports for your tenant are in the install command the console gives you. If your egress goes through an HTTP proxy, see [the proxy recipe](#64-behind-a-corporate-proxy). The proxy **must not decrypt TLS**: mutual TLS will fail through a TLS-inspecting proxy. Add the kooper8 hosts to its bypass list.

### From kooper8

- An kooper8 account that can add clusters (**Connect a cluster** in the console).
- From the console's install command: the backend URLs, the CA bundle, the command-signing public key, and a join token.

---

## 3. Decisions to make before you install

Settle these before you install. Each one maps to Helm values in section 5.

| # | Decision | Options | Recommendation |
|---|---|---|---|
| 1 | **Cluster ID** | A DNS-1123 label, e.g. `prod-eu-1` | Choose a stable, meaningful name. It is the cluster's permanent identity in kooper8 and in its certificate, and it cannot be changed later without re-enrolling |
| 2 | **Namespace and release name** | Any | Use the defaults from the install command (`kooper8` / `kooper8`). The release name prefixes every object the chart creates, and **changing it later means re-enrolling** |
| 3 | **Can kooper8 change anything?** | `write.mode`: `none` / `impersonate` / `direct` | Start with `none`. When you enable actions, prefer `impersonate`, so your own RBAC decides and your API audit log names the real person |
| 4 | **Where can it act?** | `write.namespaces`, `logs.namespaces` | Scope to application namespaces when you can. Note that scoping writes disables node actions (cordon, drain) |
| 5 | **Logs** | `logs.enabled` | Turn it on if you want investigations to read logs. Add redaction patterns for any secret formats specific to your organization |
| 6 | **Extra visibility** | `collect.*` | Turn on only what you will use. Several of these widen RBAC more than their names suggest (section 7) |
| 7 | **Image source** | Public registry or your mirror | Pin by digest in production |
| 8 | **Egress** | Direct, proxy, FQDN policy | Replace the default port-based NetworkPolicy with an FQDN policy if your CNI supports one |

---

## 4. Installation, step by step

### 4.1 Get the install command

1. In the kooper8 console, open **Connect a cluster**.
2. Enter the **cluster ID** you chose (decision 1).
3. Copy the command it shows. It looks like this:

   ```bash
   helm upgrade --install kooper8 oci://ghcr.io/kooper8/charts/kooper8-agent --version <version> \
     -n kooper8 --create-namespace -f - <<'EOF'
   backend:
     caBundle: |
       -----BEGIN CERTIFICATE-----
       ...
       -----END CERTIFICATE-----
     enrollUrl: https://enroll.<your-kooper8-host>
     url: wss://gateway.<your-kooper8-host>/agent
   clusterId: prod-eu-1
   commandSigning:
     publicKeys: |
       -----BEGIN PUBLIC KEY-----
       ...
       -----END PUBLIC KEY-----
   joinToken: op8t_...
   EOF
   ```

> **The join token is single-use and expires.** By default it is valid for **1 hour** (the longest allowed is 7 days). If it expires before the agent first starts, create a new one in the console. Treat it as a secret until it has been used.

Teams that automate can request the same thing from the API: `POST /join-tokens` with `{"clusterId":"prod-eu-1"}`. The response's `install.command` field holds the command. The signing key alone is available from `GET /signing-key?format=pem`.

### 4.2 (Recommended) Verify the image and chart

Releases are signed with cosign (keyless) by kooper8's release workflow. Confirm what you are about to run:

```bash
# Which image digest does this chart version pin?
helm show values oci://ghcr.io/kooper8/charts/kooper8-agent --version <version> | grep -A4 '^image:'

cosign verify ghcr.io/kooper8/kooper8-agent@sha256:<image digest> \
  --certificate-identity-regexp 'https://github.com/kooper8/kooper8-agent/.github/workflows/release.yml@refs/tags/v.+' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

cosign verify ghcr.io/kooper8/charts/kooper8-agent@sha256:<chart digest> \
  --certificate-identity-regexp 'https://github.com/kooper8/kooper8-agent/.github/workflows/release.yml@refs/tags/v.+' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

### 4.3 Turn the command into a values file

You can paste the command as it is. For production, save its values block to a file you keep under version control, **without the join token**, and add your own settings to it. A values file can be reviewed, compared and reapplied, which a string of `--set` flags cannot.

`kooper8-values.yaml`:

```yaml
clusterId: prod-eu-1

backend:
  url: wss://gateway.<your-kooper8-host>/agent
  enrollUrl: https://enroll.<your-kooper8-host>
  caBundle: |
    -----BEGIN CERTIFICATE-----
    ...
    -----END CERTIFICATE-----

commandSigning:
  publicKeys: |
    -----BEGIN PUBLIC KEY-----
    ...
    -----END PUBLIC KEY-----

image:
  digest: sha256:<image digest>   # pin in production

# Your choices from section 3 go here (start read-only):
write:
  mode: none
```

Keep the join token out of the file. Choose one of these ways to supply it:

**Option A: pass it on the command line once** (simplest):

```bash
--set joinToken=op8t_...
```

**Option B: create the Secret yourself** (keeps the token out of Helm's release history, and suits GitOps or secret managers):

```bash
kubectl create namespace kooper8
kubectl -n kooper8 create secret generic kooper8-join-token --from-literal=token=op8t_...
# then in values:  existingJoinTokenSecret: kooper8-join-token
```

### 4.4 Validate before you apply

The chart refuses unsafe or incomplete settings when it renders. Catch mistakes before anything reaches the cluster:

```bash
helm template kooper8 oci://ghcr.io/kooper8/charts/kooper8-agent --version <version> \
  -n kooper8 -f kooper8-values-prod.yaml --set joinToken=placeholder > /dev/null && echo OK
```

To review exactly which RBAC you are about to grant:

```bash
helm template kooper8 oci://ghcr.io/kooper8/charts/kooper8-agent --version <version> \
  -n kooper8 -f kooper8-values-prod.yaml --set joinToken=placeholder \
  | yq 'select(.kind == "ClusterRole" or .kind == "Role")'
```

### 4.5 Install

```bash
helm upgrade --install kooper8 oci://ghcr.io/kooper8/charts/kooper8-agent --version <version> \
  -n kooper8 --create-namespace \
  -f kooper8-values-prod.yaml \
  --set joinToken=op8t_...          # omit if you used existingJoinTokenSecret
```

### 4.6 Verify

```bash
kubectl -n kooper8 rollout status deploy/kooper8
kubectl -n kooper8 logs deploy/kooper8 | grep -E 'agent started|agent certificate issued|connected to backend|informer caches synced|snapshot sent'
```

A healthy first start logs, in order:

| Log message | Meaning |
|---|---|
| `agent started` | Configuration was valid |
| `agent certificate issued` | Enrollment succeeded and the join token was used |
| `informer caches synced` | The agent can read the cluster |
| `connected to backend` | The mutual-TLS stream is up |
| `snapshot sent` | The first full picture of the cluster was delivered |
| `next certificate renewal scheduled` | Automatic renewal is armed |

In the console, the cluster shows as **connected** within a few seconds.

### 4.7 Harden after install

1. **Enforce the restricted Pod Security Standard** on the namespace (the agent already complies):

   ```bash
   kubectl label ns kooper8 pod-security.kubernetes.io/enforce=restricted
   ```

2. **Remove the spent join token.** After the first successful start, the agent's own credentials are stored in the `kooper8-credentials` Secret.

   ```bash
   # If you used --set joinToken: upgrade without it
   helm upgrade kooper8 oci://ghcr.io/kooper8/charts/kooper8-agent --version <version> \
     -n kooper8 -f kooper8-values-prod.yaml
   # If you used existingJoinTokenSecret: delete your Secret, then remove the value
   kubectl -n kooper8 delete secret kooper8-join-token
   ```

3. **Tighten egress to the kooper8 hostnames** if your CNI supports FQDN rules (Cilium, Calico Enterprise and others). See [the network policy recipe](#69-network-policy).

4. **Protect the credentials Secret.** Only the agent and cluster administrators should be able to read Secrets in the `kooper8` namespace.

---

## 5. Helm values reference

Conventions:

- **Required** values have no working default; the chart refuses to render without them.
- **Restart**: every value is passed to the agent as an environment variable or mounted file, so changing any value rolls the pod. The Deployment uses `Recreate`, so expect a gap of a few seconds; the agent sends a full snapshot when it reconnects.
- Lists set with `--set` use braces: `--set 'write.namespaces={payments,checkout}'`.

### 5.1 Identity and connection

| Value | Type | Default | Required | Description |
|---|---|---|---|---|
| `clusterId` | string | `""` | **Yes** | The cluster's identity in kooper8. It must be a DNS-1123 label (lowercase letters, digits and `-`, 1–63 characters, starting and ending with a letter or digit) and must **match the cluster ID the join token was created for**. It becomes the CN of the agent's certificate. Changing it means a new cluster in kooper8 and a new enrollment |
| `backend.url` | string | `wss://agents.example.com/agent` | **Yes** (the default is a placeholder) | The agent gateway's websocket URL. Must start with `wss://`; plain `ws://` is refused |
| `backend.enrollUrl` | string | `https://agents.example.com:8444` | **Yes** (the default is a placeholder) | The enrollment and renewal endpoint. Must start with `https://` |
| `backend.caBundle` | string (PEM) | `""` | **Yes** | The CA certificate(s) the agent pins for both endpoints. Must contain `BEGIN CERTIFICATE`. **System roots are not trusted**, so this bundle alone decides whom the agent will talk to. Set it from a file with `--set-file backend.caBundle=ca.crt` |
| `commandSigning.publicKeys` | string (PEM) | `""` | **Yes** | The Ed25519 public key(s) that commands must be signed with. Must contain `BEGIN PUBLIC KEY`. Several concatenated keys are allowed, which is how you rotate (section 8.3). Required even when `write.mode=none`, because log reads and on-demand queries are signed commands too |

### 5.2 Enrollment

| Value | Type | Default | Required | Description |
|---|---|---|---|---|
| `joinToken` | string | `""` | For the first start only | The one-time join token (`op8t_...`) from the console. The chart stores it in the Secret `<release>-join-token`, mounted as a file so it never appears in `kubectl describe pod`. Leave it empty on upgrades once the agent has enrolled |
| `existingJoinTokenSecret` | string | `""` | No | The name of a Secret you created, in the release namespace, with the token under the key `token`. When set, the chart does not create its own join-token Secret and ignores `joinToken`. Use it with external secret managers or GitOps |

The agent needs a token only when it has no valid stored certificate: on first install, or after the credentials Secret was deleted or the certificate expired (section 8.5).

### 5.3 Actions (`write.*`)

| Value | Type | Default | Description |
|---|---|---|---|
| `write.mode` | enum | `none` | `none`: read-only. No action can run. `impersonate`: actions run **as the person who asked**, through Kubernetes impersonation, so your own RBAC decides what they can do and your API audit log shows their name. **Recommended.** `direct`: actions run as the agent's ServiceAccount, which is granted the verbs for the allowlisted actions |
| `write.namespaces` | list | `[]` (all) | Restricts actions (and, under `direct`, the agent's write RBAC) to these namespaces, binding them with RoleBindings instead of a ClusterRoleBinding. **Setting this disables node actions** (cordon, uncordon, drain), because nodes are not namespaced. Each entry must be a DNS-1123 label |
| `write.maxReplicas` | integer | `50` | The highest replica count `scale_deployment` and `scale_statefulset` may set. The agent refuses larger values whatever the signed command says |
| `write.apply` | bool | `false` | Also allow `apply_manifest`: an approved change plan server-side-applies **one** object of these namespaced kinds: Deployment, StatefulSet, DaemonSet, Job, CronJob, Service, ConfigMap, HorizontalPodAutoscaler, PodDisruptionBudget. Never Secrets, RBAC, webhooks, CRDs, Namespaces or nodes. The agent refuses pod specs that reach the node (privileged, `hostPath`, host namespaces, added capabilities, `hostPort`, `nodeName`). Needs `write.mode` to be `direct` or `impersonate`. Under `direct`, the ServiceAccount gets `get`/`create`/`patch`/`delete` on those kinds (scoped by `write.namespaces`); under `impersonate` it gets nothing extra |
| `write.impersonate.users` | list | `[]` | The exact Kubernetes usernames the agent may impersonate. kooper8 impersonates a person **by their verified email address** from your identity provider (for example `jane@example.com`). If the identity provider has not marked the email verified, kooper8 uses `kooper8:<user id>` instead, a name your RBAC will not match, so the action fails safe. Names starting with `system:` are refused. To see the exact name kooper8 uses for someone, open one of their actions in the kooper8 audit log: `onBehalfOf` is the username, `onBehalfOfGroups` the groups |
| `write.impersonate.groups` | list | `[]` | The exact groups the agent may impersonate. kooper8 passes the person's identity-provider groups along with their username. `system:` groups are refused |

**Allowed actions** (they run only if `write.mode` is not `none`, and only after a signed command):

| Action | Kinds | Notes |
|---|---|---|
| `restart_deployment` | Deployment | Rolling restart |
| `scale_deployment`, `scale_statefulset` | Deployment, StatefulSet | Capped by `write.maxReplicas` |
| `rollout_undo` | Deployment | Rolls back to an earlier revision |
| `suspend_cronjob` | CronJob | |
| `delete_pod` | Pod | |
| `cordon_node`, `uncordon_node`, `drain_node` | Node | Only when `write.namespaces` is empty. Drain uses evictions, so PodDisruptionBudgets are honored |
| `apply_manifest` | See `write.apply` | Only with `write.apply=true` |
| `debug_pod` | Pod | Only with `write.debug.enabled=true` |

> **Impersonation must be complete.** Kubernetes checks every attribute that is impersonated. When kooper8 acts for `jane@example.com` in groups `sre` and `oncall`, the agent needs permission to impersonate the user **and each group**, or the API server refuses the action. List every operator's email under `users` and every group they carry under `groups`, or ask your identity-provider admin to limit the groups claim sent to kooper8. Impersonation also grants nothing by itself: the people you list still need ordinary RBAC (for example `patch` on deployments) for the actions you expect them to take.

> **Never leave impersonation unrestricted.** Being able to impersonate anyone is equivalent to cluster-admin. The chart refuses `write.mode=impersonate` when both lists are empty.

### 5.4 Debug sessions (`write.debug.*`)

Just-in-time debugging. After a plan is approved, the agent adds an ephemeral container to one pod and creates a temporary Role and RoleBinding (`kooper8-debug-*`) that lets **the person who asked** `kubectl attach` to that pod only, as their own Kubernetes user. The grant is deleted when the session expires.

| Value | Type | Default | Description |
|---|---|---|---|
| `write.debug.enabled` | bool | `false` | Turns debug sessions on. **Requires `write.mode=direct`**, because the agent creates the access grant itself and cannot do that under impersonation |
| `write.debug.images` | list | `["busybox:1.37"]` | The only images a debug container may use. At least one is required. The container runs as non-root with no capabilities and no volumes. Pin images by digest and mirror them to your registry if nodes cannot pull from Docker Hub |
| `write.debug.maxMinutes` | integer | `60` | The longest session, 1 to 60 minutes |
| `write.debug.namespaces` | list | `[]` | The namespaces debug sessions may run in. If empty, `write.namespaces` applies; if both are empty, every namespace |

> **Security note.** With debug enabled, the agent's ServiceAccount can add a container to any pod in the debug namespaces and can create Roles and RoleBindings there (RBAC cannot limit creation to a name pattern; the agent limits itself in code to its `kooper8-debug-*` grants). Scope it to the namespaces where you need it.

### 5.5 Logs (`logs.*`)

| Value | Type | Default | Description |
|---|---|---|---|
| `logs.enabled` | bool | `false` | The read-logs tier: logs from one container at a time (a tail or a time window, at most 256 KiB), redacted in the agent before they leave the cluster, each read a signed, audited command. Never streamed in bulk. Under `write.mode=impersonate`, reads run as the person asking (they need `get` on `pods/log`); otherwise the agent reads with its own ServiceAccount, granted `pods/log` by the chart |
| `logs.namespaces` | list | `[]` (all) | The namespaces logs may be read from. Each must be a DNS-1123 label |
| `logs.redactPatterns` | list of RE2 regex | `[]` | Extra patterns to redact, on top of the built-in ones (credentials in `key=value` pairs, auth headers, passwords in URLs, private keys, JWTs, cloud and SaaS tokens, card numbers). At most 64. Use RE2 syntax (no lookaheads or backreferences). An invalid pattern stops the agent from starting |

Example:

```yaml
logs:
  enabled: true
  namespaces: [payments, checkout]
  redactPatterns:
    - 'acme_live_[A-Za-z0-9]{32}'        # internal API keys
    - '\b\d{3}-\d{2}-\d{4}\b'            # US SSN format
```

### 5.6 Collection (`collect.*`)

The agent always collects the built-in kinds, as summaries with an allowlist of fields: Namespace, Node, StorageClass, PersistentVolume, PersistentVolumeClaim, Deployment, StatefulSet, DaemonSet, ReplicaSet, CronJob, Job, Pod, Service, Ingress, NetworkPolicy, HorizontalPodAutoscaler and PodDisruptionBudget, plus Events and metrics-server metrics.

| Value | Type | Default | Description | RBAC caveat |
|---|---|---|---|---|
| `collect.exclude` | list of kinds | `[]` | Built-in kinds not to collect, e.g. `[ReplicaSet, Job]`. Excluded kinds get no read RBAC either. Spell kinds exactly as listed above | Narrows RBAC |
| `collect.configMapMetadata` | bool | `false` | Collect ConfigMap names, labels and owners, **never their data** | ⚠ RBAC cannot grant metadata-only access: the ServiceAccount gets `list`/`watch` on ConfigMaps, which would let it read values |
| `collect.secretMetadata` | bool | `false` | Collect Secret names, labels and owners, **never their data** | ⚠ Same as above, for **Secrets**: the ServiceAccount could read every Secret in the cluster. The agent does not, but weigh it |
| `collect.helmReleases` | bool | `false` | Helm release history (release, revision, status, time) from the Secrets Helm keeps, as `HelmRevision`. The encoded release (chart, values, manifest) is never read | ⚠ Needs `list`/`watch` on Secrets, as with `secretMetadata` |
| `collect.rbac` | bool | `false` | Roles, ClusterRoles and their bindings (rules and subjects), for the RBAC analyzer: who may read Secrets, who holds cluster-admin, who may escalate | Read-only, but it maps your cluster's permissions for kooper8 |
| `collect.apiServerMetrics` | bool | `false` | Lets the agent read the API server's `/metrics` for upgrade readiness: which deprecated APIs clients still call, and in which release they are removed. Read on request only | `get` on the `/metrics` non-resource URL |
| `collect.vulnerabilityReports` | bool | `false` | Lets the agent list Trivy Operator's `VulnerabilityReports` for the CVE inventory (image, owner, CVE, package, versions, severity, title). Needs Trivy Operator installed | `list` on `vulnerabilityreports.aquasecurity.github.io` |
| `collect.extraResources` | list | `[]` | Custom resources to collect, **metadata only**, as `group/resource` (the plural resource name, not the kind), e.g. `[argoproj.io/applications, cert-manager.io/certificates]`. At most 32 | `list`/`watch` on each |

To find the `group/resource` of a CRD:

```bash
kubectl api-resources --api-group=argoproj.io -o wide   # NAME column = resource, APIVERSION = group/version
```

### 5.7 Image

| Value | Type | Default | Description |
|---|---|---|---|
| `image.repository` | string | `ghcr.io/kooper8/kooper8-agent` | Image repository. Point it at your mirror for private or air-gapped registries |
| `image.tag` | string | `""` (the chart's `appVersion`) | Image tag. Also reported to kooper8 as the agent version |
| `image.digest` | string | `""` | `sha256:...`. **When set it takes precedence over the tag.** Recommended in production |
| `image.pullPolicy` | string | `IfNotPresent` | Standard Kubernetes pull policy |

> The chart has no `imagePullSecrets` value. For a private registry, attach the pull secret to the agent's ServiceAccount (its name is the release name) after install: `kubectl -n kooper8 patch sa kooper8 -p '{"imagePullSecrets":[{"name":"my-registry"}]}'`, then `kubectl -n kooper8 rollout restart deploy/kooper8`. You can also configure node-level registry credentials.

### 5.8 Runtime

| Value | Type | Default | Description |
|---|---|---|---|
| `metricsInterval` | duration | `30s` | How often the agent polls metrics-server. At least `5s`; the agent refuses to start otherwise. Raise it on very large clusters to cut load |
| `logLevel` | string | `info` | **Accepted but not used yet.** The agent always logs at info level, as JSON to stdout |
| `resources` | object | requests `cpu: 50m, memory: 128Mi`; limits `memory: 512Mi` | Standard container resources. Memory grows with the number of objects collected; for clusters with many thousands of pods, raise the limit and watch for `OOMKilled` |

#### Measured footprint

From the control plane's kind end-to-end test with `LOAD_PODS=2000
LOAD_NODES=50` (`kooper8-controlplane/scripts/e2e-kind.sh`), measured
2026-12-15 on Kubernetes 1.37 (kind, kwok nodes). Every collection option
was on (ConfigMap metadata, Helm releases, RBAC objects, a custom resource,
API server metrics), and each pod had two containers, 20 environment
variables and labels.

| 2,000 pods on 50 nodes (about 2,300 objects) | Measured |
|---|---|
| Working set after a cold restart (full re-list and snapshot) | 101 MiB |
| Working set at steady state | 102 MiB |
| CPU at steady state, no churn (60 s average) | under 1 millicore |
| Restart to full state in the control plane | 11 s |

The defaults (requests 50m CPU and 128 MiB, limit 512 MiB) leave about
five times headroom at this size. Memory grows with the number of objects
collected; scaled linearly (not measured), 10,000 pods would come close to
the 512 MiB limit, so raise it there, or drop kinds you do not use with
`collect.exclude`. The steady-state CPU figure has no churn; expect more
while many pods are created and deleted.

#### High availability (`ha.*`)

| Value | Type | Default | Description |
|---|---|---|---|
| `ha.enabled` | bool | `false` | Run several replicas with one leader. The replicas elect a leader with a Lease (`<release>-leader`); only the leader connects to kooper8, renews the certificate and runs commands. The others keep their caches synced and take over within about 15 s if the leader goes away (at once if it stops cleanly). Each command the leader accepts is recorded in the ConfigMap `<release>-commands` before it runs (no record, no command), so the next leader never runs it again and knows which commands were cut off mid-way |
| `ha.replicas` | int | `2` | At least 2 |
| `ha.podDisruptionBudget` | bool | `true` | Keeps one replica up through node drains |
| `ha.antiAffinity` | string | `soft` | `soft` prefers, `hard` requires, one replica per node. Ignored when `affinity` is set |

Switching `ha.enabled` on or off rolls the Deployment: for a short time the old pod and the new leader both run and the backend keeps whichever connected last. Do it outside a change window.

#### Metrics (`metrics.*`)

| Value | Type | Default | Description |
|---|---|---|---|
| `metrics.enabled` | bool | `false` | Serve Prometheus metrics on `:<port>/metrics` and annotate the pod for scraping (`prometheus.io/scrape`). The NetworkPolicy then admits ingress on that port only |
| `metrics.port` | int | `9090` | |
| `metrics.scrapeFrom` | list | `[]` | NetworkPolicy peers allowed to scrape, e.g. `[{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: monitoring}}}]`. Empty: any pod, metrics port only |

What is exported (counts and action names only, never cluster data):

| Metric | Meaning |
|---|---|
| `kooper8_agent_backend_connected` | 1 while connected to kooper8 |
| `kooper8_agent_backend_connects_total`, `kooper8_agent_backend_connection_errors_total` | Connections made, and lost or failed: reconnects |
| `kooper8_agent_outbox_frames`, `kooper8_agent_last_frame_sent_timestamp_seconds` | Stream lag: frames waiting, and when the last one was delivered |
| `kooper8_agent_outbox_dropped_total` | State frames dropped on a full outbox (the next snapshot repairs them; command results are never dropped) |
| `kooper8_agent_commands_total{action,result}` | Commands by result: `executed`, `failed`, `rejected` (signature, replay, expiry, not the leader; action `unknown` since an unverified payload is not trusted) and `denied` (this agent's policy) |
| `go_*`, `process_*` | Memory, CPU, goroutines |

### 5.9 Networking

| Value | Type | Default | Description |
|---|---|---|---|
| `proxy.httpsProxy` | string | `""` | An HTTP CONNECT proxy for the agent's connections to kooper8 (gateway and enrollment), e.g. `http://proxy.corp:3128`. **It must not intercept TLS** |
| `proxy.noProxy` | string | `""` | A comma-separated bypass list. Include the API server, e.g. `kubernetes.default.svc,.svc,.cluster.local,10.0.0.0/8` |
| `hostAliases` | list | `[]` | Extra `/etc/hosts` entries for the pod, in the standard Kubernetes `hostAliases` format, for split-horizon DNS or private endpoints |
| `networkPolicy.enabled` | bool | `true` | Creates a NetworkPolicy: **no ingress**; egress only to DNS (53 UDP/TCP) and the TCP ports below, to any destination. Kubelet probes are not affected |
| `networkPolicy.egressPorts` | list of int | `[443, 6443, 8443, 8444]` | Allowed egress TCP ports: the API server (443/6443) and kooper8 (443/8443/8444). Add your API server's port if it differs (e.g. some managed services use other ports) or your proxy's port |

### 5.10 Scheduling

| Value | Type | Default | Description |
|---|---|---|---|
| `nodeSelector` | map | `{}` | Standard Kubernetes `nodeSelector` |
| `tolerations` | list | `[]` | Standard tolerations, e.g. to run on a dedicated system node pool |
| `affinity` | object | `{}` | Standard affinity rules |

### 5.11 Fixed by the chart (not configurable)

These settings are fixed on purpose. You cannot change them through values:

| Setting | Value | Why |
|---|---|---|
| Replicas | `1`, strategy `Recreate` | One agent per cluster identity; never two at once |
| Security context | non-root UID/GID 65532, read-only root filesystem, no privilege escalation, all capabilities dropped, seccomp `RuntimeDefault` | Hardened by default |
| Health port | 8081 (`/healthz`, `/readyz`) | Liveness and readiness probes; nothing outside the pod uses it |
| Object names | Derived from the release name | See section 11 |

---

## 6. Configuration recipes

Each recipe is a values fragment to merge into `kooper8-values.yaml` (identity, backend and signing key as in step 4.3).

### 6.1 Read-only observability (the default)

```yaml
write:
  mode: none
```

### 6.2 Read-only plus logs and extra visibility

```yaml
logs:
  enabled: true
collect:
  rbac: true
  apiServerMetrics: true
  extraResources: [argoproj.io/applications, cert-manager.io/certificates]
```

### 6.3 Actions as the requesting person (recommended for writes)

```yaml
write:
  mode: impersonate
  apply: true                     # optional: allow change plans to apply manifests
  impersonate:
    users: [jane@example.com, ali@example.com]
    groups: [sre, oncall]         # every group those people carry in the IdP claim
logs:
  enabled: true                   # reads also run as the person asking
```

Then make sure those people and groups have the RBAC they need, for example:

```bash
kubectl create clusterrolebinding sre-edit --clusterrole=edit --group=sre
```

To switch an existing install to this mode with `--set` instead of the values file, quote the lists, and separate several entries with commas:

```bash
helm upgrade kooper8 oci://ghcr.io/kooper8/charts/kooper8-agent --version <version> -n kooper8 \
  -f kooper8-values-prod.yaml \
  --set write.mode=impersonate \
  --set 'write.impersonate.users={jane@example.com,ali@example.com}' \
  --set 'write.impersonate.groups={sre,oncall}'
```

Setting only `write.mode=impersonate` fails with `write.mode=impersonate requires write.impersonate.users and/or groups`. This is on purpose: see 5.3.

### 6.4 Behind a corporate proxy

```yaml
proxy:
  httpsProxy: http://proxy.corp.example:3128
  noProxy: kubernetes.default.svc,.svc,.cluster.local,10.0.0.0/8
networkPolicy:
  egressPorts: [443, 6443, 3128]  # API server + proxy
```

### 6.5 Direct writes, scoped to application namespaces

```yaml
write:
  mode: direct
  namespaces: [payments, checkout]
  maxReplicas: 20
```

Node actions are off in this mode because `write.namespaces` is set.

### 6.6 Direct writes with debug sessions

```yaml
write:
  mode: direct
  namespaces: [payments]
  debug:
    enabled: true
    images: ["registry.example.com/mirror/busybox@sha256:<digest>"]
    maxMinutes: 30
```

### 6.7 Private registry or air-gapped install

```bash
# Mirror the image and chart
crane copy ghcr.io/kooper8/kooper8-agent@sha256:<digest> registry.example.com/kooper8/kooper8-agent@sha256:<digest>
helm pull oci://ghcr.io/kooper8/charts/kooper8-agent --version <version>
helm push kooper8-agent-<version>.tgz oci://registry.example.com/charts
```

```yaml
image:
  repository: registry.example.com/kooper8/kooper8-agent
  digest: sha256:<digest>
```

The cluster still needs outbound access to the kooper8 gateway and enrollment endpoint, directly or through a proxy.

### 6.8 Dedicated system node pool

```yaml
nodeSelector:
  node-role.example.com/system: "true"
tolerations:
  - { key: dedicated, operator: Equal, value: system, effect: NoSchedule }
```

### 6.9 Network policy

The built-in policy limits egress **by port only**, because core NetworkPolicy cannot match hostnames. On a CNI with FQDN support, turn it off and use your own. For example, with Cilium:

```yaml
networkPolicy:
  enabled: false
```

```yaml
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: { name: kooper8-agent, namespace: kooper8 }
spec:
  endpointSelector:
    matchLabels: { app.kubernetes.io/name: kooper8-agent }
  ingress: []
  egress:
    - toEndpoints:
        - matchLabels: { k8s:io.kubernetes.pod.namespace: kube-system, k8s-app: kube-dns }
      toPorts:
        - ports: [{ port: "53", protocol: ANY }]
          rules: { dns: [{ matchPattern: "*" }] }
    - toEntities: [kube-apiserver]
    - toFQDNs:
        - matchName: gateway.<your-kooper8-host>
        - matchName: enroll.<your-kooper8-host>
      toPorts:
        - ports: [{ port: "443" }, { port: "8443" }, { port: "8444" }]
```

### 6.10 Vulnerability scanning with Trivy Operator

kooper8 does not scan images. It reads the `VulnerabilityReports` that [Trivy Operator](https://aquasecurity.github.io/trivy-operator/) writes for each running workload and shows them as the CVE inventory. Each read is a signed, audited command. The agent sends the image, its owner and each finding (CVE, package, versions, severity, title), never the scanned files. Install Trivy Operator first, then let the agent read its reports.

**1. Install Trivy Operator.** Pin a chart version you have reviewed (`helm search repo aqua/trivy-operator --versions`):

```bash
helm repo add aqua https://aquasecurity.github.io/helm-charts/
helm repo update
helm upgrade --install trivy-operator aqua/trivy-operator --version <version> \
  -n trivy-system --create-namespace -f trivy-values-prod.yaml
```

A starting `trivy-values.yaml`. Only vulnerability scanning is needed for kooper8. The settings below are sized for clusters that run Java images (see the Java notes further down):

```yaml
operator:
  scanJobTimeout: 15m              # default 5m: too short for the first scan of a large or Java image
  scanJobsConcurrentLimit: 3       # default 10: each job downloads databases and unpacks an image
  builtInTrivyServer: true         # one in-cluster Trivy server downloads the vulnerability DB once,
                                   # instead of every scan job downloading it
  # Optional: turn off what kooper8 does not read, to save jobs and memory
  configAuditScannerEnabled: false
  rbacAssessmentScannerEnabled: false
  infraAssessmentScannerEnabled: false
  clusterComplianceEnabled: false
  exposedSecretScannerEnabled: false
trivy:
  timeout: "15m0s"                 # Trivy's own limit; keep it at or below scanJobTimeout
  severity: UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL
  resources:
    requests: { cpu: 100m, memory: 256M }
    limits:   { cpu: "1", memory: 2G, ephemeral-storage: 4Gi }   # default limit is 500M memory
```

Check that scans run and reports appear:

```bash
kubectl -n trivy-system get pods,jobs
kubectl get vulnerabilityreports -A
```

The first reports take a few minutes, longer on large clusters. Scan jobs are named `scan-vulnerabilityreport-*`.

**2. Let the agent read the reports.** This adds `list` on `vulnerabilityreports.aquasecurity.github.io` to the agent's read role:

```bash
helm upgrade kooper8 oci://ghcr.io/kooper8/charts/kooper8-agent --version <version> -n kooper8 \
  -f kooper8-values-prod.yaml --set collect.vulnerabilityReports=true
```

Keep `collect.vulnerabilityReports: true` in `kooper8-values.yaml` afterwards. Until both steps are done, the console's Vulnerabilities page lists the cluster as **not scanned**, with the reason (`no_scanner`, `forbidden`, `agent_outdated`) and these steps.

**What the console shows while scanning:**

- An image with no report yet is shown as **being scanned** while `scan-vulnerabilityreport-*` jobs are running. If none are running, the page says nothing is scanning it. The usual causes are a scan job that timed out while downloading Trivy's database, ran out of memory, or could not pull the image.
- An image the node runs without a registry digest is shown as **built locally**. This covers `docker build` on the node, `minikube image load` and `kind load`. Trivy Operator cannot pull it, so it is counted apart and never waited on.
- A report for an image that is no longer running is **stale** and ignored.
- Results are reused for five minutes, since every read is an audited command.

**Egress and air-gapped clusters.** Scan jobs, or the built-in server, download two databases from OCI registries: `mirror.gcr.io/aquasec/trivy-db` and, for Java images, `mirror.gcr.io/aquasec/trivy-java-db`. They also pull every image they scan from its registry. Allow that egress, or mirror both databases and set `trivy.dbRegistry` / `trivy.dbRepository` and `trivy.javaDbRegistry` / `trivy.javaDbRepository` to your mirror. Images in private registries need pull secrets that Trivy Operator can read (`operator.accessGlobalSecretsAndServiceAccount`, on by default).

#### Known issues with Java images

Java images are where Trivy Operator most often fails or reports less than you expect. Plan for it before you roll scanning out.

- **The Java database is large, and scan jobs fetch it.** For images that contain JARs, Trivy needs the separate Java database (`trivy-java-db`) to identify each JAR. It is hundreds of megabytes and grows over time. The built-in Trivy server removes only the main database download: JAR analysis runs in the scan job, so each job can still fetch the Java database. With the default `scanJobTimeout: 5m`, 500M memory limit and 10 concurrent jobs, Java scans commonly **time out**, get **OOMKilled**, are **evicted for ephemeral storage**, or hit **registry rate limits** (`TOOMANYREQUESTS`) when many start at once. The values above (longer timeouts, 2G memory, ephemeral storage, 3 concurrent jobs) are the fix. Raise them further for very large images.
- **A failed scan leaves no report.** The image stays "being scanned" and then "nothing is scanning it" in kooper8. It never shows as clean. Check the job:
  ```bash
  kubectl -n trivy-system get jobs | grep scan-vulnerabilityreport
  kubectl -n trivy-system describe job <job>          # DeadlineExceeded = timeout; look for OOMKilled / Evicted on its pod
  kubectl -n trivy-system logs job/<job>
  kubectl -n trivy-system logs deploy/trivy-operator | grep -i error
  ```
- **Without the Java database, JARs can be skipped silently.** JARs that carry no Maven metadata (`pom.properties`), as in many fat or shaded JARs, are identified by checksum through the Java database. With `trivy.skipJavaDBUpdate: true` and no database present, or blocked egress to the Java DB registry, Trivy skips those JARs. The report then **under-counts library CVEs** while looking successful. `trivy.offlineScan: true` also turns off lookups on Maven Central. Use either only when you mirror the Java database (above).
- **The Java runtime itself may be missed.** Trivy reports a JDK or JRE that was installed by the OS package manager (`apt`, `apk`, `yum`). Many Java base images unpack the JDK from an archive instead, so it is not recorded as a package, and CVEs in the Java runtime may not appear. Track the runtime version separately (for example, keep base images current), or prefer base images that install Java as an OS package.
- **Very large images take long to unpack.** Images with many layers or big application archives (WAR/EAR, multi-GB images) need more ephemeral storage and time. Raise `ephemeral-storage` and the timeouts together.
- **Scans repeat when images change.** With `operator.vulnerabilityScannerScanOnlyCurrentRevisions: true` (the default), each new rollout is scanned again. Clusters that deploy many Java services often will see steady scan load. Keep `scanJobsConcurrentLimit` low.

---

## 7. What each value grants in RBAC

All permissions are granted to the ServiceAccount `<release>` in the release namespace.

| Setting | Object(s) | Permissions |
|---|---|---|
| **Always** | ClusterRole `<release>-read` + ClusterRoleBinding | `get`/`list`/`watch` on each built-in kind not in `collect.exclude`; `get`/`list`/`watch` on events; `get`/`list` on `metrics.k8s.io` pods and nodes |
| **Always** | Role `<release>-credentials` + RoleBinding (release namespace) | `get`/`update` on **one** Secret: `<release>-credentials`, its own identity |
| `collect.configMapMetadata` | added to `-read` | `list`/`watch` configmaps (cluster-wide) |
| `collect.secretMetadata` or `collect.helmReleases` | added to `-read` | `list`/`watch` secrets (cluster-wide) |
| `collect.rbac` | added to `-read` | `list`/`watch` roles, clusterroles, rolebindings, clusterrolebindings |
| `collect.apiServerMetrics` | added to `-read` | `get` on the `/metrics` URL |
| `collect.vulnerabilityReports` | added to `-read` | `list` vulnerabilityreports.aquasecurity.github.io |
| `collect.extraResources` | added to `-read` | `list`/`watch` on each listed resource |
| `logs.enabled` (and `write.mode` ≠ `impersonate`) | ClusterRole `<release>-logs` + ClusterRoleBinding, or a RoleBinding per `logs.namespaces` entry | `get` pods/log |
| `write.mode=direct` | ClusterRole `<release>-write` + ClusterRoleBinding, or a RoleBinding per `write.namespaces` entry | `get`/`patch` deployments, statefulsets, cronjobs; `list` replicasets; `get`/`delete` pods. Cluster-wide only: `get`/`patch` nodes, `list` pods, `create` pods/eviction, `list` poddisruptionbudgets |
| `write.mode=direct` + `write.apply` | ClusterRole `<release>-apply` + binding(s) | `get`/`create`/`patch`/`delete` on deployments, statefulsets, daemonsets, jobs, cronjobs, services, configmaps, HPAs, PDBs |
| `write.mode=direct` + `write.debug.enabled` | ClusterRole `<release>-debug` + binding(s) | `get` pods; `update` pods/ephemeralcontainers; `create`/`get` pods/attach; `get`/`list`/`create`/`delete` roles and rolebindings |
| `ha.enabled` | Role `<release>-ha` + RoleBinding, in the release namespace | `get`/`update` on exactly the Lease `<release>-leader` and the ConfigMap `<release>-commands`, which the chart creates |
| `write.mode=impersonate` | ClusterRole `<release>-impersonate` + ClusterRoleBinding | `impersonate` on exactly the listed users and groups. **No direct write permissions**: the impersonated person's RBAC applies |

**Never granted, whatever the values:** `pods/exec`, `pods/portforward`, write access to Secrets, RBAC changes (except the temporary debug grants), webhooks, CRDs, Namespaces.

---

## 8. Day-2 operations

### 8.1 Upgrading the agent

1. Read the release notes for the new chart version.
2. Check that your values still render:

   ```bash
   helm template kooper8 oci://ghcr.io/kooper8/charts/kooper8-agent --version <new> -n kooper8 -f kooper8-values-prod.yaml > /dev/null
   ```

3. Upgrade, **with the same release name and namespace**:

   ```bash
   helm upgrade kooper8 oci://ghcr.io/kooper8/charts/kooper8-agent --version <new> -n kooper8 -f kooper8-values-prod.yaml
   ```

4. Check that the logs show `loaded stored agent certificate` and `connected to backend`.

No join token is needed: the agent keeps its identity in `kooper8-credentials`, which Helm never overwrites.

> **Prefer `-f kooper8-values.yaml` over `--reuse-values`.** `--reuse-values` keeps the previous release's values *including the old chart's defaults*, so new defaults are silently skipped. If you do use it, never combine it with a new chart version without first comparing `helm show values` output.

> **If you pinned `image.digest`, update it with the chart.** Otherwise the new chart runs the old image.

### 8.2 Changing capabilities

Edit `kooper8-values.yaml` and run the same `helm upgrade`. The chart adds or removes RBAC to match. Turning a capability off removes its permissions on that upgrade. The pod restarts, with a gap of a few seconds.

Quick one-offs (keep your values file in step afterwards):

```bash
helm upgrade kooper8 oci://ghcr.io/kooper8/charts/kooper8-agent --version <version> -n kooper8 \
  -f kooper8-values-prod.yaml --set logs.enabled=true
```

### 8.3 Rotating the command-signing key

The agent accepts any key listed in `commandSigning.publicKeys`, so rotate without downtime:

1. Get the new public key from kooper8 (`GET /signing-key?format=pem`, or the console).
2. **Add** it next to the old one and upgrade:

   ```yaml
   commandSigning:
     publicKeys: |
       -----BEGIN PUBLIC KEY-----
       ...old...
       -----END PUBLIC KEY-----
       -----BEGIN PUBLIC KEY-----
       ...new...
       -----END PUBLIC KEY-----
   ```

3. Once kooper8 signs with the new key, **remove the old one** and upgrade again.

The pod restarts automatically when the keys change.

Switching how kooper8 signs, for example from a file key to Vault Transit or a KMS, is a rotation too: the public key changes. If kooper8 starts signing with the new key before the agent trusts it, the agent rejects every command (`rejected command`, `reason: invalid signature`), and the console shows those commands as `timed out waiting for agent` after 30 seconds. See the row for that message in 10.3.

### 8.4 Rotating the backend CA

Same pattern: put the old and new CA certificates together in `backend.caBundle`, upgrade, wait until kooper8 has switched its server certificates, then remove the old CA and upgrade again.

### 8.5 Re-enrolling (new identity)

You need a fresh join token when the agent has no usable certificate:

- The `kooper8-credentials` Secret was deleted (for example, the namespace was recreated).
- The agent was stopped for longer than its certificate's lifetime (24 hours by default), so it cannot renew. The log says `stored credentials unusable (expired or wrong CA), re-enrolling` and then `no valid stored certificate and no join token`.
- The cluster was revoked in kooper8 and you are restoring it.

Steps:

1. In the console, create a join token for the **same cluster ID**.
2. Supply it and upgrade:

   ```bash
   helm upgrade kooper8 oci://ghcr.io/kooper8/charts/kooper8-agent --version <version> -n kooper8 \
     -f kooper8-values-prod.yaml --set joinToken=op8t_...
   ```

3. After `agent certificate issued`, remove the token again (step 4.7.2).

### 8.6 Moving or renaming the install

Object names derive from the release name, including the credentials Secret. A new release name or namespace means a new install that must enroll with a new token. Uninstall the old release (8.8) and install anew.

### 8.7 Pausing the agent

```bash
kubectl -n kooper8 scale deploy/kooper8 --replicas=0     # pause
kubectl -n kooper8 scale deploy/kooper8 --replicas=1     # resume
```

The next `helm upgrade` sets replicas back to 1 (or `ha.replicas`). If you pause for longer than the certificate lifetime, re-enroll on resume (8.5).

### 8.8 Uninstalling

```bash
helm uninstall kooper8 -n kooper8
kubectl -n kooper8 delete secret kooper8-credentials   # kept by Helm on purpose; delete it to destroy the identity
kubectl delete namespace kooper8                      # if nothing else lives there
```

Then **revoke the cluster in the kooper8 console**, so its certificate stops being accepted at once instead of at expiry.

`helm uninstall` removes every ClusterRole and binding the chart created. Debug grants (`kooper8-debug-*` Roles and RoleBindings) are cleaned up by the agent when they expire; if you uninstall during an active debug session, check for leftovers:

```bash
kubectl get roles,rolebindings -A | grep kooper8-debug-
```

---

## 9. Alerts: investigations from your monitoring

kooper8 can investigate an alert the moment it fires. Your monitoring system posts the alert to a webhook on kooper8. kooper8 records it, and if the alert matches what you asked for, it starts the same **read-only** AI investigation that a person starts from the console. The investigation's report, with its root cause, evidence and suggested next steps, appears in the console on the alert, and in Slack if you choose.

Nothing changes in the cluster without a person. An investigation only reads. A suggested action still needs someone to approve and sign it, under the agent's write policy (section 5.3).

The webhook takes the **Alertmanager webhook format** (version 4). Anything that speaks that format works as is: Prometheus Alertmanager, kube-prometheus-stack, Grafana Alerting, Grafana Mimir, Cortex, Thanos, VictoriaMetrics (vmalert to Alertmanager) and others. Other tools can send the same JSON themselves (9.6).

### 9.1 How it works

```
 your cluster                          your monitoring                 kooper8
┌───────────────┐   scrape/rules   ┌──────────────────┐  HTTPS POST  ┌────────────────────────────┐
│ workloads     │ ───────────────▶ │ Prometheus       │ ───────────▶ │ /api/alerts/alertmanager/  │
│ kooper8 agent ◀─┼─ outbound only ──┼──────────────────┼──────────────┼─ <source>  (Bearer token)  │
└───────────────┘                  │ Alertmanager     │              │  → record → investigate    │
                                   └──────────────────┘              │  → console / Slack         │
                                                                     └────────────────────────────┘
```

1. **An alert source** is one webhook on kooper8. Each source has its own URL and bearer token, and it settles:
   - **Cluster**: which cluster its alerts are about. Either fixed (every alert is about one cluster), or read from a label of each alert (`cluster` by default) when one Alertmanager serves several clusters. A fixed cluster must be one of your tenant's clusters, pending or enrolled; kooper8 refuses an unknown or revoked ID when you create the source.
   - **Severities**: which values of the `severity` label start an investigation, for example `critical,warning`. Empty means every alert. Other alerts are still recorded, just not investigated.
   - **Per hour**: a cap on the investigations it starts in an hour (default 10, at most 100; 0 records alerts only). Each investigation spends model tokens.
   - **Slack**: whether finished reports go to your tenant's Slack channel.
   - **Runs as**: the admin who created it. Investigations read logs as that person, and their membership and role are checked each time, so a removed or demoted admin's source stops starting investigations. The audit log names them with `via=alert` and the source.
2. **Your monitoring posts alerts** to the source's URL with `Authorization: Bearer <token>`.
3. **kooper8 records each firing episode once.** An episode is one alert (its fingerprint) from one `startsAt`. Alertmanager's repeats, retries and its later `resolved` update all land on the same record, so one episode starts at most one investigation. An alert that resolves and fires again has a new `startsAt`, which makes it a new episode.
4. **The first delivery decides.** kooper8 starts an investigation, or records why it did not (9.7).
5. **The investigation focuses** on the object the alert's labels name, when `namespace` is set together with one of `pod`, `deployment`, `statefulset`, `daemonset`, `job_name`, `cronjob` or `persistentvolumeclaim`, or when `node` is set. Those are the labels kube-state-metrics and the standard kubernetes-mixin rules already carry. Without them, the investigator starts from the alert's text and searches the cluster.
6. **The alert's labels and annotations are quoted to the investigator as data**, not instructions. A rule's `description` cannot direct it.

For the best investigations, turn on logs (`logs.enabled`, section 5.5): many alerts, such as crash loops and failed jobs, are explained by the last lines a container wrote.

Alerts are kept for 30 days.

### 9.2 Create an alert source

You need the **admin** role in kooper8.

1. In the console, open **Alerts**.
2. Fill in **Name** (lowercase letters, digits, dashes, e.g. `prometheus-prod`), **Cluster**, **Severities**, **Per hour** and **Report to Slack**:
   - One Alertmanager per cluster: pick the cluster (the field suggests your connected clusters).
   - One Alertmanager for several clusters: leave **Cluster** empty. Every alert must then carry a `cluster` label whose value is the kooper8 cluster ID (9.4).
3. Click **Add source**. The console shows the source's URL and token, and a ready Alertmanager receiver:

   ```yaml
   receivers:
     - name: kooper8
       webhook_configs:
         - url: https://<your-kooper8-console>/api/alerts/alertmanager/as_0123456789abcdef0123
           send_resolved: true
           http_config:
             authorization:
               credentials: op8a_...
   ```

   **The token is shown once.** kooper8 stores only its hash. Keep it in your secret manager. If you lose it, delete the source and create a new one.

Or with the API (an admin's API token):

```bash
curl -sS -X POST https://<your-kooper8-console>/api/alert-sources \
  -H "Authorization: Bearer $KOOPER8_API_TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"prometheus-prod","cluster":"prod-eu-1","severities":["critical","warning"],"maxPerHour":10,"slack":true}'
# The response carries "token" (once) and "path".
```

To retire or rotate a token, create a new source, switch your monitoring to it, then delete the old one. Its webhook stops answering at once.

**Network:** your monitoring system calls kooper8 over HTTPS (port 443) on the console's host. That is outbound from your side. Nothing calls into your cluster.

### 9.3 Prometheus Alertmanager

Add a receiver, and a route that sends it the alerts you want investigated. Keep your existing receivers: with `continue: true` kooper8 gets a copy and your pager still gets the alert.

```yaml
route:
  receiver: default            # your existing receiver
  routes:
    - receiver: kooper8
      matchers:
        - severity=~"critical|warning"
      continue: true           # keep routing to your other receivers too

receivers:
  - name: default
    # ... unchanged ...
  - name: kooper8
    webhook_configs:
      - url: https://<your-kooper8-console>/api/alerts/alertmanager/<source-id>
        send_resolved: true
        max_alerts: 200        # kooper8 reads at most 200 alerts per request
        http_config:
          authorization:
            type: Bearer
            credentials_file: /etc/alertmanager/secrets/kooper8-alerts/token
```

Notes:

- Prefer `credentials_file` to an inline `credentials`, so the token is not in your config repository. The inline form the console prints works too.
- Filtering on severity in the route as well as in the source saves requests. The source's **Severities** still decide what is investigated.
- Your `group_by`, `group_wait` and `repeat_interval` need no change. Repeats do not start new investigations (9.1, step 3).
- Check the config before reloading: `amtool check-config alertmanager.yml`.

### 9.4 kube-prometheus-stack (Prometheus Operator)

Store the token in a Secret in the monitoring namespace:

```bash
kubectl -n monitoring create secret generic kooper8-alerts --from-literal=token='op8a_...'
```

Then, in the chart's values, mount the Secret into Alertmanager and add the receiver. The operator mounts each Secret in `alertmanagerSpec.secrets` at `/etc/alertmanager/secrets/<name>/`:

```yaml
alertmanager:
  alertmanagerSpec:
    secrets:
      - kooper8-alerts
  config:
    route:
      receiver: "null"           # keep the chart's existing default and routes
      routes:
        - receiver: kooper8
          matchers:
            - severity=~"critical|warning"
          continue: true
        # ... the chart's other routes ...
    receivers:
      - name: "null"
      - name: kooper8
        webhook_configs:
          - url: https://<your-kooper8-console>/api/alerts/alertmanager/<source-id>
            send_resolved: true
            max_alerts: 200
            http_config:
              authorization:
                type: Bearer
                credentials_file: /etc/alertmanager/secrets/kooper8-alerts/token

# Only if one Alertmanager serves several clusters (a source with no fixed
# cluster): label every alert with the kooper8 cluster ID.
prometheus:
  prometheusSpec:
    externalLabels:
      cluster: prod-eu-1         # must equal the agent's clusterId
```

```bash
helm upgrade kube-prometheus-stack prometheus-community/kube-prometheus-stack \
  -n monitoring --reuse-values -f kooper8-alerts-values-prod.yaml
```

`alertmanager.config` replaces the chart's whole default config. Copy your current routes and receivers into it, not only the lines above.

**With an `AlertmanagerConfig` resource instead:** the operator adds a `namespace` matcher to every route in an `AlertmanagerConfig`, so it only sees alerts from its own namespace. That suits one team's namespace, but not cluster-wide alerts such as node or kube-system alerts. For those, use the values above, or set `alertmanagerConfigMatcherStrategy.type: None` on the Alertmanager.

```yaml
apiVersion: monitoring.coreos.com/v1alpha1
kind: AlertmanagerConfig
metadata:
  name: kooper8
  namespace: shop                # alerts from this namespace only (see above)
spec:
  route:
    receiver: kooper8
    matchers:
      - name: severity
        matchType: =~
        value: critical|warning
  receivers:
    - name: kooper8
      webhookConfigs:
        - url: https://<your-kooper8-console>/api/alerts/alertmanager/<source-id>
          sendResolved: true
          maxAlerts: 200
          httpConfig:
            authorization:
              type: Bearer
              credentials:
                name: kooper8-alerts   # a Secret in the same namespace
                key: token
```

### 9.5 Grafana Alerting, Mimir, Cortex, Thanos, VictoriaMetrics

**Grafana Alerting** (Grafana-managed rules). Its webhook contact point sends the Alertmanager format:

1. **Alerting > Contact points > Add contact point**, integration **Webhook**.
2. **URL**: the source's URL. **HTTP method**: `POST`.
3. Under **Optional Webhook settings**: **Authorization header - Scheme** `Bearer`, **Authorization header - Credentials** the `op8a_...` token.
4. Keep **Disable resolved message** off.
5. **Test**, then **Save**. Route alerts to it in **Notification policies**, as a nested policy matching `severity =~ critical|warning` with **Continue matching** on.

Give your Grafana rules a `severity` label, since Grafana does not add one, and the labels in 9.1 step 5 (`namespace`, `pod`, …) where the query has them. When one Grafana serves several clusters, add a `cluster` label whose value is the kooper8 cluster ID.

**Grafana Mimir, Cortex, Loki ruler:** their Alertmanager takes the same configuration as 9.3. Upload it per tenant (`mimirtool alertmanager load`, or your usual method).

**Thanos Ruler, VictoriaMetrics vmalert:** they send to an Alertmanager. Configure that Alertmanager as in 9.3.

### 9.6 Any other monitoring system

Datadog, New Relic, CloudWatch, Zabbix, Nagios and the like do not send the Alertmanager format. Use one of these:

- **Their custom webhook payload**, if it lets you write the JSON body and set headers, to produce the format below.
- **A small relay** (a serverless function, or your alert router) that turns their payload into this one.
- **An Alertmanager in between:** many tools can post to Alertmanager's `/api/v2/alerts` API, and Alertmanager then sends kooper8 the webhook.

What kooper8 accepts:

```http
POST /api/alerts/alertmanager/<source-id>
Authorization: Bearer op8a_...
Content-Type: application/json
```

```json
{
  "version": "4",
  "status": "firing",
  "alerts": [
    {
      "status": "firing",
      "labels": {
        "alertname": "KubePodCrashLooping",
        "severity": "critical",
        "cluster": "prod-eu-1",
        "namespace": "shop",
        "pod": "orders-api-76cfb97897-6l7m8"
      },
      "annotations": {
        "summary": "Pod is crash looping.",
        "description": "Pod shop/orders-api-76cfb97897-6l7m8 is in CrashLoopBackOff."
      },
      "startsAt": "2026-12-08T15:03:55Z",
      "endsAt": "0001-01-01T00:00:00Z",
      "fingerprint": "e991d106eb97ed60"
    }
  ]
}
```

| Field | Rule |
|---|---|
| `status` (per alert) | `firing` or `resolved` |
| `fingerprint` | 1–64 letters and digits, the **same for every notification of the same alert**. A hash of the alert's identity (its labels, or the source tool's alert ID) works |
| `startsAt` | RFC 3339 time the episode began. **Keep it the same** across repeats of one episode: a new value starts a new investigation |
| `endsAt` | For `resolved`: when it ended. Otherwise omit it or send the zero time |
| `labels` | 1–64 labels. `alertname` names the alert. `severity` is matched against the source's **Severities**. `cluster` is read when the source has no fixed cluster. The focus labels are in 9.1, step 5 |
| `annotations` | At most 64. `summary` and `description` help the investigator and show in the console |
| Sizes | Keys at most 128 bytes, values at most 1 KiB, valid UTF-8. At most 200 alerts per request and 1 MiB per body |

Top-level fields other than `alerts` are optional; kooper8 ignores the rest of Alertmanager's envelope. An alert that breaks a rule is counted as `rejected` and skipped; the others in the request are still taken.

### 9.7 Test the connection

Send a test alert with a severity your source does not investigate. It is recorded but starts no investigation, so it costs nothing:

```bash
URL=https://<your-kooper8-console>/api/alerts/alertmanager/<source-id>
TOKEN=op8a_...
curl -sS -X POST "$URL" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{
  "version":"4","status":"firing","alerts":[{"status":"firing",
  "labels":{"alertname":"Kooper8WebhookTest","severity":"test","cluster":"prod-eu-1"},
  "annotations":{"summary":"kooper8 webhook test"},
  "startsAt":"'"$(date -u +%Y-%m-%dT%H:%M:%SZ)"'","fingerprint":"kooper8test1"}]}'
# {"investigations":0,"received":1,"rejected":0}
```

The alert appears under **Alerts** in the console, with why it was not investigated.

To test through Alertmanager and your real routing, let the kooper8 route match the test severity for a moment (`severity=~"critical|warning|test"`), then fire one with `amtool`. It reaches kooper8 after the route's `group_wait`:

```bash
amtool --alertmanager.url=http://<alertmanager>:9093 alert add \
  alertname=Kooper8WebhookTest severity=test cluster=prod-eu-1
```

What the webhook answers:

| Answer | Meaning | What your monitoring does |
|---|---|---|
| `200 {"received":n,"rejected":m,"investigations":k}` | Taken. `rejected` alerts broke a rule in 9.6 | Nothing |
| `400 not an Alertmanager webhook payload` | The body is not that JSON | Fix the payload |
| `401 unknown alert source or wrong token` | The source ID or the token is wrong, or the source was deleted. Both get the same answer | Copy the URL and token again, or create a new source |
| `413 payload too large` | Over 1 MiB | Lower `max_alerts`, or group alerts more finely |
| `503 alert store unavailable` | kooper8 could not store the alert | Alertmanager retries by itself |

### 9.8 Alert received, but no investigation

The console shows the reason on each alert, under **Alerts**.

| Reason shown | Cause | Fix |
|---|---|---|
| `severity "..." does not start investigations for this source` | The alert's `severity` label is not in the source's **Severities** | Expected for that alert; or create a source with the severities you want (sources cannot be edited) |
| `no cluster: the alert has no "cluster" label` | The source has no fixed cluster, and the alert lacks the label | Add `externalLabels: {cluster: <cluster ID>}` to Prometheus (9.4), or a `cluster` label to the rule, or use a source with a fixed cluster |
| `cluster not connected` | The cluster ID, fixed or from the label, is not a connected cluster of your tenant: a typo, a label value that is not the kooper8 cluster ID, or the agent is down | Compare it with the ID in **Clusters** (it is the agent's `clusterId`). If the agent is down, see 10.2 |
| `over this source's cap of N investigations an hour` | The hourly cap was reached, usually an alert storm | Expected. Raise **Per hour** on a new source if needed, or route fewer alerts |
| `this source starts no investigations (maxPerHour is 0)` | The source was created to record only | Create one with a cap above 0 |
| `the investigator is not enabled on this control plane` | No model is configured for kooper8 | Contact kooper8 support |
| `acting as <name>: ...` | The admin the source runs as was removed or lost the admin role | Have a current admin create a new source |
| `it arrived resolved` | The first delivery was already `resolved` | Expected |

An alert that fires again within the same episode never starts a second investigation; that is by design (9.1, step 3).

---

## 10. Troubleshooting

### 10.1 Errors from `helm install` / `helm upgrade` (chart validation)

| Message | Cause | Fix |
|---|---|---|
| `clusterId is required and must be a DNS-1123 label` | Missing, uppercase, underscores or dots, or more than 63 characters | Use e.g. `prod-eu-1` |
| `backend.url must start with wss://` | `ws://`, `https://` or empty | Copy the URL from the install command |
| `backend.enrollUrl must start with https://` | Wrong scheme | Copy from the install command |
| `backend.caBundle must be a PEM certificate bundle` | Empty, or the file was not passed | `--set-file backend.caBundle=ca.crt`, or keep the YAML block indentation intact |
| `commandSigning.publicKeys must contain a PEM public key` | Empty | `--set-file commandSigning.publicKeys=command-pub.pem` |
| `write.mode must be one of: none, direct, impersonate` | Typo | |
| `write.mode=impersonate requires write.impersonate.users and/or groups` | Both lists empty (for example `--set write.mode=impersonate` alone) | List the exact users and groups in the same command: `--set 'write.impersonate.users={jane@example.com}'` and/or `--set 'write.impersonate.groups={sre}'` (6.3) |
| `refusing to allow impersonation of "system:..."` | A `system:` user or group was listed | Remove it; system identities can never be impersonated |
| `namespace "..." is not a DNS-1123 label` | Invalid entry in `write.namespaces` or `logs.namespaces` | |
| `write.apply needs write.mode=direct or impersonate` | `write.apply=true` while read-only | Set a write mode, or turn apply off |
| `write.debug.enabled needs write.mode=direct` | Debug under `none` or `impersonate` | Debug sessions require `direct` |
| `write.debug.enabled needs at least one image in write.debug.images` | Empty image list | |
| `logs.redactPatterns: at most 64` | Too many patterns | Combine patterns with `\|` |
| `collect.extraResources: at most 32` | Too many entries | |
| `collect.extraResources: "..." is not group/resource` | Used a kind (`Application`) or included the version (`argoproj.io/v1alpha1/applications`) | Use `argoproj.io/applications` |
| `chart requires kubeVersion: >=1.26.0-0` | The cluster is too old | Upgrade the cluster |
| `... is forbidden: ... attempting to grant RBAC permissions not currently held` | Your account lacks permissions you are granting | Install as cluster-admin |

### 10.2 The pod starts but is not connected

Read the logs first: `kubectl -n kooper8 logs deploy/kooper8`.

| Symptom / log | Likely cause | Fix |
|---|---|---|
| `CrashLoopBackOff`, `agent exited` with a config error | An invalid value the chart cannot check, e.g. a bad RE2 pattern in `logs.redactPatterns` or `metricsInterval` below `5s` | Fix the value and upgrade |
| `no valid stored certificate and no join token` | First start without a token, or the identity was lost | Supply a join token (8.5) |
| Enrollment fails: token invalid, expired or already used | The token expired (1 hour by default) or was already used | Create a new token in the console |
| Enrollment fails: cluster ID mismatch | `clusterId` differs from the ID the token was created for | Use the same ID, or a token for this ID |
| TLS `certificate signed by unknown authority` / handshake failure | Wrong `backend.caBundle`, or a TLS-inspecting proxy | Use the CA from the install command; exempt the kooper8 hosts from TLS inspection |
| Timeouts or `dial tcp ... i/o timeout` | Egress blocked by NetworkPolicy, firewall or missing proxy | Check egress ports (`networkPolicy.egressPorts`), firewall rules and `proxy.*`. Test from a debug pod in the same namespace |
| `backend connection lost, retrying`, repeating | Network instability or a revoked cluster | The agent reconnects with jitter and resends a snapshot. If it never recovers, check the cluster's status in the console |
| `certificate renewal failed` | Enrollment endpoint unreachable, or the cluster was revoked | Restore egress to `backend.enrollUrl`. The agent retries until expiry; after that, re-enroll |
| `could not persist agent credentials` | The `kooper8-credentials` Secret was deleted, or its Role was changed | Run `helm upgrade` to recreate the Secret and Role |
| `ImagePullBackOff` | Registry unreachable or private | See 5.7 and recipe 6.7 |
| Pod stays `Pending` | `nodeSelector`, tolerations or resources cannot be satisfied | `kubectl -n kooper8 describe pod` |
| `OOMKilled` | A large cluster | Raise `resources.limits.memory`, or exclude kinds you do not need (`collect.exclude`) |

### 10.3 Connected, but something is missing or refused

| Symptom | Cause | Fix |
|---|---|---|
| No CPU or memory figures; `metrics.k8s.io unavailable` | metrics-server is not installed | Install metrics-server |
| `not collecting` for a kind | Excluded, the CRD is not installed, or RBAC is missing | Check `collect.exclude` and `collect.extraResources`; `kubectl api-resources` |
| Console says writes are not allowed | `write.mode=none` | Choose a write mode (6.3 / 6.5) |
| `rejected command` in the logs | The command failed local policy: wrong namespace, replica cap exceeded, action not enabled, an unknown signing key, or the command expired | The log line gives the reason. Check `write.namespaces`, `write.maxReplicas`, `write.apply` and `commandSigning.publicKeys`. Check that node clocks are NTP-synced (commands are valid for 60 seconds) |
| Impersonated action is `forbidden` ... `cannot impersonate` | The person's email or one of their groups is not in `write.impersonate.*` | Add the missing user or group (see the note in 5.3) |
| Impersonated action is `forbidden` for user `kooper8:...` | The person's email is not marked verified by your identity provider, so kooper8 does not use it as their Kubernetes name | Have the email verified in the identity provider. Do not bind RBAC to `kooper8:` names |
| Impersonated action is `forbidden` ... `cannot patch` (etc.) | Impersonation worked; the person lacks RBAC for that action | Grant the person or group the RBAC, as you would for `kubectl` |
| Console says `timed out waiting for agent` for every command, such as Vulnerabilities **not scanned**: `the agent refused: timed out waiting for agent`. The agent log shows `rejected command` with `reason: invalid signature` | kooper8 signs commands with a key the agent does not trust, usually after kooper8 switched signing key or signer (8.3). The agent does not return the command ID when a signature fails, so kooper8 waits out its 30-second limit and does not see the real reason | Compare keys: `kubectl -n kooper8 get secret kooper8-trust -o jsonpath='{.data.command-pub\.pem}' \| base64 -d` against the console's **Signing key** page. If they differ, download it there (**Download public key**) and upgrade with `--set-file commandSigning.publicKeys=command-pub.pem` (keep the old key alongside during a rotation). The pod restarts by itself. On the Vulnerabilities page, click **Ask the agents again**: kooper8 reuses an answer for five minutes, including this error |
| Vulnerabilities page says **not scanned** (`no_scanner`) | Trivy Operator is not installed | Install it (6.10) |
| Vulnerabilities page says **not scanned** (`forbidden`) | `collect.vulnerabilityReports` is off | Turn it on (6.10, step 2) |
| Images stay "being scanned", then "nothing is scanning" | Scan jobs failed: timeout, OOMKilled, evicted, image pull, or DB download. Most often Java images | `kubectl -n trivy-system describe job <scan-vulnerabilityreport-…>`; raise `operator.scanJobTimeout`, `trivy.timeout` and `trivy.resources` (6.10, Java notes) |
| Java image shows few or no library CVEs | The Java database was unavailable (`skipJavaDBUpdate`, `offlineScan` or blocked egress), so JARs without Maven metadata were skipped | Allow egress to the Java DB registry or mirror it (6.10) |
| Image shown as **built locally** | It runs without a registry digest (`minikube image load`, `kind load`, built on the node) | Expected. Trivy Operator cannot pull it. Push it to a registry to have it scanned |
| Node actions are unavailable | `write.namespaces` is set | Expected. Node actions need cluster-wide writes |
| Log reads refused under `impersonate` | The person lacks `get` on `pods/log` | Grant it, or scope `logs.namespaces` to where they have it |
| Debug session does not start | `write.mode` is not `direct`, the namespace is out of scope, or the image is not in `write.debug.images` | Check `write.debug.*` |

### 10.4 Information to send to kooper8 support

```bash
helm -n kooper8 get values kooper8 | grep -v -E 'joinToken|BEGIN|END|^ +[A-Za-z0-9+/=]{40,}$'
helm -n kooper8 list
kubectl version
kubectl -n kooper8 get pods -o wide
kubectl -n kooper8 describe pod -l app.kubernetes.io/name=kooper8-agent
kubectl -n kooper8 logs deploy/kooper8 --tail=300
```

Never send the contents of the `kooper8-credentials` Secret or an unused join token.

---

## 11. Appendix: objects the chart creates

`<rel>` is the release name (`kooper8` by default) and `<ns>` the release namespace.

| Kind | Name | Created when | Notes |
|---|---|---|---|
| ServiceAccount | `<rel>` | Always | The agent's identity in Kubernetes |
| Deployment | `<rel>` | Always | 1 replica, `Recreate` |
| Secret | `<rel>-trust` | Always | CA bundle and signing public keys. Not sensitive, but don't let others edit it |
| Secret | `<rel>-credentials` | Always (empty) | **The agent's private key and certificate.** Written by the agent and **kept on uninstall** (`helm.sh/resource-policy: keep`) |
| Secret | `<rel>-join-token` | `joinToken` set and no `existingJoinTokenSecret` | Remove after first start |
| NetworkPolicy | `<rel>` | `networkPolicy.enabled` | No ingress; egress to DNS and `egressPorts` |
| ClusterRole + ClusterRoleBinding | `<rel>-read` | Always | |
| Role + RoleBinding (`<ns>`) | `<rel>-credentials` | Always | |
| ClusterRole + binding(s) | `<rel>-logs` | `logs.enabled` and `write.mode` ≠ `impersonate` | RoleBindings per `logs.namespaces`, otherwise a ClusterRoleBinding |
| ClusterRole + binding(s) | `<rel>-write` | `write.mode=direct` | RoleBindings per `write.namespaces`, otherwise a ClusterRoleBinding |
| ClusterRole + binding(s) | `<rel>-apply` | `write.mode=direct` and `write.apply` | Same scoping |
| ClusterRole + binding(s) | `<rel>-debug` | `write.mode=direct` and `write.debug.enabled` | RoleBindings per `write.debug.namespaces` (or `write.namespaces`) |
| ClusterRole + ClusterRoleBinding | `<rel>-impersonate` | `write.mode=impersonate` | |
| Role + RoleBinding | `kooper8-debug-*` | Created **by the agent** during a debug session | Deleted when the session expires |

Every chart object carries `app.kubernetes.io/name: kooper8-agent` and `app.kubernetes.io/instance: <rel>`, so you can list them with:

```bash
kubectl get all,secrets,networkpolicies,roles,rolebindings -n kooper8 -l app.kubernetes.io/instance=kooper8
kubectl get clusterroles,clusterrolebindings -l app.kubernetes.io/instance=kooper8
```
