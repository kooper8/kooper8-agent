# Impersonation: running kooper8 actions as the person who asked

With `write.mode=impersonate`, the kooper8 agent sends each action to the Kubernetes API **as the person who requested it** instead of as its own ServiceAccount. Your own RBAC decides what each person may do, and your API server audit log shows the real user, for example `jane@example.com (impersonated by system:serviceaccount:kooper8:kooper8)`.

This page covers:

1. [How kooper8 impersonates](#1-how-kooper8-impersonates)
2. [Which identity is impersonated (the logged-in user's email)](#2-which-identity-is-impersonated-the-logged-in-users-email)
3. [Which operations need impersonation, and the RBAC each one needs](#3-which-operations-need-impersonation-and-the-rbac-each-one-needs)
4. [Setting it up step by step](#4-setting-it-up-step-by-step)
5. [Verifying and troubleshooting](#5-verifying-and-troubleshooting)
6. [Cluster-admin-equivalent impersonation (extreme care)](#6-cluster-admin-equivalent-impersonation-extreme-care)

See also [`deploy-runbook.md`](deploy-runbook.md) sections 5.3 and 6.3.

---

## 1. How kooper8 impersonates

Impersonation involves **two separate permissions**, and both must be in place:

| Who | Needs | Granted by |
|---|---|---|
| The agent's ServiceAccount (`kooper8` in namespace `kooper8`) | `impersonate` on the **exact** users and groups it may act as | the chart (`write.impersonate.users` / `write.impersonate.groups`) or `deploy/manifests/optional/kooper8-agent-write-impersonate.yaml` |
| Each impersonated person (user or group) | Ordinary RBAC for the action, for example `patch` on `deployments` | **You**, with your own Roles/ClusterRoles and bindings |

Impersonation grants nothing by itself. Being allowed to impersonate `jane@example.com` only lets the agent do what Jane herself can do.

The request flow:

1. A person signs in to the kooper8 control plane and requests an action (or approves a change plan).
2. The control plane builds the actor **from the login, never from the request body** (`Principal.KubeActor()` in `kooper8-controlplane/controlplane/internal/auth/auth.go`). A request that sets `actor` itself is rejected with `400 actor is derived from your login and must not be set`.
3. The control plane signs the command (Ed25519, 60 s TTL) and sends it to the agent.
4. The agent verifies the signature and checks local policy (`internal/commands/executor.go`, `authorize`). With `IMPERSONATE_ACTORS=true` it also runs `validateActor`, which refuses:
   - a command with no actor,
   - a user starting with `system:`,
   - any group starting with `system:` (this blocks the classic `system:masters` escalation).
5. The agent builds a client with `rest.ImpersonationConfig{UserName: actor.User, Groups: actor.Groups}`, which sends `Impersonate-User` and one `Impersonate-Group` header per group.
6. The API server checks, in order:
   - that the agent may impersonate **the user and every group** (any missing grant gives `403 ... cannot impersonate`),
   - that the impersonated identity may perform the action (any missing grant gives an ordinary `403 Forbidden`).

The agent turns both kinds of 403 into a message that says which side is missing (`explainForbidden`).

---

## 2. Which identity is impersonated (the logged-in user's email)

kooper8 **automatically** uses the **email address of the person logged in to the control plane** as the Kubernetes username. You do not choose it per request, and nobody can override it in the request.

| Situation | Kubernetes username kooper8 impersonates | Groups |
|---|---|---|
| Logged in through the identity provider, email **verified** | the email, for example `jane@example.com` | the groups claim from the identity provider (at most 64) |
| Logged in, email **not verified** | `kooper8:<user id>`, a synthetic name | same |
| Control plane in dev mode (no login) | `kooper8:dev`, or `kooper8:dev:<name>` with `X-Dev-User: <name>` | none |

Things to watch with the email:

- **It must match the username your cluster's authenticator produces for that person.** kooper8 impersonates the email exactly as it is written. If your cluster's OIDC setup adds a prefix (`--oidc-username-prefix=oidc:` gives `oidc:jane@example.com`), uses a different claim (`sub` instead of `email`), or maps IAM roles to other names (EKS `aws-auth` / access entries), the person's existing RoleBindings **will not match** the impersonated name. Either bind RBAC to the exact email kooper8 uses, or align the cluster's username claim with the email.
- **Case and aliases matter.** `Jane@Example.com` and `jane@example.com` are different Kubernetes usernames. An alias address (`j.doe@example.com`) is a different user too.
- **Unverified email fails safe.** `kooper8:<id>` matches no binding you have written, so every action is denied. Do not "fix" this by binding RBAC to `kooper8:` names on a real cluster: get the email verified in the identity provider instead.
- **Do not hardcode one person's email as a default.** When writing manifests, Helm values or scripts (by hand or with an AI coding assistant), it is tempting to fill in the email of whoever is logged in on the workstation, or the author's own address, as "the" user. That silently gives one person's identity to every install. Use the real on-call roster (ideally generated from the identity provider), and keep example files to placeholders such as `alice@corp.com`.
- **Groups have to be allowed too.** Kubernetes checks every impersonated attribute. If Jane carries groups `sre` and `oncall`, the agent needs `impersonate` on `jane@example.com` **and** on `sre` **and** on `oncall`, or every action of hers fails. Either list every group, or ask your identity-provider admin to limit the groups claim sent to kooper8.
- **Find the exact name** kooper8 used for someone by opening one of their actions in the kooper8 audit log: `onBehalfOf` is the username, `onBehalfOfGroups` the groups.

---

## 3. Which operations need impersonation, and the RBAC each one needs

Every action below runs **as the impersonated person** when `write.mode=impersonate`, except the two marked "runs as agent".

"Get first" means the action reads the target before changing it: a Change Contract command (dry run, `resourceVersion` precondition or plan) always does this, so grant `get` too. **Dry runs need the same RBAC as real changes**: the API server authorizes the request before it evaluates `dryRun=All`.

### 3.1 Read tier (`read-meta`): runs as agent, no impersonation

| Action | Runs as | API calls |
|---|---|---|
| `api_usage` | agent ServiceAccount | cluster-wide reads |
| `vuln_reports` | agent ServiceAccount | cluster-wide reads |

These are cluster-wide reads that belong to nobody, so they skip impersonation (`asAgent: true`). The background state collection is also always done by the agent with its read RBAC (`rbac-read.yaml`).

### 3.2 Logs tier (`read-logs`, `logs.enabled=true`)

| Action | API calls | RBAC the person needs |
|---|---|---|
| `read_logs` | `get pods` (to find the default container), `get pods/log` | `get` on `pods` and `pods/log` in the namespace |

Under impersonation the chart grants the agent **no** `pods/log` access (`rbac-logs.yaml` is skipped). The person's own RBAC decides. `logs.namespaces` still limits which namespaces the agent will read from.

### 3.3 Write tier (`write`)

| Action | API calls | RBAC the person needs |
|---|---|---|
| `restart_deployment` | strategic-merge patch of the pod template annotation | `apps/deployments`: `get`, `patch` |
| `scale_deployment` | patch `spec.replicas` (capped by `write.maxReplicas`) | `apps/deployments`: `get`, `patch` |
| `rollout_undo` | get deployment, list its ReplicaSets, JSON patch `spec.template` | `apps/deployments`: `get`, `patch`; `apps/replicasets`: `list` |
| `scale_statefulset` | patch `spec.replicas` | `apps/statefulsets`: `get`, `patch` |
| `suspend_cronjob` | patch `spec.suspend` | `batch/cronjobs`: `get`, `patch` |
| `delete_pod` | delete pod | `pods`: `get`, `delete` |
| `cordon_node`, `uncordon_node` | patch `spec.unschedulable` | `nodes`: `get`, `patch` (cluster-scoped: needs a ClusterRoleBinding) |
| `drain_node` | patch node, **list pods in all namespaces** (by node), list PodDisruptionBudgets per namespace, create evictions | `nodes`: `get`, `patch`; `pods`: `list` cluster-wide; `policy/poddisruptionbudgets`: `list`; `pods/eviction`: `create` |

Node actions are refused when `write.namespaces` is set.

### 3.4 Apply tier (`write.apply=true`)

| Action | API calls | RBAC the person needs |
|---|---|---|
| `apply_manifest` | server-side apply (a patch that may create), and delete to undo a create | `get`, `create`, `patch`, `delete` on the one kind applied: `apps/deployments`, `apps/statefulsets`, `apps/daemonsets`, `batch/jobs`, `batch/cronjobs`, `services`, `configmaps`, `autoscaling/horizontalpodautoscalers`, `policy/poddisruptionbudgets` |

Under impersonation the chart grants the agent nothing for apply (`rbac-apply.yaml` renders only for `direct`). Secrets, RBAC, webhooks, CRDs, Namespaces and nodes are never allowed, and pod specs that reach the node are refused, whatever the person's RBAC says.

### 3.5 Debug tier: not available under impersonation

`debug_pod` and `end_debug` need `write.mode=direct`. The agent itself grants the session's access, so it cannot do that on someone's behalf. The agent refuses to start with `ENABLE_DEBUG=true` and `IMPERSONATE_ACTORS=true`.

---

## 4. Setting it up step by step

### Step 1: list who will act and which groups they carry

For each operator, write down:

- the **verified email** they log in to kooper8 with (section 2),
- every group in their identity-provider groups claim.

Check that the email is the username the cluster sees for them (section 2, first point).

### Step 2: allow the agent to impersonate exactly those identities

**Helm** (recommended):

```yaml
# values.yaml
write:
  mode: impersonate
  namespaces: []            # or a list, to scope writes (disables node actions)
  impersonate:
    users:
      - alice@corp.com
      - bob@corp.com
    groups:
      - oncall
      - platform-team
logs:
  enabled: true             # optional; reads run as the person
```

```bash
helm upgrade --install kooper8 deploy/helm/kooper8-agent -n kooper8 -f values.yaml
```

The chart:

- refuses `write.mode=impersonate` when both lists are empty (unrestricted impersonation is cluster-admin),
- refuses any entry starting with `system:`,
- renders a ClusterRole `<release>-impersonate` with `verbs: ["impersonate"]` restricted by `resourceNames`, bound to the agent's ServiceAccount,
- sets `IMPERSONATE_ACTORS=true` on the Deployment.

**Plain manifests**: apply `deploy/manifests/optional/kooper8-agent-write-impersonate.yaml` **instead of** `kooper8-agent.yaml`, after replacing the example user and group in both `resourceNames` lists. It is generated from the chart with `write.mode=impersonate`.

Always keep `resourceNames` on **both** rules. Without it on `users`, the agent can become any user, including a break-glass admin you bound to `cluster-admin` directly. Without it on `groups`, it can join any group.

### Step 3: give the people (not the agent) the RBAC for their actions

Bind to users or, better, to groups. First define the on-call role, which covers the write and logs tiers. It is a ClusterRole, so you can reuse it either in chosen namespaces (option A) or in all namespaces (option B):

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: kooper8-oncall-actions
rules:
  - apiGroups: ["apps"]
    resources: ["deployments", "statefulsets"]
    verbs: ["get", "patch"]
  - apiGroups: ["apps"]
    resources: ["replicasets"]
    verbs: ["list"]                     # rollout_undo
  - apiGroups: ["batch"]
    resources: ["cronjobs"]
    verbs: ["get", "patch"]
  - apiGroups: [""]
    resources: ["pods"]
    verbs: ["get", "delete"]
  - apiGroups: [""]
    resources: ["pods/log"]
    verbs: ["get"]                      # read_logs
```

#### Option A: only in chosen namespaces

Create one RoleBinding in each namespace the person may act in:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding                       # one per namespace they may act in
metadata:
  name: kooper8-oncall-actions
  namespace: shop
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: kooper8-oncall-actions
subjects:
  - kind: Group
    apiGroup: rbac.authorization.k8s.io
    name: oncall
```

To match, you can also limit the agent with `write.namespaces: [shop, ...]` and `logs.namespaces: [shop, ...]`. Note that setting `write.namespaces` disables node actions.

#### Option B: in all namespaces

Bind the same ClusterRole with a **ClusterRoleBinding**. That grants it in every namespace, including ones created later:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding                # all namespaces, current and future
metadata:
  name: kooper8-oncall-actions
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: kooper8-oncall-actions
subjects:
  - kind: Group
    apiGroup: rbac.authorization.k8s.io
    name: oncall
```

The agent side must allow all namespaces as well. Leave both namespace lists empty, which is the default:

```yaml
write:
  mode: impersonate
  namespaces: []        # empty = all namespaces (node actions stay available)
logs:
  enabled: true
  namespaces: []        # empty = all namespaces
```

Option B covers every namespace, including `kube-system` and other system namespaces. There, `delete_pod` and `scale_deployment` can take down cluster components such as DNS or CNI. If the people should act everywhere **except** some system namespaces, use option A for each application namespace instead. RBAC has no "all namespaces but these" rule.

The impersonation grant itself (step 2) needs no change for either option. `impersonate` on users and groups is always cluster-wide, and the namespace scope comes only from the person's RBAC and the agent's namespace lists.

#### Node actions

Node actions are cluster-scoped and need a ClusterRoleBinding:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: kooper8-node-ops
rules:
  - apiGroups: [""]
    resources: ["nodes"]
    verbs: ["get", "patch"]             # cordon, uncordon, drain
  - apiGroups: [""]
    resources: ["pods"]
    verbs: ["list"]                     # drain: pods on the node, all namespaces
  - apiGroups: [""]
    resources: ["pods/eviction"]
    verbs: ["create"]                   # drain
  - apiGroups: ["policy"]
    resources: ["poddisruptionbudgets"]
    verbs: ["list"]                     # drain
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: kooper8-node-ops
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: kooper8-node-ops
subjects:
  - kind: Group
    apiGroup: rbac.authorization.k8s.io
    name: platform-team
```

For `apply_manifest`, add `get`, `create`, `patch`, `delete` on only the kinds from section 3.4 that the person should be able to change. Bind it the same way: with a RoleBinding per namespace (option A) or a ClusterRoleBinding for all namespaces (option B). The built-in `edit` ClusterRole covers sections 3.2 to 3.4 in a namespace, but also much more (Secrets, for one): prefer a role written for kooper8.

### Step 4: verify before anyone relies on it

```bash
SA=system:serviceaccount:kooper8:kooper8

# 1. The agent may impersonate the user and each group:
kubectl auth can-i impersonate users/alice@corp.com --as=$SA
kubectl auth can-i impersonate groups/oncall      --as=$SA
kubectl auth can-i impersonate users/someone-else@corp.com --as=$SA   # expect "no"
kubectl auth can-i impersonate groups/system:masters --as=$SA         # expect "no"

# 2. The person may do the action (impersonating exactly as kooper8 will):
kubectl auth can-i patch deployments -n shop --as=alice@corp.com --as-group=oncall
# Option B (all namespaces): check across every namespace, and a few by name:
kubectl auth can-i patch deployments -A --as=alice@corp.com --as-group=oncall
kubectl auth can-i get pods --subresource=log -n payments --as=alice@corp.com --as-group=oncall
kubectl auth can-i create pods --subresource=eviction -A --as=alice@corp.com --as-group=platform-team
```

Write subresources with `--subresource`, not as `pods/eviction` or `pods/log`. `kubectl auth can-i` reads `TYPE/NAME`, so `create pods/eviction` checks creating a pod *named* `eviction` and answers `no` even when the eviction grant is in place.

Then run a **dry run** of an action from kooper8: it needs the same RBAC as the real thing and changes nothing.

### Step 5: keep the lists in sync

When someone joins or leaves on-call, update `write.impersonate.users` (and groups) **and** their RBAC. Generate both from the identity provider where you can. A person removed from the impersonation list can no longer act through kooper8 even if their RBAC remains.

---

## 5. Verifying and troubleshooting

| Error from kooper8 | Cause | Fix |
|---|---|---|
| `the agent is not allowed to impersonate "jane@example.com" (groups ["sre"]) ...` | The user or **one of the groups** is missing from the impersonation ClusterRole. On Kubernetes 1.35+ (constrained impersonation) the raw message reads `cannot impersonate-on:user-info:get` | Add the user to `write.impersonate.users` and every group to `write.impersonate.groups` |
| `"jane@example.com" is not allowed to do this: with write.mode=impersonate the agent acts as the person asking ...` | Impersonation worked, but Jane's own RBAC lacks the verb | Grant Jane (or her group) the RBAC from section 3 |
| `GKE blocks this change to a namespace it manages ...` | GKE Warden (Autopilot) denies writes to managed namespaces such as `kube-system`, whatever RBAC says | None in RBAC. Act on workloads in your own namespaces |
| `impersonation is enabled but the command has no actor` | The command reached the agent without an actor (old control plane, or a broken client) | Upgrade the control plane; actors come from the login |
| `refusing to impersonate system user/group ...` | The identity provider sent a `system:` name | Fix the identity provider's groups claim. The agent never impersonates `system:` |
| Everything is denied for one person, and the audit log shows `kooper8:<id>` | Their email is not verified in the identity provider | Verify the email. Do not bind RBAC to `kooper8:` names |
| Denied, though the person can do it with their own `kubectl` | The cluster knows them by another username (prefix, claim, IAM mapping) | Bind RBAC to the exact email kooper8 impersonates, or align the cluster's username claim (section 2) |
| `debug sessions need write.mode=direct` | Debug is not available under impersonation | Use `write.mode=direct` for debug sessions |

In the API server audit log, an impersonated request records the agent's ServiceAccount in `user` and the person in `impersonatedUser`, so every change is traceable to both.

---

## 6. Cluster-admin-equivalent impersonation (extreme care)

> **WARNING: Read this whole section before using anything in it. Do not use it by default.**
>
> Being able to impersonate **anyone** is the same as being **cluster-admin**: an identity that can impersonate any user or group can become a cluster administrator in one request. If you grant this to the kooper8 agent, then anyone who compromises the agent pod, its ServiceAccount token, or the control plane's signing key holds cluster-admin over your cluster.
>
> **Grant impersonation only where it is needed, only for the identities that need it, and for as short a time as possible.** The restricted setup in section 4 is the right answer for almost every installation.

There are two ways to end up with cluster-admin power through impersonation. Know both, so that you only ever create them on purpose.

### 6.1 Unrestricted impersonation (the agent can become anyone)

This is what you get when the `impersonate` rules have **no `resourceNames`**:

```yaml
# DANGER: cluster-admin equivalent. Do not apply unless you have decided,
# in writing, that the kooper8 agent should hold cluster-admin power.
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: kooper8-impersonate-unrestricted
  annotations:
    kooper8-danger: "cluster-admin equivalent: impersonates any user or group"
rules:
  - apiGroups: [""]
    resources: ["users", "groups", "serviceaccounts"]
    verbs: ["impersonate"]              # no resourceNames: ANY identity
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: kooper8-impersonate-unrestricted
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: kooper8-impersonate-unrestricted
subjects:
  - kind: ServiceAccount
    name: kooper8
    namespace: kooper8
```

Why this equals cluster-admin:

- the agent can impersonate group `system:masters`, which bypasses RBAC entirely;
- it can impersonate any user bound to `cluster-admin` (a break-glass account, for example);
- it can impersonate any ServiceAccount, including controllers with wide rights.

The agent's own `validateActor` refuses `system:` users and groups, and the control plane derives the actor from the login, so kooper8's code would not ask for `system:masters`. **That is not a security boundary.** Anyone who gets the agent's ServiceAccount token can send their own requests with any `Impersonate-*` header. **RBAC is the real boundary.**

The Helm chart will not render this: it refuses empty impersonation lists and `system:` entries. You would have to apply it by hand, which is deliberate.

### 6.2 Restricted impersonation of a cluster-admin person (break-glass)

The safer way to let a specific administrator act with full rights through kooper8 is to keep the agent's impersonation **restricted** and give that one person `cluster-admin`:

```yaml
# 1. The agent may impersonate exactly this administrator (keep resourceNames).
write:
  mode: impersonate
  impersonate:
    users:
      - admin-oncall@corp.com           # the verified email they log in to kooper8 with
    groups: []                          # list their groups too, or limit the claim
```

```yaml
# 2. That person holds cluster-admin. Prefer a time-limited, reviewed binding.
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: breakglass-admin-oncall
  annotations:
    kooper8-danger: "cluster-admin; remove after the incident"
    kooper8-expires: "2026-12-11T00:00:00Z"
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: cluster-admin
subjects:
  - kind: User
    apiGroup: rbac.authorization.k8s.io
    name: admin-oncall@corp.com
```

Even here, the agent holds cluster-admin power **while** it may impersonate that user. Treat the combination as a break-glass grant.

### 6.3 Rules if you do it anyway

- **Get explicit sign-off** from whoever owns cluster security, and record why.
- **Prefer 6.2 over 6.1.** Never leave `resourceNames` off `users` or `groups` on a production cluster.
- **Never** grant impersonation of `system:masters`, any `system:` user or group, or `serviceaccounts`.
- **Use a dedicated admin identity**, not a person's everyday email, and do not reuse the email of whoever happens to be logged in on the machine writing the manifests (section 2).
- **Time-box it.** Remove the binding (or the user from `write.impersonate.users`) when the incident or task ends. Put an expiry in an annotation and check it.
- **Scope the rest**: keep `write.apply` and node actions off unless needed, and prefer namespace-scoped RBAC (step 3, option A) and `write.namespaces` over all-namespace bindings where possible.
- **Watch the audit log.** Alert on any request where the impersonated user is a cluster-admin or the impersonating user is the kooper8 ServiceAccount outside an incident.
- **Rotate afterwards**: if you suspect the agent, its token or the signing key was exposed while the grant existed, treat the cluster as compromised by an admin.

In short: **give impersonation only where it is needed, name every identity explicitly, and never let the agent impersonate anyone it does not have to.**
