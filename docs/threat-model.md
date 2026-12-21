# kooper8 agent: threat model

What the agent protects, where the trust boundaries are, which attackers we
consider, and what stops each of them. Every mitigation names where it lives,
so it can be checked in the code. Where a mitigation stops, this document
says so.

## System in one paragraph

The agent runs in your cluster (namespace `kooper8`, one Deployment). It
watches the Kubernetes API and streams pruned summaries of objects, metrics
and events to the kooper8 control plane over one **outbound** websocket with
mutual TLS. If you turn writes on, it also runs **commands** the control
plane sends: allowlisted actions such as scale, restart and roll back, each
signed with an Ed25519 key that you pin in the chart. People and AI agents
propose changes in the control plane. A change becomes a command only after
a dry run, the guardrails, approval when required, and signing.

## Assets

| Asset | Where | Why it matters |
|---|---|---|
| Cluster control | Kubernetes API, through the agent's ServiceAccount or impersonation | Whoever drives the agent's writes changes your workloads |
| Secret and ConfigMap values, env vars, logs | In the cluster | Credentials and personal data must not leave the cluster |
| Agent's client key and certificate | Secret `kooper8-credentials` (generated in the cluster) | Lets a process pose as your cluster to the control plane |
| Join token | Secret, used once at enrollment | Exchanged once for the first certificate |
| Command-signing public keys | Chart value `commandSigning.publicKeys` | Decide which commands the agent accepts |
| Command-signing private keys | Control plane: Vault/OpenBao Transit or AWS KMS | Signing any command for your cluster |
| Audit log | Control plane, hash-chained | Proof of who did what |

## Trust boundaries

```
 ┌───────────── your cluster ─────────────┐        ┌──────── kooper8 control plane ────────┐
 │  Kubernetes API ◄── agent (non-root)   │  wss   │ gateway ─ API ─ plans/guardrails    │
 │   (RBAC per tier)    │  verifies every ├───────►│   │         │                       │
 │                      │  command        │ mTLS,  │ signer (Vault/KMS)   audit log      │
 │  workloads, Secrets  │                 │ out-   │   ▲                                 │
 │  (never read unless  │                 │ bound  │ people (console, Slack, CLI)        │
 │   a tier says so)    │                 │ only   │ AI agents (MCP, scoped identities)  │
 └────────────────────────────────────────┘        └─────────────────────────────────────┘
```

1. **Cluster ↔ agent.** The agent holds exactly the RBAC its tiers grant
   ([rbac.md](rbac.md)). By default that is read-only, with no Secrets,
   ConfigMaps, logs, exec or port-forward.
2. **Agent ↔ control plane.** The network path is untrusted. TLS 1.3 with
   mutual authentication, and the agent trusts only the pinned control plane
   CA, not the system roots. The agent dials out; nothing dials in.
3. **Control plane ↔ the commands it sends.** The agent does not trust the
   control plane's *transport*: commands must carry a valid signature from a
   pinned key. It does trust a validly signed command, within its local
   policy. The local policy (the tiers, namespaces, actions and replica caps
   set in the chart) bounds even a fully compromised control plane.
4. **People and AI agents ↔ the control plane.** Authenticated, authorised by
   role, every write audited. AI agents are separate principals: scoped,
   rate-limited, never more than their owner's role. They cannot approve; an
   agent may run only its own plan, and only after a person approved it.

## Attackers and mitigations

### A1. Network attacker between the cluster and kooper8

Can see and tamper with traffic, but holds no keys.

- **TLS 1.3 with mTLS, pinned CA.** A forged server certificate fails
  (`backend.caBundle`; `internal/transport`).
- **Signed commands.** Even a man in the middle with a valid TLS session
  cannot forge a command: Ed25519 (or Ed25519ph) over the exact payload, verified against
  the pinned public keys (`internal/commands/verify.go`).
- **Replay.** Every command carries a nonce, its cluster ID, and issue and
  expiry times. The control plane issues commands with a 60-second lifetime.
  The agent refuses any lifetime over 5 minutes (30 s clock skew), any nonce
  it has seen, any command for another cluster, and any command issued before
  the agent started (its nonce cache does not survive restarts).
  (`verify.go`; tested with replayed, expired, forged and other-cluster
  commands.)
- **No inbound port.** The agent exposes no API. Its NetworkPolicy allows
  no ingress, and egress only to DNS and the TCP ports in
  `networkPolicy.egressPorts`. Those are ports, not hosts: to pin
  destinations, add your own policy or an egress gateway.

### A2. Compromised or malicious control plane, or a stolen signing key

The most powerful outside attacker: it can sign commands.

- **Local policy is the ceiling.** The agent runs only allowlisted actions,
  and only those of the tiers you enabled, in the namespaces you set
  (`write.namespaces`), with replica caps (`write.maxReplicas`). It refuses
  unknown fields. With `write.mode: none` (the default), no signature makes
  it write anything.
- **Impersonation mode.** With `write.mode: impersonate`, actions run as the
  requesting person through Kubernetes impersonation. Your RBAC decides, and
  your API server's audit log names the real user. The agent may impersonate
  only the users and groups you list. Unrestricted impersonation would equal
  cluster-admin, so the chart and the agent refuse `system:*`.
- **No exec, no port-forward, ever.** No action reads Secret or ConfigMap
  values (`apply_manifest` refuses Secrets, RBAC, webhooks, CRDs, Namespaces
  and pod specs that reach the node).
- **What it does not stop:** within the enabled tiers, a validly signed
  command runs. If you enable `write.mode: direct` with `apply_manifest` in
  every namespace, a stolen key can change any Deployment there. Choose
  tiers and namespaces for that worst case. Keep signing keys in Vault or
  KMS, where the control plane never sees them.

### A3. Compromised AI agent or prompt injection

An AI client using kooper8 over MCP is tricked, for example by text in a pod's
logs or annotations, into proposing harmful changes.

- **Proposals only.** The MCP server has no tool to approve, execute or
  revert, or to open a debug session. A test calls every tool and fails on
  any write other than plans, investigations and log reads
  (kooper8-cli `internal/mcp/contract_test.go`).
- **Scoped identity.** An agent identity has its own token, an owner, a role
  ceiling (operator at most), and a scope of clusters, namespaces and
  actions. Every refusal is audited. Pace and open-plan limits apply, and a
  kill switch disables every agent at once.
- **Policy.** Guardrails see `principal.type`. The defaults make agents
  read-only in `environment=prod` clusters and block large replica jumps,
  `:latest` images and destructive deletes.
- **A person decides.** A plan an agent proposes cannot be approved by the
  agent, or with any API token of its owner. Its owner may approve it only
  signed in to the console or Slack, and by default only on clusters an admin
  marked as non-production. Everywhere else, and everywhere when the
  organization chooses `never`, it takes a second person. With `always`, one
  person whose console session is stolen can both propose and approve.
- **Cluster text is data.** Tool results are marked as data, and the server
  never acts on their content.

### A4. Attacker with access to the agent's namespace

Can read Secrets in `kooper8`, or exec into the agent pod if their RBAC allows.

- **They get the agent's identity.** The client key in `kooper8-credentials`
  lets them connect as your cluster: they can send false state, and run any
  command signed for this cluster. They cannot forge commands. Treat the
  `kooper8` namespace like any namespace holding credentials, and grant no one
  access to it who should not drive the agent.
- **Short-lived certificates** (24 h, renewed by the agent). Revoking the
  cluster in the console locks it out at the next renewal or reconnect.
- **The image is minimal:** distroless static, no shell, no package manager,
  non-root (65532), read-only root filesystem, all capabilities dropped,
  seccomp `RuntimeDefault`, no privilege escalation. The agent's Role can
  read and update only its own credentials Secret, by name.

### A5. Malicious workload in the cluster

Tries to get its data, or instructions, out through the agent.

- **Allowlisted summaries.** Objects are pruned in the informer before they
  are cached: env, args, command, probes, volumes and unknown annotations
  never enter memory. Tests plant secrets in every usual hiding place and
  check that neither the cache nor the wire carries them
  (`internal/collector`).
- **Logs are opt-in** (`logs.enabled`). Reads are on request, one container
  at a time, at most 256 KiB, and redacted in the agent before they leave.
  Redaction is a net, not a guarantee: a secret printed bare, with nothing
  marking it, cannot be recognised.
- **Injected text** in names, events or logs reaches the control plane and
  any AI model as data, marked as such. It cannot become a command: commands
  only come signed from the control plane, after a person decides.

### A6. Supply-chain attacker

Tampers with the image or the chart between our build and your cluster.

- **Signed releases.** The image and the OCI chart are signed with cosign
  (keyless; the certificate names this repository's release workflow and
  tag). The chart pins the image by digest.
- **SBOM and SLSA provenance.** Each GitHub release carries the image's
  SBOM. The same workflow attests the SBOM and provenance for releases made
  while the repository is public.
- **Secret scanning** (gitleaks) runs over the whole history on every push.
- **Verify before installing.** See "Verify a release" in the README.

## Defaults

| Setting | Default | Why |
|---|---|---|
| `write.mode` | `none` | Read-only until you choose a write tier |
| `logs.enabled` | `false` | Logs can hold personal data |
| `collect.*Metadata`, `helmReleases`, `helmHistory`, `rbac` | `false` | They need `list` on Secrets or map your permissions |
| `write.debug.enabled` | `false` | Lets the agent add a container to pods |
| `networkPolicy.enabled` | `true` | No ingress; egress to DNS and the listed ports only |
| `backend.url` | `wss://` only | No plaintext |

## Out of scope

- A compromised Kubernetes API server, node or container runtime. The agent
  runs on them and cannot defend against them.
- Cluster administrators. They can change the agent's RBAC and values.
- The security of the workloads kooper8 observes.

## Known limitations

- The nonce cache is in memory. Replay protection across restarts relies on
  rejecting commands issued before the agent started. With `ha.enabled`,
  only the leader verifies and executes, a new leader rejects commands
  issued before it took the lease, and each accepted command is journaled
  (ConfigMap `<release>-commands`) before it runs, so a new leader never
  runs it again.
- RBAC cannot grant metadata-only reads. The Secret-metadata, Helm-release
  and Helm-history tiers can read Secret values in principle, and the agent
  drops them in code. That is why they are off by default.
- Debug sessions need the agent to create Roles and RoleBindings in their
  namespaces. Kubernetes allows that only with permissions the agent already
  holds, and the agent's code limits itself to its `kooper8-debug-*` grants.
  Enable them only where a shell beside a pod is acceptable.
