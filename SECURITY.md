# Security policy

The kooper8 agent runs inside your Kubernetes cluster, so a flaw in it is a
flaw in your cluster. Thank you for reporting one.

## Reporting a vulnerability

Report it privately: on this repository's **Security** tab, choose
**Report a vulnerability**, or email
[security@kooper8.dev](mailto:security@kooper8.dev). Please do not open a
public issue, discussion or pull request for a security problem.

Include what you can:

- The agent version (`image` tag or digest, or the chart version) and the
  Kubernetes version.
- The chart values that matter (write mode, enabled tiers). Leave out the
  join token and every key.
- Steps to reproduce, and what an attacker gains: what they must already
  control, and what they can do afterwards.

What happens next:

- We acknowledge the report within 3 business days.
- Within 10 business days we give a first assessment: severity, whether we
  can reproduce it, and a plan.
- We fix confirmed vulnerabilities in a new release and publish a GitHub
  security advisory with credit, if you want it. For a severe issue we aim
  to release within 30 days, and we agree the disclosure date with you.

We will not take legal action against research done in good faith that stays
within this policy. That means testing only against clusters and kooper8
accounts you own, never reading or changing other people's data, and giving
us reasonable time to fix before you disclose.

## Supported versions

Security fixes go into the latest release. Upgrade to it: the chart is
installed with `helm upgrade` and keeps your values.

## Scope

In scope: this repository, meaning the agent, its Helm chart and manifests,
its container image and its release pipeline. Also its wire protocol
([kooper8-protocol](https://github.com/kooper8/kooper8-protocol)).

Report flaws in the hosted control plane (kooper8.dev) the same way. They are
in scope, but its code is not in this repository.

Especially interesting:

- Running a command the control plane did not sign, or replaying one.
- Getting the agent to act outside its configured tier, namespaces, actions
  or replica limits.
- Data leaving the cluster that the documentation says never does: Secret or
  ConfigMap values, environment variables, unredacted log content.
- Privilege escalation through the agent's ServiceAccount, impersonation or
  debug grants.
- Weaknesses in enrollment, certificates or the release signatures.

## How to verify what you run

- Releases are signed with cosign (keyless) and carry an SBOM; those made
  while the repository is public also carry SLSA build provenance. See "Verify a release" in the [README](README.md).
- The agent's exact RBAC for every tier is in [docs/rbac.md](docs/rbac.md).
- What the agent defends against, and what it does not, is in
  [docs/threat-model.md](docs/threat-model.md).
