# Plain manifests

For clusters where Helm is not an option. **These files are generated from
the Helm chart** (`scripts/manifests.sh`; CI fails if they drift), so they
carry the same RBAC, hardening and network policy as a chart install.

| File | What it installs |
|---|---|
| `oper8-agent.yaml` | The read-only agent (the default; start here) |
| `optional/oper8-agent-write-direct.yaml` | Writes as the agent's own ServiceAccount. Use **instead of** `oper8-agent.yaml` |
| `optional/oper8-agent-write-impersonate.yaml` | Writes as the requesting person. Use **instead of** `oper8-agent.yaml`, after replacing the example user and group |

Before applying:

1. Replace every `CHANGE-ME` and `example.com` value: the cluster ID, the
   gateway and enroll URLs, the control plane CA bundle and the command
   signing public key(s), all printed by the console's Add cluster page.
2. Create the namespace and the join token Secret:
   `kubectl create namespace oper8`, then
   `kubectl -n oper8 create secret generic oper8-join --from-literal=token=<join token>`.
   The token is single-use; the files never hold it.
3. `kubectl apply -f oper8-agent.yaml`.

For anything else (HA, metrics, logs, debug, apply), use the Helm chart:
`helm template` it with your values if you need plain YAML.
