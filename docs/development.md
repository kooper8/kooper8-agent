# Developing the agent

The agent builds against [oper8-protocol](https://github.com/oper8-live/oper8-protocol) from a sibling folder (a `replace` in `go.mod`), so clone both side by side:

```bash
git clone https://github.com/oper8-live/oper8-agent.git
git clone https://github.com/oper8-live/oper8-protocol.git
cd oper8-agent
```

## Layout

| Path | What |
|---|---|
| `cmd/agent` | Entry point: loads config, starts the collector, enrollment, health server and transport |
| `internal/config` | Reads every setting from the environment ([reference](configuration.md)) |
| `internal/collector` | Informers, collection profiles, pruning and summaries |
| `internal/transport` | Outbound mTLS websocket client and its bounded outbox |
| `internal/enroll` | Join-token enrollment, certificate renewal, credential store |
| `internal/commands` | Signature, freshness and replay checks, local policy, allowlisted actions |
| `deploy/helm/oper8-agent` | The Helm chart |
| `deploy/manifests` | Plain manifests generated from the chart by `scripts/manifests.sh` |

## Build and test

```bash
go vet ./... && go test ./...      # unit tests, including the command verifier and the collector's pruning
scripts/helm-test.sh               # chart lint, renders, and the refusals of unsafe values
docker build --build-context protocol=../oper8-protocol -t oper8-agent:dev .
```

CI runs the same, plus gofmt, golangci-lint (import order and testify usage, see `.golangci.yml`), govulncheck, and checks that `deploy/manifests` (`scripts/manifests.sh --check`) and `rbac.md` (`scripts/rbac-doc.py --check`) match the chart:

- `.github/workflows/pull-request.yml` runs on every pull request against main. It also runs the tests with `-race`, and builds no image.
- `.github/workflows/ci.yml` runs after a merge to main. It builds the image only once lint, tests, govulncheck and the chart checks have passed.

End-to-end tests (enrollment, every signed action, HA failover with a replay
attempt, impersonation, a 10-minute gateway outage, a 2,000-pod footprint)
run on kind from the control plane's CI, against this repository's chart and
image, on Kubernetes 1.26 to the latest. They need the control plane, so they
do not run here.

## Run your build against a control plane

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
docker build --build-context protocol=../oper8-protocol -t ghcr.io/oper8-live/oper8-agent:dev .
kind load docker-image ghcr.io/oper8-live/oper8-agent:dev --name oper8-dev
#   minikube: minikube image load ghcr.io/oper8-live/oper8-agent:dev

# the console's install command, with this repository's chart and your image:
helm upgrade --install oper8 deploy/helm/oper8-agent -n oper8 --create-namespace -f values-prod.yaml \
  --set image.tag=dev --set image.pullPolicy=Never
```

`values-prod.yaml` is the values block from the install command. After a code change: rebuild, `kind load` (or `minikube image load`) again, then `kubectl -n oper8 rollout restart deploy/oper8`. The tag stays `dev`, so the cluster won't notice a rebuilt image until the pod restarts.

If the pod is stuck in `ImagePullBackOff` with `pull access denied` for `docker.io/...`, the image is in your Mac's Docker but not in the cluster. kind and minikube run their own container runtime and can't see your Docker's images, so the kubelet tried to pull from a registry instead. Load the image (`kind load docker-image …` or `minikube image load …`), check that it's there (`minikube image ls | grep oper8`), then `kubectl -n oper8 delete pod -l app.kubernetes.io/name=oper8-agent`. With minikube you can also build straight into the cluster's runtime: `eval $(minikube docker-env) && docker build --build-context protocol=../oper8-protocol -t ghcr.io/oper8-live/oper8-agent:dev .`. Use the same repository and tag in the build, the load and the Helm values: if `image.repository` is set to something else, the kubelet looks for an image that was never loaded.

To test `write.mode=impersonate` against a control plane in dev mode (no Clerk), allow the dev caller's Kubernetes name and give it RBAC. Dev mode has no verified email, so the user is `oper8:dev` (`oper8:dev:<name>` with `X-Dev-User: <name>`), with no groups:

```bash
helm upgrade oper8 deploy/helm/oper8-agent -n oper8 --reuse-values \
  --set write.mode=impersonate --set 'write.impersonate.users={oper8:dev}'
kubectl create clusterrolebinding oper8-dev-edit --clusterrole=edit --user=oper8:dev
```

Never bind RBAC to `oper8:` names on a real cluster. [`deploy-runbook.md`](deploy-runbook.md) (5.3, 6.3) covers impersonation with a real identity provider. [`impersonation.md`](impersonation.md) lists every operation that runs impersonated, the RBAC each needs, and the risks of wider grants.

oper8 team members can also run a control plane locally; see the oper8-controlplane repository.
