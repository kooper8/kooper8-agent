#!/usr/bin/env bash
# Lints the agent chart, renders the supported modes and checks that unsafe
# configurations are refused at render time.
set -euo pipefail
cd "$(dirname "$0")/.."   # the agent module
CHART=deploy/helm/kooper8-agent
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
printf -- '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n' >"$WORK/ca.crt"
printf -- '-----BEGIN PUBLIC KEY-----\nMCow\n-----END PUBLIC KEY-----\n' >"$WORK/pub.pem"
BASE=(--set clusterId=ci --set backend.url=wss://gw.example.com/agent --set backend.enrollUrl=https://gw.example.com:8444
  --set-file backend.caBundle="$WORK/ca.crt" --set-file commandSigning.publicKeys="$WORK/pub.pem" --set joinToken=op8t_x)

helm lint "$CHART" "${BASE[@]}"

ok() { # NAME ARGS...: must render
  local name=$1
  shift
  helm template t "$CHART" "${BASE[@]}" "$@" >"$WORK/out.yaml" || { echo "FAIL: $name did not render" >&2; exit 1; }
  echo "ok: $name renders"
}
refused() { # NAME MESSAGE ARGS...: must fail with MESSAGE
  local name=$1 msg=$2
  shift 2
  if helm template t "$CHART" "${BASE[@]}" "$@" >/dev/null 2>"$WORK/err"; then
    echo "FAIL: $name rendered but must be refused" >&2
    exit 1
  fi
  grep -q -- "$msg" "$WORK/err" || { echo "FAIL: $name refused for the wrong reason:" >&2; cat "$WORK/err" >&2; exit 1; }
  echo "ok: $name refused"
}

bindings() { # KIND: names of the bindings of KIND in the last render
  awk -v k="kind: $1" '$0==k{b=1;next} b&&/^  name:/{print $2;b=0}' "$WORK/out.yaml"
}
ok "read-only"
grep -q "kind: ClusterRole" "$WORK/out.yaml"
if grep -q "verbs:.*patch" "$WORK/out.yaml"; then echo "FAIL: read-only mode grants write verbs" >&2; exit 1; fi
role() { # the agent's read ClusterRole from the last render
  awk '/^kind: ClusterRole$/{r=1} r&&/^---/{exit} r' "$WORK/out.yaml" | sed -n '/name: t-read/,$p'
}
if role | grep -Eq '"(secrets|configmaps)"'; then echo "FAIL: default install can read secrets or configmaps" >&2; exit 1; fi
if grep -qF 'resources: ["pods/log"]' "$WORK/out.yaml"; then echo "FAIL: default install can read logs" >&2; exit 1; fi
grep -q 'ENABLE_LOGS, value: "false"' "$WORK/out.yaml" || { echo "FAIL: logs not off by default" >&2; exit 1; }
role | grep -q '"statefulsets"' || { echo "FAIL: built-in kinds missing from the read role" >&2; exit 1; }

ok "collect options" --set 'collect.exclude={ReplicaSet,Job}' --set collect.secretMetadata=true \
  --set 'collect.extraResources={argoproj.io/applications}'
role | grep -q '"secrets"' || { echo "FAIL: secretMetadata did not grant secrets" >&2; exit 1; }
role | grep -q '"configmaps"' && { echo "FAIL: configmaps granted without configMapMetadata" >&2; exit 1; }
role | grep -Eq '"(replicasets|jobs)"' && { echo "FAIL: excluded kinds still granted" >&2; exit 1; }
role | grep -q '"argoproj.io"' || { echo "FAIL: extra resource not granted" >&2; exit 1; }
grep -q 'COLLECT_EXTRA, value: "argoproj.io/applications"' "$WORK/out.yaml" || { echo "FAIL: COLLECT_EXTRA not passed" >&2; exit 1; }
ok "logs" --set logs.enabled=true --set-json 'logs.redactPatterns=["acme-[0-9a-f]{8}","x,y"]'
grep -qF 'resources: ["pods/log"]' "$WORK/out.yaml" || { echo "FAIL: logs.enabled did not grant pods/log" >&2; exit 1; }
bindings ClusterRoleBinding | grep -q '^t-logs$' || { echo "FAIL: no cluster-wide logs binding" >&2; exit 1; }
grep -q 'LOG_REDACT_PATTERNS, value: "acme-\[0-9a-f\]{8}\\nx,y"' "$WORK/out.yaml" || { echo "FAIL: LOG_REDACT_PATTERNS: $(grep LOG_REDACT "$WORK/out.yaml")" >&2; exit 1; }
ok "logs in namespaces" --set logs.enabled=true --set 'logs.namespaces={shop,payments}'
[ "$(bindings RoleBinding | grep -c '^t-logs$')" = 2 ] || { echo "FAIL: want a RoleBinding per log namespace" >&2; exit 1; }
bindings ClusterRoleBinding | grep -q '^t-logs$' && { echo "FAIL: namespaced logs got a ClusterRoleBinding" >&2; exit 1; }
ok "logs under impersonation" --set logs.enabled=true --set write.mode=impersonate --set 'write.impersonate.users={alice@example.com}'

refused "debug without direct writes" "needs write.mode=direct" --set write.debug.enabled=true
refused "debug under impersonation" "needs write.mode=direct" --set write.mode=impersonate --set write.impersonate.users={a} --set write.debug.enabled=true
ok "debug" --set write.mode=direct --set write.debug.enabled=true --set 'write.debug.namespaces={shop}'
grep -q 'ENABLE_DEBUG, value: "true"' "$WORK/out.yaml" || { echo "FAIL: write.debug did not set ENABLE_DEBUG" >&2; exit 1; }
grep -q 'name: t-debug' "$WORK/out.yaml" && grep -A3 'kind: RoleBinding' "$WORK/out.yaml" | grep -q 'namespace: shop' || { echo "FAIL: no debug RoleBinding in shop" >&2; exit 1; }
awk '/^# Source: kooper8-agent\/templates\/rbac-debug.yaml/{f=1;next} /^# Source:/{f=0} f' "$WORK/out.yaml" | grep -v '^\s*#' >"$WORK/debug.yaml"
grep -q "pods/ephemeralcontainers" "$WORK/debug.yaml" || { echo "FAIL: the debug RBAC was not found in the render" >&2; exit 1; }
grep -qE 'secrets|clusterroles|clusterrolebindings|"escalate"|"bind"|impersonate|pods/exec|"\*"' "$WORK/debug.yaml" && { echo "FAIL: the debug role grants more than it should" >&2; exit 1; }
grep -q 'kind: ClusterRoleBinding' "$WORK/debug.yaml" && { echo "FAIL: namespaced debug got a ClusterRoleBinding" >&2; exit 1; }
ok "write without debug" --set write.mode=direct
grep -q 'ENABLE_DEBUG, value: "false"' "$WORK/out.yaml" || { echo "FAIL: debug on by default" >&2; exit 1; }
grep -q 'rbac-debug.yaml' "$WORK/out.yaml" && { echo "FAIL: debug RBAC rendered while off" >&2; exit 1; }
ok "api server metrics" --set collect.apiServerMetrics=true
grep -qF 'nonResourceURLs: ["/metrics"]' "$WORK/out.yaml" || { echo "FAIL: collect.apiServerMetrics did not grant /metrics" >&2; exit 1; }
if grep -q "aquasecurity.github.io" "$WORK/out.yaml"; then echo "FAIL: vulnerability reports granted by default" >&2; exit 1; fi
ok "vulnerability reports" --set collect.vulnerabilityReports=true
grep -q '"aquasecurity.github.io"' "$WORK/out.yaml" || { echo "FAIL: collect.vulnerabilityReports did not grant vulnerabilityreports" >&2; exit 1; }
ok "no api server metrics"
grep -qF 'nonResourceURLs' "$WORK/out.yaml" && { echo "FAIL: /metrics granted by default" >&2; exit 1; }
ok "rbac collection" --set collect.rbac=true
grep -q 'COLLECT_RBAC, value: "true"' "$WORK/out.yaml" || { echo "FAIL: collect.rbac did not set COLLECT_RBAC" >&2; exit 1; }
grep -qF 'resources: ["roles", "clusterroles", "rolebindings", "clusterrolebindings"]' "$WORK/out.yaml" || { echo "FAIL: collect.rbac did not grant reading RBAC objects" >&2; exit 1; }
ok "no rbac collection"
grep -qF '"clusterroles"' "$WORK/out.yaml" && { echo "FAIL: RBAC objects readable by default" >&2; exit 1; }
ok "helm releases" --set collect.helmReleases=true
grep -q 'COLLECT_HELM_RELEASES, value: "true"' "$WORK/out.yaml" || { echo "FAIL: collect.helmReleases did not set COLLECT_HELM_RELEASES" >&2; exit 1; }
grep -A1 -F 'resources: ["secrets"]' "$WORK/out.yaml" | grep -qF '"list", "watch"' || { echo "FAIL: collect.helmReleases did not grant secrets list" >&2; exit 1; }
ok "helm history" --set collect.helmHistory=true
grep -q 'HELM_HISTORY, value: "true"' "$WORK/out.yaml" || { echo "FAIL: collect.helmHistory did not set HELM_HISTORY" >&2; exit 1; }
grep -A1 -F 'resources: ["secrets"]' "$WORK/out.yaml" | grep -qF '"list", "watch"' || { echo "FAIL: collect.helmHistory did not grant secrets list" >&2; exit 1; }
ok "read-only again"
grep -A1 -F 'resources: ["secrets"]' "$WORK/out.yaml" | grep -qF '"list"' && { echo "FAIL: the default install lists secrets" >&2; exit 1; }
grep -q 'ENABLE_APPLY, value: "false"' "$WORK/out.yaml" || { echo "FAIL: apply not off by default" >&2; exit 1; }
ok "apply" --set write.mode=direct --set write.apply=true
grep -q 'ENABLE_APPLY, value: "true"' "$WORK/out.yaml" || { echo "FAIL: write.apply did not set ENABLE_APPLY" >&2; exit 1; }
bindings ClusterRoleBinding | grep -q '^t-apply$' || { echo "FAIL: no cluster-wide apply binding" >&2; exit 1; }
APPLY_ROLE=$(awk '/^---/{if(hit) exit; buf=""; cr=0; next} {buf=buf $0 "\n"} /^kind: ClusterRole$/{cr=1} cr && /^  name: t-apply$/{hit=1} END{if(hit) printf "%s", buf}' "$WORK/out.yaml")
[ -n "$APPLY_ROLE" ] && grep -q "deployments" <<<"$APPLY_ROLE" || { echo "FAIL: no apply ClusterRole" >&2; exit 1; }
for forbidden in secrets roles rolebindings clusterroles clusterrolebindings namespaces nodes customresourcedefinitions mutatingwebhookconfigurations validatingwebhookconfigurations serviceaccounts; do
  if grep -v "^ *#" <<<"$APPLY_ROLE" | grep -qw "$forbidden"; then echo "FAIL: the apply role grants $forbidden" >&2; exit 1; fi
done
ok "apply in namespaces" --set write.mode=direct --set write.apply=true --set 'write.namespaces={shop}'
[ "$(bindings RoleBinding | grep -c '^t-apply$')" = 1 ] || { echo "FAIL: want a RoleBinding per apply namespace" >&2; exit 1; }
bindings ClusterRoleBinding | grep -q '^t-apply$' && { echo "FAIL: namespaced apply got a ClusterRoleBinding" >&2; exit 1; }
ok "apply under impersonation" --set write.mode=impersonate --set write.apply=true --set 'write.impersonate.users={alice@example.com}'
grep -q 'name: t-apply' "$WORK/out.yaml" && { echo "FAIL: impersonated apply granted the ServiceAccount" >&2; exit 1; }
refused "apply without writes" "write.apply needs write.mode" --set write.apply=true
if grep -qF 'resources: ["pods/log"]' "$WORK/out.yaml"; then echo "FAIL: impersonation mode granted the agent pods/log" >&2; exit 1; fi
ok "direct writes" --set write.mode=direct
writerole() { awk '/^kind: ClusterRole$/{r=1} r&&/^---/{r=0} r' "$WORK/out.yaml" | sed -n '/name: t-write/,$p'; }
for r in deployments statefulsets cronjobs pods nodes; do # contracts read every write target
  writerole | grep -A1 -F "resources: [\"$r\"]" | grep -qF '"get"' || { echo "FAIL: write role cannot get $r" >&2; exit 1; }
done
writerole | grep -A1 -F 'resources: ["replicasets"]' | grep -qF '"list"' || { echo "FAIL: rollout_undo cannot list replicasets" >&2; exit 1; }
writerole | grep -A1 -F 'resources: ["pods/eviction"]' | grep -qF '"create"' || { echo "FAIL: drain_node cannot evict" >&2; exit 1; }
writerole | grep -A1 -F 'resources: ["poddisruptionbudgets"]' | grep -qF '"list"' || { echo "FAIL: drain_node cannot list budgets" >&2; exit 1; }
ok "direct writes in namespaces" --set write.mode=direct --set 'write.namespaces={shop}'
if writerole | grep -qF 'pods/eviction'; then echo "FAIL: a namespace-limited install can drain nodes" >&2; exit 1; fi
ok "impersonation" --set write.mode=impersonate --set 'write.impersonate.users={alice@example.com}'

grep -q 'ENABLE_HELM, value: "false"' "$WORK/out.yaml" || { echo "FAIL: helm installs not off by default" >&2; exit 1; }
refused "helm without impersonation" "needs write.mode=impersonate" --set write.mode=direct --set helm.enabled=true --set 'helm.namespaces={shop}'
refused "helm without namespaces" "needs helm.namespaces" --set write.mode=impersonate --set 'write.impersonate.users={alice@example.com}' --set helm.enabled=true
ok "helm" --set write.mode=impersonate --set 'write.impersonate.users={alice@example.com}' --set helm.enabled=true \
  --set 'helm.namespaces={shop}' --set helm.credentialsSecret=helm-creds
grep -q 'ENABLE_HELM, value: "true"' "$WORK/out.yaml" || { echo "FAIL: helm.enabled did not set ENABLE_HELM" >&2; exit 1; }
grep -q 'HELM_NAMESPACES, value: "shop"' "$WORK/out.yaml" || { echo "FAIL: HELM_NAMESPACES not passed" >&2; exit 1; }
grep -q 'mountPath: /tmp' "$WORK/out.yaml" || { echo "FAIL: helm needs a writable /tmp" >&2; exit 1; }
grep -q 'secretName: helm-creds' "$WORK/out.yaml" || { echo "FAIL: helm.credentialsSecret not mounted" >&2; exit 1; }
grep -Eq 'name: t-(helm|apply|write)$' "$WORK/out.yaml" && { echo "FAIL: impersonated helm granted the ServiceAccount" >&2; exit 1; }
ok "helm namespaces from writes" --set write.mode=impersonate --set 'write.impersonate.users={alice@example.com}' --set helm.enabled=true --set 'write.namespaces={web}'
grep -q 'HELM_NAMESPACES, value: "web"' "$WORK/out.yaml" || { echo "FAIL: HELM_NAMESPACES did not default to write.namespaces" >&2; exit 1; }

# High availability: off by default; on, several replicas, a Lease and a
# journal the agent may only get and update, a PDB and spreading.
grep -q 'LEADER_ELECT' "$WORK/out.yaml" && { echo "FAIL: leader election on by default" >&2; exit 1; }
grep -q 'type: Recreate' "$WORK/out.yaml" || { echo "FAIL: a single replica must use Recreate" >&2; exit 1; }
ok "ha" --set ha.enabled=true
grep -q 'replicas: 2' "$WORK/out.yaml" || { echo "FAIL: ha did not set 2 replicas" >&2; exit 1; }
grep -q 'LEADER_ELECT, value: "true"' "$WORK/out.yaml" || { echo "FAIL: ha did not enable leader election" >&2; exit 1; }
grep -q 'kind: Lease' "$WORK/out.yaml" || { echo "FAIL: ha has no Lease" >&2; exit 1; }
grep -q 'kind: PodDisruptionBudget' "$WORK/out.yaml" || { echo "FAIL: ha has no PodDisruptionBudget" >&2; exit 1; }
grep -q 'preferredDuringSchedulingIgnoredDuringExecution' "$WORK/out.yaml" || { echo "FAIL: ha replicas not spread" >&2; exit 1; }
HA_ROLE=$(awk '/^---/{if(hit) exit; buf=""; next} {buf=buf $0 "\n"} /^  name: t-ha$/{hit=1} END{if(hit) printf "%s", buf}' "$WORK/out.yaml")
[[ $(grep -c 'resourceNames:' <<<"$HA_ROLE") == 2 ]] || { echo "FAIL: the ha Role must name its two objects" >&2; exit 1; }
grep -Eq '"(create|delete|list|watch)"' <<<"$HA_ROLE" && { echo "FAIL: the ha Role grants more than get/update" >&2; exit 1; }
ok "ha hard spreading, no PDB" --set ha.enabled=true --set ha.replicas=3 --set ha.antiAffinity=hard --set ha.podDisruptionBudget=false
grep -q 'requiredDuringSchedulingIgnoredDuringExecution' "$WORK/out.yaml" || { echo "FAIL: hard antiAffinity not required" >&2; exit 1; }
grep -q 'kind: PodDisruptionBudget' "$WORK/out.yaml" && { echo "FAIL: podDisruptionBudget=false still rendered one" >&2; exit 1; }
refused "ha with one replica" "ha.replicas >= 2" --set ha.enabled=true --set ha.replicas=1
refused "ha bad spreading" "ha.antiAffinity must be" --set ha.enabled=true --set ha.antiAffinity=always
ok "default, again"
# Metrics: off by default and no ingress; on, only the metrics port, from
# the given peers.
grep -q 'METRICS_ADDR' "$WORK/out.yaml" && { echo "FAIL: metrics on by default" >&2; exit 1; }
ok "metrics" --set metrics.enabled=true --set 'metrics.scrapeFrom[0].namespaceSelector.matchLabels.name=monitoring'
grep -q 'METRICS_ADDR, value: ":9090"' "$WORK/out.yaml" || { echo "FAIL: metrics.enabled did not set METRICS_ADDR" >&2; exit 1; }
NP=$(awk '/^kind: NetworkPolicy$/{n=1} n&&/^---/{exit} n' "$WORK/out.yaml")
grep -q 'port: 9090' <<<"$NP" && grep -q 'name: monitoring' <<<"$NP" || { echo "FAIL: metrics ingress not limited to the port and peers" >&2; exit 1; }

refused "bad cluster id" "clusterId is required" --set clusterId=Not_Valid
refused "plain ws backend" "must start with wss://" --set backend.url=ws://gw.example.com/agent
refused "http enrollment" "must start with https://" --set backend.enrollUrl=http://gw.example.com
: >"$WORK/empty"
refused "no signing key" "commandSigning.publicKeys" --set-file commandSigning.publicKeys="$WORK/empty"
refused "unknown write mode" "write.mode must be one of" --set write.mode=all
refused "unrestricted impersonation" "unrestricted impersonation is cluster-admin" --set write.mode=impersonate
refused "system impersonation" "refusing to allow impersonation" --set write.mode=impersonate --set 'write.impersonate.groups={system:masters}'
refused "bad log namespace" "is not a DNS-1123 label" --set logs.enabled=true --set 'logs.namespaces={Bad_NS}'
refused "bad extra resource" "is not group/resource" --set 'collect.extraResources={secrets}'
refused "extra resource with a path" "is not group/resource" --set 'collect.extraResources={argoproj.io/applications/status}'

# Hardening (WS2.5), in the default install and with every tier at once:
# the pod and container security context, and nothing docs/rbac.md says is
# never granted.
hardened() { # NAME ARGS...
  local name=$1
  shift
  ok "$name" "$@"
  # Without comments: they may name what is never granted.
  sed -e '/^[[:space:]]*#/d' -e 's/[[:space:]]#.*$//' "$WORK/out.yaml" >"$WORK/out.yaml.tmp"
  mv "$WORK/out.yaml.tmp" "$WORK/out.yaml"
  for want in 'runAsNonRoot: true' 'runAsUser: 65532' 'seccompProfile: \{ type: RuntimeDefault \}' 'allowPrivilegeEscalation: false' \
    'readOnlyRootFilesystem: true' 'capabilities: { drop: \["ALL"\] }'; do
    grep -Eq "^ +$want" "$WORK/out.yaml" || { echo "FAIL: $name: no '$want'" >&2; exit 1; }
  done
  for bad in 'privileged: true' 'hostNetwork: true' 'hostPID: true' 'hostIPC: true' 'hostPath:' 'add: \[' \
    'pods/exec' 'pods/portforward' 'pods/proxy' 'nodes/proxy' 'services/proxy' '"escalate"' '"bind"' \
    'resources: \["\*"\]' 'verbs: \["\*"\]' 'apiGroups: \["\*"\]' \
    'customresourcedefinitions' 'mutatingwebhookconfigurations' 'validatingwebhookconfigurations'; do
    if grep -Eq "$bad" "$WORK/out.yaml"; then echo "FAIL: $name renders '$bad'" >&2; grep -En "$bad" "$WORK/out.yaml" >&2; exit 1; fi
  done
  # Writes to RBAC objects only with debug sessions (their own grants).
  if [[ "$*" != *debug.enabled=true* ]] && grep -Eq 'resources: \["roles", "rolebindings"\]' "$WORK/out.yaml"; then
    echo "FAIL: $name grants Roles without debug sessions" >&2
    exit 1
  fi
  echo "ok: $name is hardened"
}
hardened "hardening, default install"
hardened "hardening, every tier" --set write.mode=direct --set write.apply=true --set write.debug.enabled=true \
  --set logs.enabled=true --set collect.configMapMetadata=true --set collect.secretMetadata=true \
  --set collect.helmReleases=true --set collect.helmHistory=true --set collect.rbac=true \
  --set collect.apiServerMetrics=true --set collect.vulnerabilityReports=true
hardened "hardening, HA and metrics" --set ha.enabled=true --set metrics.enabled=true
hardened "hardening, impersonation and Helm" --set write.mode=impersonate --set 'write.impersonate.groups={kooper8:operators}' \
  --set helm.enabled=true --set 'helm.namespaces={shop}'

# The image: distroless static, non-root user, no shell stage at run time.
grep -q '^FROM gcr.io/distroless/static-debian12:nonroot$' Dockerfile || { echo "FAIL: the image is not distroless static nonroot" >&2; exit 1; }
grep -q '^USER 65532:65532$' Dockerfile || { echo "FAIL: the image does not run as 65532" >&2; exit 1; }
echo "ok: the image is distroless, non-root"

echo "agent chart checks passed"
