#!/usr/bin/env bash
# Publish the agent: its container image, then its Helm chart as an OCI
# artifact whose default image is that image, pinned by digest.
#
#   REGISTRY=ghcr.io/acme VERSION=0.3.0 scripts/release.sh
#
# The chart lands at oci://$REGISTRY/charts/kooper8-agent, version $VERSION;
# the control plane names it with AGENT_CHART and AGENT_CHART_VERSION.
#
#   PUSH_IMAGE=0   do not build or push the image (IMAGE_DIGEST pins it if set)
#   PLATFORMS      image platforms, e.g. linux/amd64 (default: the builder's own;
#                  set it when releasing from a non-amd64 machine)
#   PLAIN_HTTP=1   the registry speaks plain HTTP (a local registry)
#
# Log in first (docker login, helm registry login). Signing with cosign is
# the release workflow's job (.github/workflows/release.yml).
set -euo pipefail
cd "$(dirname "$0")/.."

: "${REGISTRY:?set REGISTRY, e.g. ghcr.io/acme}"
: "${VERSION:?set VERSION, e.g. 0.3.0}"
VERSION=${VERSION#v}
[[ $VERSION =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || { echo "VERSION must be semver, got $VERSION" >&2; exit 1; }
REGISTRY=${REGISTRY%/}
IMAGE="$REGISTRY/kooper8-agent"
plain=()
[[ ${PLAIN_HTTP:-0} == 1 ]] && plain=(--plain-http)

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

digest=${IMAGE_DIGEST:-}
if [[ ${PUSH_IMAGE:-1} != 0 ]]; then
  echo "== image $IMAGE:$VERSION"
  platform=()
  [[ -n ${PLATFORMS:-} ]] && platform=(--platform "$PLATFORMS")
  docker buildx build "${platform[@]}" -t "$IMAGE:$VERSION" \
    --build-context protocol="${PROTOCOL_DIR:-../kooper8-protocol}" \
    --metadata-file "$work/meta.json" --push .
  digest=$(jq -r '."containerimage.digest"' "$work/meta.json")
fi
[[ -z $digest || $digest =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "bad image digest: $digest" >&2; exit 1; }

echo "== chart $VERSION"
chart="$work/kooper8-agent"
cp -R deploy/helm/kooper8-agent "$chart"
# replace FILE OLD NEW: exactly one line equals OLD.
replace() {
  [[ $(grep -cxF -- "$2" "$1") == 1 ]] || { echo "$1: expected one line '$2'" >&2; exit 1; }
  OLD="$2" NEW="$3" perl -0pi -e 's/^\Q$ENV{OLD}\E$/$ENV{NEW}/m' "$1"
}
replace "$chart/Chart.yaml" "version: $(sed -n 's/^version: //p' "$chart/Chart.yaml")" "version: $VERSION"
replace "$chart/Chart.yaml" "appVersion: $(sed -n 's/^appVersion: //p' "$chart/Chart.yaml")" "appVersion: \"$VERSION\""
replace "$chart/values.yaml" "  repository: ghcr.io/kooper8/kooper8-agent" "  repository: $IMAGE"
if [[ -n $digest ]]; then
  replace "$chart/values.yaml" '  digest: ""     # set in production: sha256:...' "  digest: \"$digest\""
fi
lint=$(helm lint "$chart" 2>&1) || { echo "$lint" >&2; exit 1; }
helm package "$chart" -d "$work" >/dev/null
out=$(helm push "$work/kooper8-agent-$VERSION.tgz" "oci://$REGISTRY/charts" "${plain[@]}" 2>&1) || { echo "$out" >&2; exit 1; }
chart_digest=$(sed -n 's/^Digest: //p' <<<"$out")
# Signing and attestation need it; fail here, not three steps later.
[[ $chart_digest =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "no chart digest in helm push output:" >&2; echo "$out" >&2; exit 1; }

echo "chart=oci://$REGISTRY/charts/kooper8-agent"
echo "version=$VERSION"
echo "chart_digest=$chart_digest"
echo "image=$IMAGE${digest:+@$digest}"
if [[ -n ${GITHUB_OUTPUT:-} ]]; then
  # chart_ref: the chart's repository without oci://, for attestations.
  printf 'chart=%s\nchart_ref=%s\nversion=%s\nchart_digest=%s\nimage=%s\nimage_digest=%s\n' \
    "oci://$REGISTRY/charts/kooper8-agent" "$REGISTRY/charts/kooper8-agent" "$VERSION" "$chart_digest" "$IMAGE" "$digest" >>"$GITHUB_OUTPUT"
fi
