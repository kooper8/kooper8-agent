package commands

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/oper8-live/oper8-protocol/protocol"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func TestHelmUpgradeLifecycle(t *testing.T) {
	v1 := chartArchive(t, "shop", "1.0.0", map[string]string{"deploy.yaml": deployTpl, "service.yaml": serviceTpl}, nil)
	live := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "apps/v1", "kind": "Deployment",
		"metadata": map[string]any{"name": "shop", "namespace": "web"}, "spec": map[string]any{"replicas": int64(3)},
	}}
	f := newHelmFixture(t, Policy{HelmNamespaces: []string{"web"}}, v1, live)

	res := f.priv(upgradePayload(true, `{"replicaCount":5}`, nil))
	require.False(t, res.OK, "upgrading a missing release")
	require.Contains(t, res.Error, "install it instead", "upgrading a missing release")
	install := installPayload(false, `{"replicaCount":3,"image":{"tag":"1.0"}}`)
	mutationOf(t, f.priv(install))

	// A change of values only: the release's own chart, nothing fetched.
	f.e.Charts = nil
	reuse := map[string]string{protocol.HelmReuseValues: "true"}
	m := mutationOf(t, f.priv(upgradePayload(true, `{"replicaCount":5}`, reuse)))
	h := m.Helm
	assert.True(t, m.DryRun, "dry run")
	assert.Equal(t, 2, h.Revision)
	assert.Equal(t, 1, h.PreviousRevision)
	assert.Equal(t, "1.0.0", h.PreviousVersion)
	assert.Equal(t, "1.0.0", h.Version)
	got := changes(h)
	assert.Equal(t, protocol.HelmChangeUpdate, got["Deployment/shop"])
	assert.Equal(t, protocol.HelmChangeUpdate, got["Service/shop"])
	for _, o := range h.Objects {
		require.True(t, o.Verified, "not verified: %+v", o)
	}
	require.Equal(t, []string{"replicaCount"}, h.ValuesChanged, "image.tag is kept by reuse")
	rel, _ := f.cfg.Releases.Last("shop")
	require.Equal(t, 1, rel.Version, "a dry run stored a revision")

	// Stale: the revision moved, or the objects differ.
	stale := map[string]string{protocol.HelmReuseValues: "true", protocol.HelmExpectRevision: "7", protocol.HelmExpectObjects: h.ObjectsDigest}
	res = f.priv(upgradePayload(false, `{"replicaCount":5}`, stale))
	require.False(t, res.OK, "stale revision")
	require.Contains(t, res.Error, protocol.PreconditionFailed, "stale revision")
	stale[protocol.HelmExpectRevision], stale[protocol.HelmExpectObjects] = "1", "sha256:"+strings.Repeat("0", 64)
	res = f.priv(upgradePayload(false, `{"replicaCount":5}`, stale))
	require.False(t, res.OK, "stale objects")
	require.Contains(t, res.Error, protocol.PreconditionFailed, "stale objects")

	ok := map[string]string{protocol.HelmReuseValues: "true", protocol.HelmExpectRevision: "1", protocol.HelmExpectObjects: h.ObjectsDigest}
	p := upgradePayload(false, `{"replicaCount":5}`, ok)
	p.Plan = "pl_up:abc"
	m = mutationOf(t, f.priv(p))
	assert.False(t, m.DryRun, "upgrade")
	assert.Equal(t, 2, m.Helm.Revision)
	assert.Equal(t, "deployed", m.Helm.Status)
	rel, err := f.cfg.Releases.Last("shop")
	require.NoError(t, err)
	assert.Equal(t, 2, rel.Version)
	assert.Equal(t, "pl_up", rel.Labels["oper8.dev/plan"])
	assert.Contains(t, rel.Info.Description, "pl_up")
	b, _ := json.Marshal(rel.Config)
	assert.Contains(t, string(b), `"replicaCount":5`, "reused values")
	assert.Contains(t, string(b), `"tag":"1.0"`, "reused values")

	// A new chart version without the Service: it is deleted.
	v2 := chartArchive(t, "shop", "1.1.0", map[string]string{"deploy.yaml": deployTpl}, nil)
	f.e.Charts = staticFetcher{v2}
	src := map[string]string{
		protocol.HelmSource: protocol.HelmSourceRepo, protocol.HelmChart: "shop", protocol.HelmVersion: "1.1.0",
		protocol.HelmChartURL: "https://charts.example.com/shop-1.1.0.tgz", protocol.HelmChartDigest: testChartDigest,
	}
	m = mutationOf(t, f.priv(upgradePayload(true, "", src)))
	h = m.Helm
	got = changes(h)
	assert.Equal(t, protocol.HelmChangeUpdate, got["Deployment/shop"], "new chart changes")
	assert.Equal(t, protocol.HelmChangeDelete, got["Service/shop"], "new chart changes")
	assert.Len(t, got, 2, "new chart changes")
	assert.Equal(t, "1.0.0", h.PreviousVersion, "new chart")
	assert.Equal(t, "1.1.0", h.Version, "new chart")
	assert.Contains(t, m.Message, "from chart shop 1.0.0", "new chart")
	// Without reuse the values are replaced: back to the chart's defaults.
	assert.Contains(t, h.ValuesChanged, "replicaCount", "reset values changed")
	assert.Contains(t, h.ValuesChanged, "image.tag", "reset values changed")
}

func TestValuesChanged(t *testing.T) {
	before := map[string]any{"image": map[string]any{"repository": "bitnami/nginx", "tag": "1.19"}, "replicas": float64(2), "same": "x"}
	after := map[string]any{"image": map[string]any{"repository": "bitnamilegacy/nginx", "tag": "1.19"}, "replicas": json.Number("2"), "same": "x", "new": true}
	require.Equal(t, []string{"image.repository", "new"}, valuesChanged(before, after))
}

func upgradePayload(dryRun bool, values string, params map[string]string) protocol.CommandPayload {
	p := payload(protocol.ActionHelmUpgrade, "web", "shop")
	p.Actor = &protocol.Actor{User: "alice@corp.com", Groups: []string{"oncall"}}
	p.DryRun, p.Params = dryRun, params
	if values != "" {
		p.Manifest = json.RawMessage(values)
	}
	return p
}

func changes(h *protocol.HelmReport) map[string]string {
	out := map[string]string{}
	for _, o := range h.Objects {
		out[o.Kind+"/"+o.Name] = o.Change
	}
	return out
}
