package commands

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/kooper8/kooper8-protocol/protocol"
)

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

func TestHelmUpgradeLifecycle(t *testing.T) {
	v1 := chartArchive(t, "shop", "1.0.0", map[string]string{"deploy.yaml": deployTpl, "service.yaml": serviceTpl}, nil)
	live := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "apps/v1", "kind": "Deployment",
		"metadata": map[string]any{"name": "shop", "namespace": "web"}, "spec": map[string]any{"replicas": int64(3)},
	}}
	f := newHelmFixture(t, Policy{HelmNamespaces: []string{"web"}}, v1, live)

	if res := f.priv(upgradePayload(true, `{"replicaCount":5}`, nil)); res.OK || !strings.Contains(res.Error, "install it instead") {
		t.Fatalf("upgrading a missing release: %+v", res)
	}
	install := installPayload(false, `{"replicaCount":3,"image":{"tag":"1.0"}}`)
	mutationOf(t, f.priv(install))

	// A change of values only: the release's own chart, nothing fetched.
	f.e.Charts = nil
	reuse := map[string]string{protocol.HelmReuseValues: "true"}
	m := mutationOf(t, f.priv(upgradePayload(true, `{"replicaCount":5}`, reuse)))
	h := m.Helm
	if !m.DryRun || h.Revision != 2 || h.PreviousRevision != 1 || h.PreviousVersion != "1.0.0" || h.Version != "1.0.0" {
		t.Fatalf("dry run: %+v", h)
	}
	if got := changes(h); got["Deployment/shop"] != protocol.HelmChangeUpdate || got["Service/shop"] != protocol.HelmChangeUpdate {
		t.Fatalf("changes: %+v", got)
	}
	for _, o := range h.Objects {
		if !o.Verified {
			t.Fatalf("not verified: %+v", o)
		}
	}
	if !slices.Equal(h.ValuesChanged, []string{"replicaCount"}) {
		t.Fatalf("values changed: %v (image.tag is kept by reuse)", h.ValuesChanged)
	}
	if rel, _ := f.cfg.Releases.Last("shop"); rel.Version != 1 {
		t.Fatalf("a dry run stored revision %d", rel.Version)
	}

	// Stale: the revision moved, or the objects differ.
	stale := map[string]string{protocol.HelmReuseValues: "true", protocol.HelmExpectRevision: "7", protocol.HelmExpectObjects: h.ObjectsDigest}
	if res := f.priv(upgradePayload(false, `{"replicaCount":5}`, stale)); res.OK || !strings.Contains(res.Error, protocol.PreconditionFailed) {
		t.Fatalf("stale revision: %+v", res)
	}
	stale[protocol.HelmExpectRevision], stale[protocol.HelmExpectObjects] = "1", "sha256:"+strings.Repeat("0", 64)
	if res := f.priv(upgradePayload(false, `{"replicaCount":5}`, stale)); res.OK || !strings.Contains(res.Error, protocol.PreconditionFailed) {
		t.Fatalf("stale objects: %+v", res)
	}

	ok := map[string]string{protocol.HelmReuseValues: "true", protocol.HelmExpectRevision: "1", protocol.HelmExpectObjects: h.ObjectsDigest}
	p := upgradePayload(false, `{"replicaCount":5}`, ok)
	p.Plan = "pl_up:abc"
	m = mutationOf(t, f.priv(p))
	if m.DryRun || m.Helm.Revision != 2 || m.Helm.Status != "deployed" {
		t.Fatalf("upgrade: %+v", m.Helm)
	}
	rel, err := f.cfg.Releases.Last("shop")
	if err != nil || rel.Version != 2 || rel.Labels["kooper8.dev/plan"] != "pl_up" || !strings.Contains(rel.Info.Description, "pl_up") {
		t.Fatalf("stored release: %+v %v", rel, err)
	}
	if b, _ := json.Marshal(rel.Config); !strings.Contains(string(b), `"replicaCount":5`) || !strings.Contains(string(b), `"tag":"1.0"`) {
		t.Fatalf("reused values: %s", b)
	}

	// A new chart version without the Service: it is deleted.
	v2 := chartArchive(t, "shop", "1.1.0", map[string]string{"deploy.yaml": deployTpl}, nil)
	f.e.Charts = staticFetcher{v2}
	src := map[string]string{
		protocol.HelmSource: protocol.HelmSourceRepo, protocol.HelmChart: "shop", protocol.HelmVersion: "1.1.0",
		protocol.HelmChartURL: "https://charts.example.com/shop-1.1.0.tgz", protocol.HelmChartDigest: testChartDigest,
	}
	m = mutationOf(t, f.priv(upgradePayload(true, "", src)))
	h = m.Helm
	if got := changes(h); got["Deployment/shop"] != protocol.HelmChangeUpdate || got["Service/shop"] != protocol.HelmChangeDelete || len(got) != 2 {
		t.Fatalf("new chart changes: %+v", got)
	}
	if h.PreviousVersion != "1.0.0" || h.Version != "1.1.0" || !strings.Contains(m.Message, "from chart shop 1.0.0") {
		t.Fatalf("new chart: %+v %s", h, m.Message)
	}
	// Without reuse the values are replaced: back to the chart's defaults.
	if !slices.Contains(h.ValuesChanged, "replicaCount") || !slices.Contains(h.ValuesChanged, "image.tag") {
		t.Fatalf("reset values changed: %v", h.ValuesChanged)
	}
}

func TestValuesChanged(t *testing.T) {
	before := map[string]any{"image": map[string]any{"repository": "bitnami/nginx", "tag": "1.19"}, "replicas": float64(2), "same": "x"}
	after := map[string]any{"image": map[string]any{"repository": "bitnamilegacy/nginx", "tag": "1.19"}, "replicas": json.Number("2"), "same": "x", "new": true}
	if got := valuesChanged(before, after); !slices.Equal(got, []string{"image.repository", "new"}) {
		t.Fatalf("valuesChanged: %v", got)
	}
}
