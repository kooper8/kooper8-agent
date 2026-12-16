package collector

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"slices"
	"testing"
	"time"

	"github.com/oper8-live/oper8-agent/internal/transport"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	fakediscovery "k8s.io/client-go/discovery/fake"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	metadatafake "k8s.io/client-go/metadata/fake"
	metricsfake "k8s.io/metrics/pkg/client/clientset/versioned/fake"
)

func secretMeta(ns, name string, labels map[string]string) *metav1.PartialObjectMetadata {
	return &metav1.PartialObjectMetadata{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, UID: types.UID("uid-" + name), Labels: labels, CreationTimestamp: t0},
	}
}

// Helm's release Secrets become HelmRevision, from their labels; other
// Secrets are not collected, and neither is any Secret's data.
func TestHelmRevisions(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	kube := k8sfake.NewSimpleClientset()
	kube.Discovery().(*fakediscovery.FakeDiscovery).Resources = servedAPIs()
	scheme := metadatafake.NewTestScheme()
	_ = metav1.AddMetaToScheme(scheme)
	meta := metadatafake.NewSimpleMetadataClient(scheme,
		secretMeta("shop", "sh.helm.release.v1.web.v7", map[string]string{
			"owner": "helm", "name": "web", "version": "7", "status": "deployed", "modifiedAt": "1764790000",
		}),
		secretMeta("shop", "db-credentials", map[string]string{"app": "db"}),
	)
	out := transport.NewOutbox(1000)
	c := New(kube, meta, metricsfake.NewSimpleClientset(), out, time.Hour, Options{HelmReleases: true},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	c.Access = deny()
	if err := c.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if got := c.Kinds(); !slices.Contains(got, "HelmRevision") || slices.Contains(got, "Secret") {
		t.Fatalf("kinds = %v", got)
	}
	c.Snapshot()
	var revs []map[string]any
	for _, r := range resources(drain(out)) {
		if r.kind == "HelmRevision" {
			revs = append(revs, r.object)
		}
		if r.kind == "Secret" || r.object["name"] == "db-credentials" {
			b, _ := json.Marshal(r.object)
			t.Fatalf("collected a non-Helm Secret: %s %s", r.kind, b)
		}
	}
	if len(revs) != 1 {
		t.Fatalf("revisions: %v", revs)
	}
	r := revs[0]
	if r["release"] != "web" || r["revision"] != float64(7) || r["status"] != "deployed" || r["namespace"] != "shop" || r["updatedAt"] != "2025-12-03T19:26:40Z" {
		t.Fatalf("revision: %v", r)
	}
}

// Who manages an object: Helm's and Argo CD's annotations are kept.
func TestManagerAnnotations(t *testing.T) {
	m := fullMeta("shop", "web")
	m.Annotations["meta.helm.sh/release-name"] = "web"
	m.Annotations["meta.helm.sh/release-namespace"] = "shop"
	m.Annotations["argocd.argoproj.io/tracking-id"] = "shop:apps/Deployment:shop/web"
	got := sanitizeMeta(&metav1.PartialObjectMetadata{ObjectMeta: m}).Annotations
	for _, k := range []string{"meta.helm.sh/release-name", "meta.helm.sh/release-namespace", "argocd.argoproj.io/tracking-id"} {
		if got[k] == "" {
			t.Errorf("%s dropped: %v", k, got)
		}
	}
	if _, ok := got["kubectl.kubernetes.io/last-applied-configuration"]; ok {
		t.Fatal("last-applied kept")
	}
}
