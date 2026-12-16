package collector

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/oper8-live/oper8-agent/internal/transport"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	fakediscovery "k8s.io/client-go/discovery/fake"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	metadatafake "k8s.io/client-go/metadata/fake"
	metricsfake "k8s.io/metrics/pkg/client/clientset/versioned/fake"
)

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
	require.NoError(t, c.Start(ctx))
	kinds := c.Kinds()
	require.Contains(t, kinds, "HelmRevision")
	require.NotContains(t, kinds, "Secret")
	c.Snapshot()
	var revs []map[string]any
	for _, r := range resources(drain(out)) {
		if r.kind == "HelmRevision" {
			revs = append(revs, r.object)
		}
		require.NotEqual(t, "Secret", r.kind, "collected a non-Helm Secret: %v", r.object)
		require.NotEqual(t, "db-credentials", r.object["name"], "collected a non-Helm Secret: %s %v", r.kind, r.object)
	}
	require.Len(t, revs, 1)
	r := revs[0]
	assert.Equal(t, "web", r["release"])
	assert.InDelta(t, 7, r["revision"], 0)
	assert.Equal(t, "deployed", r["status"])
	assert.Equal(t, "shop", r["namespace"])
	assert.Equal(t, "2025-12-03T19:26:40Z", r["updatedAt"])
}

// Who manages an object: Helm's and Argo CD's annotations are kept.
func TestManagerAnnotations(t *testing.T) {
	m := fullMeta("shop", "web")
	m.Annotations["meta.helm.sh/release-name"] = "web"
	m.Annotations["meta.helm.sh/release-namespace"] = "shop"
	m.Annotations["argocd.argoproj.io/tracking-id"] = "shop:apps/Deployment:shop/web"
	got := sanitizeMeta(&metav1.PartialObjectMetadata{ObjectMeta: m}).Annotations
	for _, k := range []string{"meta.helm.sh/release-name", "meta.helm.sh/release-namespace", "argocd.argoproj.io/tracking-id"} {
		assert.NotEmpty(t, got[k], "%s dropped", k)
	}
	require.NotContains(t, got, "kubectl.kubernetes.io/last-applied-configuration", "last-applied kept")
}

func secretMeta(ns, name string, labels map[string]string) *metav1.PartialObjectMetadata {
	return &metav1.PartialObjectMetadata{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, UID: types.UID("uid-" + name), Labels: labels, CreationTimestamp: t0},
	}
}
