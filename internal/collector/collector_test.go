package collector

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/oper8-live/oper8-agent/internal/transport"

	pb "github.com/oper8-live/oper8-protocol/protocol/kubeagentv2"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	fakediscovery "k8s.io/client-go/discovery/fake"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	metadatafake "k8s.io/client-go/metadata/fake"
	metricsfake "k8s.io/metrics/pkg/client/clientset/versioned/fake"
)

func res(name, kind string, namespaced bool) metav1.APIResource {
	return metav1.APIResource{Name: name, Kind: kind, Namespaced: namespaced, Verbs: metav1.Verbs{"get", "list", "watch"}}
}

// servedAPIs is discovery for an API server that serves the core, apps and
// argoproj.io groups only: no batch, networking, autoscaling, policy or
// storage.
func servedAPIs() []*metav1.APIResourceList {
	return []*metav1.APIResourceList{
		{GroupVersion: "v1", APIResources: []metav1.APIResource{
			res("pods", "Pod", true), res("nodes", "Node", false), res("namespaces", "Namespace", false),
			res("services", "Service", true), res("events", "Event", true), res("configmaps", "ConfigMap", true),
			res("secrets", "Secret", true), res("persistentvolumes", "PersistentVolume", false),
			res("persistentvolumeclaims", "PersistentVolumeClaim", true),
			{Name: "pods/log", Kind: "Pod", Namespaced: true, Verbs: metav1.Verbs{"get"}},
		}},
		{GroupVersion: "apps/v1", APIResources: []metav1.APIResource{
			res("deployments", "Deployment", true), res("statefulsets", "StatefulSet", true),
			res("daemonsets", "DaemonSet", true), res("replicasets", "ReplicaSet", true),
		}},
		{GroupVersion: "argoproj.io/v1alpha1", APIResources: []metav1.APIResource{
			res("applications", "Application", true),
			{Name: "appprojects", Kind: "AppProject", Namespaced: true, Verbs: metav1.Verbs{"get"}},
		}},
	}
}

func fakeDiscovery() *fakediscovery.FakeDiscovery {
	kube := k8sfake.NewSimpleClientset()
	d := kube.Discovery().(*fakediscovery.FakeDiscovery)
	d.Resources = servedAPIs()
	return d
}

// deny returns an AccessFunc that refuses the listed resources.
func deny(resources ...string) AccessFunc {
	return func(_ context.Context, gvr schema.GroupVersionResource, _ string) (bool, error) {
		return !slices.Contains(resources, gvr.Resource), nil
	}
}

func kindsOf(ps []Profile) []string {
	var out []string
	for _, p := range ps {
		out = append(out, p.Kind)
	}
	return out
}

func reasons(s []Skipped) map[string]string {
	out := map[string]string{}
	for _, x := range s {
		out[x.Kind] = x.Reason
	}
	return out
}

func TestResolve(t *testing.T) {
	ps, skipped, err := Resolve(context.Background(), fakeDiscovery(), deny("persistentvolumes"), Options{
		Exclude:    []string{"ReplicaSet"},
		ConfigMaps: true,
		Extra: []schema.GroupResource{
			{Group: "argoproj.io", Resource: "applications"},
			{Group: "argoproj.io", Resource: "appprojects"},      // no list/watch
			{Group: "cert-manager.io", Resource: "certificates"}, // group not served
			{Group: "", Resource: "secrets"},                     // has a profile
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"Namespace", "Node", "Deployment", "StatefulSet", "DaemonSet", "Service", "PersistentVolumeClaim", "Pod", "ConfigMap", "Application.argoproj.io"}
	if got := kindsOf(ps); !slices.Equal(got, want) {
		t.Errorf("collected %v\nwant      %v", got, want)
	}
	r := reasons(skipped)
	for kind, want := range map[string]string{
		"PersistentVolume":             "RBAC does not allow list",
		"Job":                          "batch/v1 is not served",
		"StorageClass":                 "storage.k8s.io/v1 is not served",
		"AppProject.argoproj.io":       "does not support list and watch",
		"certificates.cert-manager.io": "API group cert-manager.io is not served",
		"secrets":                      "has a built-in profile",
	} {
		if !strings.Contains(r[kind], want) {
			t.Errorf("skip reason for %s = %q, want it to contain %q", kind, r[kind], want)
		}
	}
	if _, ok := r["ReplicaSet"]; ok {
		t.Error("an excluded kind should not be reported as skipped")
	}
	if _, ok := r["Secret"]; ok {
		t.Error("Secret is off by default and should not be reported as skipped")
	}
	for _, p := range ps {
		if p.Kind == "Application.argoproj.io" && (!p.MetadataOnly || p.GVR.Version != "v1alpha1" || !p.Namespaced) {
			t.Errorf("custom resource profile = %+v", p)
		}
		// ConfigMaps are listed whole so their keys can be sent; prune drops the values.
		if p.Kind == "ConfigMap" && p.MetadataOnly {
			t.Error("ConfigMaps must be collected typed, for their keys")
		}
	}
}

func TestParseExtra(t *testing.T) {
	got, err := ParseExtra([]string{"argoproj.io/applications", "cert-manager.io/certificates", "argoproj.io/applications"})
	if err != nil || len(got) != 2 {
		t.Fatalf("got %v, %v", got, err)
	}
	for _, bad := range []string{"applications", "/secrets", "argoproj.io/", "Argoproj.io/applications", "argoproj.io/Applications", "a/b/c", "argoproj.io/apps*"} {
		if _, err := ParseExtra([]string{bad}); err == nil {
			t.Errorf("ParseExtra accepted %q", bad)
		}
	}
	many := make([]string, MaxExtraResources+1)
	for i := range many {
		many[i] = "example.com/r" + string(rune('a'+i%26)) + string(rune('a'+i/26))
	}
	if _, err := ParseExtra(many); err == nil {
		t.Error("ParseExtra accepted more than MaxExtraResources")
	}
}

// drain reads frames from the outbox until it has been quiet for a while.
func drain(out *transport.Outbox) []*pb.AgentFrame {
	var frames []*pb.AgentFrame
	for {
		select {
		case f := <-out.C():
			frames = append(frames, f)
		case <-time.After(300 * time.Millisecond):
			return frames
		}
	}
}

type wireResource struct {
	kind, action string
	object       map[string]any
}

func resources(frames []*pb.AgentFrame) []wireResource {
	var out []wireResource
	for _, f := range frames {
		r := f.GetResource()
		if r == nil {
			continue
		}
		var obj map[string]any
		_ = json.Unmarshal(r.GetObjectJson(), &obj)
		out = append(out, wireResource{kind: r.GetKind(), action: r.GetAction().String(), object: obj})
	}
	return out
}

func TestCollectorEndToEnd(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sts := &appsv1.StatefulSet{
		ObjectMeta: fullMeta("prod", "db"),
		Spec:       appsv1.StatefulSetSpec{Replicas: i32(3), Selector: fullSelector("db"), Template: fullTemplate("db")},
	}
	cm := &corev1.ConfigMap{ObjectMeta: fullMeta("prod", "settings"), Data: map[string]string{"DB_URL": planted}}
	kube := k8sfake.NewSimpleClientset(fullPod(), fullNode(), fullDeployment(), sts, cm,
		&corev1.Namespace{ObjectMeta: fullMeta("", "prod")})
	kube.Discovery().(*fakediscovery.FakeDiscovery).Resources = servedAPIs()

	app := &metav1.PartialObjectMetadata{TypeMeta: metav1.TypeMeta{APIVersion: "argoproj.io/v1alpha1", Kind: "Application"}, ObjectMeta: fullMeta("argocd", "shop")}
	scheme := metadatafake.NewTestScheme()
	_ = metav1.AddMetaToScheme(scheme)
	meta := metadatafake.NewSimpleMetadataClient(scheme, app)

	out := transport.NewOutbox(1000)
	c := New(kube, meta, metricsfake.NewSimpleClientset(), out, time.Hour, Options{
		ConfigMaps: true,
		Extra:      []schema.GroupResource{{Group: "argoproj.io", Resource: "applications"}},
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	c.Access = deny("services")
	if err := c.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if got := c.Kinds(); !slices.Contains(got, "StatefulSet") || slices.Contains(got, "Service") || !slices.Contains(got, "Application.argoproj.io") {
		t.Fatalf("kinds = %v", got)
	}

	c.Snapshot()
	frames := drain(out)
	if b, e := frames[0].GetSnapshot(), frames[len(frames)-1].GetSnapshot(); b.GetPhase() != pb.Snapshot_PHASE_BEGIN || e.GetPhase() != pb.Snapshot_PHASE_END ||
		!slices.Equal(b.GetKinds(), c.Kinds()) || !slices.Equal(e.GetKinds(), c.Kinds()) {
		t.Errorf("snapshot is not bracketed by begin/end markers for %v: first %v, last %v", c.Kinds(), frames[0], frames[len(frames)-1])
	}
	snap := resources(frames)
	byKind := map[string]wireResource{}
	for _, r := range snap {
		byKind[r.kind] = r
	}
	for _, k := range []string{"Namespace", "Node", "Deployment", "StatefulSet", "Pod", "ConfigMap", "Application.argoproj.io"} {
		if _, ok := byKind[k]; !ok {
			t.Errorf("snapshot has no %s; got %v", k, snap)
		}
	}
	if snap[0].kind != "Namespace" {
		t.Errorf("snapshot starts with %s, want namespaces first", snap[0].kind)
	}
	if keys, _ := json.Marshal(byKind["ConfigMap"].object["keys"]); string(keys) != `["DB_URL"]` {
		t.Errorf("configmap keys = %s, want [\"DB_URL\"]", keys)
	}
	if byKind["StatefulSet"].object["selector"] != "app=db,tier in (backend,web)" {
		t.Errorf("statefulset = %v", byKind["StatefulSet"].object)
	}
	for _, f := range snap {
		if b, _ := json.Marshal(f.object); strings.Contains(string(b), planted) {
			t.Errorf("planted secret on the wire in %s: %s", f.kind, b)
		}
	}

	// The cache itself holds pruned objects only.
	for _, a := range c.active {
		for _, o := range a.informer.GetStore().List() {
			if b, _ := json.Marshal(o); strings.Contains(string(b), planted) {
				t.Errorf("planted secret in the %s cache: %s", a.Kind, b)
			}
		}
	}

	// Live updates flow after the initial sync.
	scaled := sts.DeepCopy()
	scaled.Spec.Replicas = i32(5)
	if _, err := kube.AppsV1().StatefulSets("prod").Update(ctx, scaled, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := kube.AppsV1().Deployments("prod").Delete(ctx, "api", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	live := resources(drain(out))
	var sawScale, sawDelete bool
	for _, r := range live {
		sawScale = sawScale || r.kind == "StatefulSet" && r.object["replicas"] == float64(5)
		sawDelete = sawDelete || r.kind == "Deployment" && r.action == "RESOURCE_ACTION_DELETE" && r.object["name"] == "api"
	}
	if !sawScale || !sawDelete {
		t.Errorf("live updates: scale=%v delete=%v in %+v", sawScale, sawDelete, live)
	}
}
