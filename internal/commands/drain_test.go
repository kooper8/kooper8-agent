package commands

import (
	"context"
	"strings"
	"sync"
	"testing"

	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/oper8-live/oper8-protocol/protocol"
)

func drainPod(name, ns, node, ownerKind string, lbls map[string]string, mod func(*corev1.Pod)) *corev1.Pod {
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns, UID: types.UID("uid-" + name), Labels: lbls},
		Spec:       corev1.PodSpec{NodeName: node, Containers: []corev1.Container{{Name: "app", Image: "x"}}},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	}
	if ownerKind != "" {
		ctrl := true
		p.OwnerReferences = []metav1.OwnerReference{{Kind: ownerKind, Name: name + "-owner", Controller: &ctrl}}
	}
	if mod != nil {
		mod(p)
	}
	return p
}

func pdb(name, ns string, app string, allowed int32) *policyv1.PodDisruptionBudget {
	one := intstr.FromInt32(1)
	return &policyv1.PodDisruptionBudget{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
		Spec:       policyv1.PodDisruptionBudgetSpec{MinAvailable: &one, Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": app}}},
		Status:     policyv1.PodDisruptionBudgetStatus{DisruptionsAllowed: allowed},
	}
}

func drainNodeObj() *corev1.Node {
	return &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "n1", UID: "uid-n1", ResourceVersion: "5"}}
}

// evictions plays the API server's Eviction endpoint: budgets named in
// refuse answer 429; a real eviction deletes the pod.
type evictions struct {
	mu     sync.Mutex
	refuse map[string]bool // namespace/name
	seen   []string        // namespace/name, with " (dry run)"
}

func (ev *evictions) install(cs *fake.Clientset) {
	cs.PrependReactor("create", "pods", func(a k8stesting.Action) (bool, runtime.Object, error) {
		ca, ok := a.(k8stesting.CreateAction)
		if !ok || ca.GetSubresource() != "eviction" {
			return false, nil, nil
		}
		e := ca.GetObject().(*policyv1.Eviction)
		key := e.Namespace + "/" + e.Name
		dry := e.DeleteOptions != nil && len(e.DeleteOptions.DryRun) > 0
		ev.mu.Lock()
		defer ev.mu.Unlock()
		if dry {
			ev.seen = append(ev.seen, key+" (dry run)")
		} else {
			ev.seen = append(ev.seen, key)
		}
		if ev.refuse[key] {
			return true, nil, apierrors.NewTooManyRequests("Cannot evict pod as it would violate the pod's disruption budget.", 0)
		}
		if !dry {
			if err := cs.Tracker().Delete(schema.GroupVersionResource{Version: "v1", Resource: "pods"}, e.Namespace, e.Name); err != nil {
				return true, nil, err
			}
		}
		return true, nil, nil
	})
}

func drainFixture(t *testing.T, extra ...any) (*Executor, func(protocol.CommandPayload) protocol.CommandResult, *fake.Clientset, *evictions) {
	objs := []any{
		drainNodeObj(),
		drainPod("web-1", "shop", "n1", "ReplicaSet", map[string]string{"app": "web"}, nil),
		drainPod("web-2", "shop", "n1", "ReplicaSet", map[string]string{"app": "web"}, nil),
		drainPod("db-0", "shop", "n1", "StatefulSet", map[string]string{"app": "db"}, nil),
		drainPod("fluentd", "kube-system", "n1", "DaemonSet", nil, nil),
		drainPod("etcd-n1", "kube-system", "n1", "Node", nil, func(p *corev1.Pod) { p.Annotations = map[string]string{mirrorAnnotation: "x"} }),
		drainPod("job-1", "shop", "n1", "Job", nil, func(p *corev1.Pod) { p.Status.Phase = corev1.PodSucceeded }),
		drainPod("web-3", "shop", "n2", "ReplicaSet", map[string]string{"app": "web"}, nil),
		pdb("web", "shop", "web", 1),
		pdb("db", "shop", "db", 0),
	}
	e, priv, cs, _ := newExecutor(t, Policy{EnableWrite: true}, append(objs, extra...)...)
	ev := &evictions{refuse: map[string]bool{"shop/db-0": true}}
	ev.install(cs)
	run := func(p protocol.CommandPayload) protocol.CommandResult {
		return e.Handle(context.Background(), sign(t, priv, p))
	}
	return e, run, cs, ev
}

func TestDrainDryRunSimulates(t *testing.T) {
	_, run, cs, ev := drainFixture(t)
	seen := recordOptions(cs)
	m := decodeMutation(t, run(contract("drain_node", "", "n1", nil, func(p *protocol.CommandPayload) { p.DryRun, p.ResourceVersion = true, "5" })))
	d := m.Drain
	if d == nil || len(d.Digest) != 64 {
		t.Fatalf("no drain report: %+v", m)
	}
	var evict, skip []string
	for _, p := range d.Evict {
		evict = append(evict, p.Namespace+"/"+p.Name+":"+p.Reason)
	}
	for _, p := range d.Skip {
		skip = append(skip, p.Name)
	}
	if strings.Join(evict, ",") != "shop/db-0:held up by a disruption budget,shop/web-1:,shop/web-2:" {
		t.Fatalf("evict: %v", evict)
	}
	if strings.Join(skip, ",") != "etcd-n1,fluentd,job-1" {
		t.Fatalf("skip: %v", skip)
	}
	if len(d.PDBs) != 2 || d.PDBs[0].Name != "db" || !d.PDBs[0].Blocks || d.PDBs[1].Name != "web" || !d.PDBs[1].Waits || d.PDBs[1].Blocks ||
		strings.Join(d.PDBs[1].Pods, ",") != "shop/web-1,shop/web-2" {
		t.Fatalf("pdbs: %+v", d.PDBs)
	}
	if field(t, m.Before, "unschedulable") != false || field(t, m.After, "unschedulable") != true {
		t.Fatalf("node before %s after %s", m.Before, m.After)
	}
	if !strings.Contains(m.Message, "evict 3 pod(s), leaving 3; 1 held up") {
		t.Fatalf("message: %s", m.Message)
	}
	// Nothing changed: the cordon was a dry run, every eviction too.
	for _, a := range *seen {
		if pa, ok := a.(k8stesting.PatchActionImpl); ok && len(pa.GetPatchOptions().DryRun) == 0 {
			t.Fatalf("real patch in a dry run: %+v", pa)
		}
	}
	for _, s := range ev.seen {
		if !strings.HasSuffix(s, "(dry run)") {
			t.Fatalf("real eviction in a dry run: %v", ev.seen)
		}
	}
	if pods, _ := cs.CoreV1().Pods("shop").List(context.Background(), metav1.ListOptions{}); len(pods.Items) != 5 {
		t.Fatalf("pods left: %d", len(pods.Items))
	}
}

func TestDrainRefuses(t *testing.T) {
	bare := drainPod("debug", "shop", "n1", "", nil, nil)
	_, run, _, _ := drainFixture(t, bare)
	res := run(contract("drain_node", "", "n1", nil, func(p *protocol.CommandPayload) { p.DryRun = true }))
	if res.OK || !strings.Contains(res.Error, "shop/debug is not managed by a controller") {
		t.Fatalf("bare pod: %+v", res)
	}

	scratch := drainPod("cache-1", "shop", "n1", "ReplicaSet", nil, func(p *corev1.Pod) {
		p.Spec.Volumes = []corev1.Volume{{Name: "tmp", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}}}
	})
	_, run, _, _ = drainFixture(t, scratch)
	res = run(contract("drain_node", "", "n1", nil, func(p *protocol.CommandPayload) { p.DryRun = true }))
	if res.OK || !strings.Contains(res.Error, "emptyDir") {
		t.Fatalf("emptyDir: %+v", res)
	}
	m := decodeMutation(t, run(contract("drain_node", "", "n1", map[string]string{"deleteEmptyDirData": "true"}, func(p *protocol.CommandPayload) { p.DryRun = true })))
	if len(m.Drain.Evict) != 4 {
		t.Fatalf("with deleteEmptyDirData: %+v", m.Drain.Evict)
	}
	for _, params := range []map[string]string{{"force": "true"}, {"deleteEmptyDirData": "yes"}, {"expectPods": "short"}} {
		if res := run(contract("drain_node", "", "n1", params, func(p *protocol.CommandPayload) { p.DryRun = true })); res.OK {
			t.Fatalf("params %v accepted", params)
		}
	}
}

func TestDrainExecutes(t *testing.T) {
	old := drainWindow
	drainWindow = 0 // one pass: the budget-held pod stays pending
	t.Cleanup(func() { drainWindow = old })
	_, run, cs, ev := drainFixture(t)
	dry := decodeMutation(t, run(contract("drain_node", "", "n1", nil, func(p *protocol.CommandPayload) { p.DryRun = true })))

	// The pods changed since the preview: nothing happens. (The fake
	// clientset applies dry-run patches, so look at the calls.)
	seen := recordOptions(cs)
	stale := run(contract("drain_node", "", "n1", map[string]string{"expectPods": strings.Repeat("0", 64)}, func(p *protocol.CommandPayload) { p.ResourceVersion = "5" }))
	if stale.OK || !strings.HasPrefix(stale.Error, protocol.PreconditionFailed) {
		t.Fatalf("stale drain: %+v", stale)
	}
	if len(*seen) != 0 || len(ev.seen) != 3 {
		t.Fatalf("a stale drain changed something: %v %v", *seen, ev.seen)
	}
	unschedule := func(v bool) {
		n, _ := cs.CoreV1().Nodes().Get(context.Background(), "n1", metav1.GetOptions{})
		n.Spec.Unschedulable = v
		_, _ = cs.CoreV1().Nodes().Update(context.Background(), n, metav1.UpdateOptions{})
	}
	unschedule(false)

	ev.seen = nil
	n0, _ := cs.CoreV1().Nodes().Get(context.Background(), "n1", metav1.GetOptions{})
	m := decodeMutation(t, run(contract("drain_node", "", "n1", map[string]string{"expectPods": dry.Drain.Digest}, func(p *protocol.CommandPayload) { p.ResourceVersion = n0.ResourceVersion })))
	if n, _ := cs.CoreV1().Nodes().Get(context.Background(), "n1", metav1.GetOptions{}); !n.Spec.Unschedulable {
		t.Fatal("node not cordoned")
	}
	if len(m.Drain.Evicted) != 2 || len(m.Drain.Pending) != 1 || m.Drain.Pending[0].Name != "db-0" || !strings.Contains(m.Drain.Pending[0].Reason, "disruption budget") {
		t.Fatalf("outcome: evicted %+v pending %+v", m.Drain.Evicted, m.Drain.Pending)
	}
	if !strings.Contains(m.Message, "evicted 2 of 3 pod(s); 1 still on the node") {
		t.Fatalf("message: %s", m.Message)
	}
	// Only evictions, never a direct delete; the DaemonSet and static pods stay.
	for _, s := range ev.seen {
		if strings.Contains(s, "fluentd") || strings.Contains(s, "etcd") || strings.Contains(s, "web-3") {
			t.Fatalf("evicted a pod it should leave: %v", ev.seen)
		}
	}
	for _, a := range cs.Actions() {
		if a.GetVerb() == "delete" && a.GetResource().Resource == "pods" && a.GetSubresource() == "" {
			if _, isTracker := a.(k8stesting.DeleteActionImpl); isTracker {
				t.Fatalf("direct pod delete: %+v", a)
			}
		}
	}
	if _, err := cs.CoreV1().Pods("kube-system").Get(context.Background(), "fluentd", metav1.GetOptions{}); err != nil {
		t.Fatal("DaemonSet pod gone")
	}
}

func TestDrainIsClusterScoped(t *testing.T) {
	e, priv, _, _ := newExecutor(t, Policy{EnableWrite: true, WriteNamespaces: []string{"shop"}}, drainNodeObj())
	res := e.Handle(context.Background(), sign(t, priv, contract("drain_node", "", "n1", nil, func(p *protocol.CommandPayload) { p.DryRun = true })))
	if res.OK || !strings.Contains(res.Error, "cluster-scoped") {
		t.Fatalf("namespace-limited install: %+v", res)
	}
}
