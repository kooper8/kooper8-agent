package commands

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/oper8-live/oper8-protocol/protocol"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
)

func TestDrainDryRunSimulates(t *testing.T) {
	_, run, cs, ev := drainFixture(t)
	seen := recordOptions(cs)
	m := decodeMutation(t, run(contract("drain_node", "", "n1", nil, func(p *protocol.CommandPayload) { p.DryRun, p.ResourceVersion = true, "5" })))
	d := m.Drain
	require.NotNil(t, d, "no drain report: %+v", m)
	require.Len(t, d.Digest, 64, "no drain report: %+v", m)
	var evict, skip []string
	for _, p := range d.Evict {
		evict = append(evict, p.Namespace+"/"+p.Name+":"+p.Reason)
	}
	for _, p := range d.Skip {
		skip = append(skip, p.Name)
	}
	require.Equal(t, "shop/db-0:held up by a disruption budget,shop/web-1:,shop/web-2:", strings.Join(evict, ","))
	require.Equal(t, "etcd-n1,fluentd,job-1", strings.Join(skip, ","))
	require.Len(t, d.PDBs, 2)
	assert.Equal(t, "db", d.PDBs[0].Name)
	assert.True(t, d.PDBs[0].Blocks)
	assert.Equal(t, "web", d.PDBs[1].Name)
	assert.True(t, d.PDBs[1].Waits)
	assert.False(t, d.PDBs[1].Blocks)
	assert.Equal(t, "shop/web-1,shop/web-2", strings.Join(d.PDBs[1].Pods, ","))
	require.Equal(t, false, field(t, m.Before, "unschedulable"), "node before %s", m.Before)
	require.Equal(t, true, field(t, m.After, "unschedulable"), "node after %s", m.After)
	require.Contains(t, m.Message, "evict 3 pod(s), leaving 3; 1 held up")
	// Nothing changed: the cordon was a dry run, every eviction too.
	for _, a := range *seen {
		if pa, ok := a.(k8stesting.PatchActionImpl); ok {
			require.NotEmpty(t, pa.GetPatchOptions().DryRun, "real patch in a dry run: %+v", pa)
		}
	}
	for _, s := range ev.seen {
		require.True(t, strings.HasSuffix(s, "(dry run)"), "real eviction in a dry run: %v", ev.seen)
	}
	pods, _ := cs.CoreV1().Pods("shop").List(context.Background(), metav1.ListOptions{})
	require.Len(t, pods.Items, 5, "pods left")
}

func TestDrainRefuses(t *testing.T) {
	bare := drainPod("debug", "shop", "n1", "", nil, nil)
	_, run, _, _ := drainFixture(t, bare)
	res := run(contract("drain_node", "", "n1", nil, func(p *protocol.CommandPayload) { p.DryRun = true }))
	require.False(t, res.OK, "bare pod")
	require.Contains(t, res.Error, "shop/debug is not managed by a controller", "bare pod")

	scratch := drainPod("cache-1", "shop", "n1", "ReplicaSet", nil, func(p *corev1.Pod) {
		p.Spec.Volumes = []corev1.Volume{{Name: "tmp", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}}}
	})
	_, run, _, _ = drainFixture(t, scratch)
	res = run(contract("drain_node", "", "n1", nil, func(p *protocol.CommandPayload) { p.DryRun = true }))
	require.False(t, res.OK, "emptyDir")
	require.Contains(t, res.Error, "emptyDir")
	m := decodeMutation(t, run(contract("drain_node", "", "n1", map[string]string{"deleteEmptyDirData": "true"}, func(p *protocol.CommandPayload) { p.DryRun = true })))
	require.Len(t, m.Drain.Evict, 4, "with deleteEmptyDirData")
	for _, params := range []map[string]string{{"force": "true"}, {"deleteEmptyDirData": "yes"}, {"expectPods": "short"}} {
		res := run(contract("drain_node", "", "n1", params, func(p *protocol.CommandPayload) { p.DryRun = true }))
		require.False(t, res.OK, "params %v accepted", params)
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
	require.False(t, stale.OK, "stale drain")
	require.True(t, strings.HasPrefix(stale.Error, protocol.PreconditionFailed), "stale drain: %+v", stale)
	require.Empty(t, *seen, "a stale drain changed something")
	require.Len(t, ev.seen, 3, "a stale drain changed something")
	unschedule := func(v bool) {
		n, _ := cs.CoreV1().Nodes().Get(context.Background(), "n1", metav1.GetOptions{})
		n.Spec.Unschedulable = v
		_, _ = cs.CoreV1().Nodes().Update(context.Background(), n, metav1.UpdateOptions{})
	}
	unschedule(false)

	ev.seen = nil
	n0, _ := cs.CoreV1().Nodes().Get(context.Background(), "n1", metav1.GetOptions{})
	m := decodeMutation(t, run(contract("drain_node", "", "n1", map[string]string{"expectPods": dry.Drain.Digest}, func(p *protocol.CommandPayload) { p.ResourceVersion = n0.ResourceVersion })))
	n, _ := cs.CoreV1().Nodes().Get(context.Background(), "n1", metav1.GetOptions{})
	require.True(t, n.Spec.Unschedulable, "node not cordoned")
	require.Len(t, m.Drain.Evicted, 2)
	require.Len(t, m.Drain.Pending, 1)
	require.Equal(t, "db-0", m.Drain.Pending[0].Name)
	require.Contains(t, m.Drain.Pending[0].Reason, "disruption budget")
	require.Contains(t, m.Message, "evicted 2 of 3 pod(s); 1 still on the node")
	// Only evictions, never a direct delete; the DaemonSet and static pods stay.
	for _, s := range ev.seen {
		require.NotContains(t, s, "fluentd", "evicted a pod it should leave: %v", ev.seen)
		require.NotContains(t, s, "etcd", "evicted a pod it should leave: %v", ev.seen)
		require.NotContains(t, s, "web-3", "evicted a pod it should leave: %v", ev.seen)
	}
	for _, a := range cs.Actions() {
		if a.GetVerb() == "delete" && a.GetResource().Resource == "pods" && a.GetSubresource() == "" {
			_, isTracker := a.(k8stesting.DeleteActionImpl)
			require.False(t, isTracker, "direct pod delete: %+v", a)
		}
	}
	_, err := cs.CoreV1().Pods("kube-system").Get(context.Background(), "fluentd", metav1.GetOptions{})
	require.NoError(t, err, "DaemonSet pod gone")
}

func TestDrainIsClusterScoped(t *testing.T) {
	e, priv, _, _ := newExecutor(t, Policy{EnableWrite: true, WriteNamespaces: []string{"shop"}}, drainNodeObj())
	res := e.Handle(context.Background(), sign(t, priv, contract("drain_node", "", "n1", nil, func(p *protocol.CommandPayload) { p.DryRun = true })))
	require.False(t, res.OK, "namespace-limited install")
	require.Contains(t, res.Error, "cluster-scoped", "namespace-limited install")
}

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
