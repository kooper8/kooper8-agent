package collector

import (
	"fmt"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/cache"
)

// Memory budget: the informer cache at 5k pods. Pruning in the
// transform has to keep the agent's memory well inside its 512Mi limit.
// What remains per pod is mostly the fixed size of the typed structs and the
// containers' resource maps (kept for rightsizing), about 6 KB; real list
// responses carry more managedFields than this fixture, so the saving in a
// cluster is larger than the ratio measured here.
func TestCacheMemoryAt5kPods(t *testing.T) {
	if testing.Short() {
		t.Skip("allocates a few hundred MB")
	}
	const n = 5000
	pods := make([]*corev1.Pod, n)
	for i := range pods {
		pods[i] = realisticPod(i)
	}
	fill := func(prune bool) func() any {
		return func() any {
			s := cache.NewStore(cache.MetaNamespaceKeyFunc)
			for _, p := range pods {
				o := any(p.DeepCopy()) // a decoded list gives the cache its own objects
				if prune {
					o = prunePod(o.(*corev1.Pod))
				}
				_ = s.Add(o)
			}
			return s
		}
	}
	fullBytes, keepFull := heapAfter(fill(false))
	prunedBytes, keepPruned := heapAfter(fill(true))
	runtime.KeepAlive(keepFull)
	runtime.KeepAlive(keepPruned)
	runtime.KeepAlive(pods) // else they are freed during the second measurement

	t.Logf("%d pods: full objects %.1f MiB (%d B/pod), pruned %.1f MiB (%d B/pod), %.0f%% of full",
		n, mib(fullBytes), fullBytes/n, mib(prunedBytes), prunedBytes/n, 100*float64(prunedBytes)/float64(fullBytes))
	assert.LessOrEqual(t, prunedBytes*2, fullBytes, "pruned cache is %d bytes, more than half of full objects (%d)", prunedBytes, fullBytes)
	assert.LessOrEqual(t, prunedBytes, uint64(48<<20), "pruned cache for %d pods takes %.1f MiB, over the 48 MiB budget", n, mib(prunedBytes))
}

func BenchmarkPrunePod(b *testing.B) {
	p := realisticPod(1)
	b.ReportAllocs()
	for b.Loop() {
		_ = prunePod(p)
	}
}

// realisticPod approximates what a list returns for a pod in a production
// cluster: a few kilobytes of managedFields and last-applied annotation,
// env, probes and volumes. Every pod gets its own copies, as decoding a
// list gives them.
func realisticPod(i int) *corev1.Pod {
	p := fullPod()
	p.Name = fmt.Sprintf("api-%d", i)
	p.UID = types.UID(fmt.Sprintf("uid-%d", i))
	p.Annotations = map[string]string{
		"kubectl.kubernetes.io/last-applied-configuration": strings.Repeat(fmt.Sprintf(`{"k%d":"v"},`, i), 120),
		"prometheus.io/scrape":                             "true", "prometheus.io/port": "9090",
	}
	p.ManagedFields = []metav1.ManagedFieldsEntry{
		{Manager: "kube-controller-manager", FieldsV1: &metav1.FieldsV1{Raw: []byte(strings.Repeat(fmt.Sprintf(`{"f:%d":{}},`, i), 150))}},
		{Manager: "kubelet", Subresource: "status", FieldsV1: &metav1.FieldsV1{Raw: []byte(strings.Repeat(fmt.Sprintf(`{"f:s%d":{}},`, i), 150))}},
	}
	for c := range p.Spec.Containers {
		for e := range 20 {
			p.Spec.Containers[c].Env = append(p.Spec.Containers[c].Env, corev1.EnvVar{Name: fmt.Sprintf("VAR_%d_%d", i, e), Value: fmt.Sprintf("value-%d-%d", i, e)})
		}
	}
	return p
}

func heapAfter(build func() any) (uint64, any) {
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	keep := build()
	runtime.GC()
	runtime.ReadMemStats(&after)
	return after.HeapAlloc - min(before.HeapAlloc, after.HeapAlloc), keep
}

func mib(b uint64) float64 { return float64(b) / (1 << 20) }
