// Package collector watches cluster state with shared informers (one
// long-lived WATCH per resource type, not polling) and turns changes into
// sanitized messages for the backend.
//
// What is collected is decided at start: the profiles in profiles.go that
// the configuration turns on, the API server serves and RBAC permits (see
// Resolve). Each informer prunes objects before they enter its cache
// (prune.go), and each change is summarized again before it is sent
// (sanitize.go, summaries.go).
package collector

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/metadata"
	"k8s.io/client-go/metadata/metadatainformer"
	"k8s.io/client-go/tools/cache"
	metricsclient "k8s.io/metrics/pkg/client/clientset/versioned"

	"github.com/oper8-live/oper8-agent/internal/transport"
	"github.com/oper8-live/oper8-protocol/protocol"
	pb "github.com/oper8-live/oper8-protocol/protocol/kubeagentv2"
)

type Collector struct {
	kube     kubernetes.Interface
	metrics  metricsclient.Interface
	out      *transport.Outbox
	interval time.Duration
	log      *slog.Logger
	opts     Options

	// Access is the RBAC check used by Start; SSARAccess unless a test
	// replaces it.
	Access AccessFunc

	// resync=0 on both factories: rely on watch events only; periodic
	// resyncs would re-send every object to the backend for no benefit.
	typed    informers.SharedInformerFactory
	metadata metadatainformer.SharedInformerFactory
	// filtered holds a metadata factory per label selector.
	filtered map[string]metadatainformer.SharedInformerFactory
	metaAPI  metadata.Interface
	active   []collected
	live     atomic.Bool // forward deltas only after the initial sync

	snapMu     sync.Mutex
	snapCancel context.CancelFunc
	rootCtx    context.Context
}

type collected struct {
	Profile
	informer cache.SharedIndexInformer
}

func New(kube kubernetes.Interface, meta metadata.Interface, m metricsclient.Interface, out *transport.Outbox, interval time.Duration, opts Options, log *slog.Logger) *Collector {
	return &Collector{
		kube:     kube,
		metrics:  m,
		out:      out,
		interval: interval,
		log:      log,
		opts:     opts,
		Access:   SSARAccess(kube),
		typed:    informers.NewSharedInformerFactory(kube, 0),
		metadata: metadatainformer.NewSharedInformerFactory(meta, 0),
		filtered: map[string]metadatainformer.SharedInformerFactory{},
		metaAPI:  meta,
	}
}

// Start resolves what to collect, registers the informers, waits for the
// initial list, and starts the metrics poller.
func (c *Collector) Start(ctx context.Context) error {
	c.rootCtx = ctx

	profiles, skipped, err := Resolve(ctx, c.kube.Discovery(), c.Access, c.opts)
	if err != nil {
		return err
	}
	for _, s := range skipped {
		c.log.Warn("not collecting", "kind", s.Kind, "reason", s.Reason)
	}
	for _, p := range profiles {
		var gi informers.GenericInformer
		if p.MetadataOnly && p.LabelSelector != "" {
			f, ok := c.filtered[p.LabelSelector]
			if !ok {
				sel := p.LabelSelector
				f = metadatainformer.NewFilteredSharedInformerFactory(c.metaAPI, 0, metav1.NamespaceAll, func(o *metav1.ListOptions) { o.LabelSelector = sel })
				c.filtered[sel] = f
			}
			gi = f.ForResource(p.GVR)
		} else if p.MetadataOnly {
			gi = c.metadata.ForResource(p.GVR)
		} else if gi, err = c.typed.ForResource(p.GVR); err != nil {
			return fmt.Errorf("%s: %w", p.Kind, err)
		}
		inf := gi.Informer()
		if err := inf.SetTransform(transform(p.prune)); err != nil {
			return fmt.Errorf("%s: %w", p.Kind, err)
		}
		c.watch(inf, p)
		c.active = append(c.active, collected{Profile: p, informer: inf})
	}

	eventsGVR := schema.GroupVersionResource{Version: "v1", Resource: "events"}
	if reason := checkAccess(ctx, c.Access, eventsGVR); reason != "" {
		c.log.Warn("not collecting", "kind", "Event", "reason", reason)
	} else {
		evInf := c.typed.Core().V1().Events().Informer()
		if err := evInf.SetTransform(transform(func(o any) any {
			if e, ok := o.(*corev1.Event); ok {
				return pruneEvent(e)
			}
			return o
		})); err != nil {
			return err
		}
		if _, err := evInf.AddEventHandler(cache.ResourceEventHandlerFuncs{
			AddFunc:    func(o any) { c.emitEvent(o) },
			UpdateFunc: func(_, o any) { c.emitEvent(o) }, // count/lastSeen bumps
		}); err != nil {
			return err
		}
	}

	c.typed.Start(ctx.Done())
	c.metadata.Start(ctx.Done())
	for _, f := range c.filtered {
		f.Start(ctx.Done())
	}
	for typ, ok := range c.typed.WaitForCacheSync(ctx.Done()) {
		if !ok {
			return fmt.Errorf("cache sync failed for %v", typ)
		}
	}
	for gvr, ok := range c.metadata.WaitForCacheSync(ctx.Done()) {
		if !ok {
			return fmt.Errorf("cache sync failed for %v", gvr)
		}
	}
	for _, f := range c.filtered {
		for gvr, ok := range f.WaitForCacheSync(ctx.Done()) {
			if !ok {
				return fmt.Errorf("cache sync failed for %v", gvr)
			}
		}
	}
	c.live.Store(true)
	c.log.Info("informer caches synced", "kinds", c.Kinds())

	go c.metricsLoop(ctx)
	return nil
}

// Kinds lists the collected kinds, in snapshot order.
func (c *Collector) Kinds() []string {
	out := make([]string, 0, len(c.active))
	for _, a := range c.active {
		out = append(out, a.Kind)
	}
	return out
}

func transform(prune func(any) any) cache.TransformFunc {
	return func(o any) (any, error) { return prune(o), nil }
}

const upsert = pb.ResourceAction_RESOURCE_ACTION_UPSERT

func (c *Collector) watch(inf cache.SharedIndexInformer, p Profile) {
	_, _ = inf.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    func(o any) { c.emitObject(p, o) },
		UpdateFunc: func(_, o any) { c.emitObject(p, o) },
		DeleteFunc: func(o any) {
			if tomb, ok := o.(cache.DeletedFinalStateUnknown); ok {
				o = tomb.Obj
			}
			if m, err := meta.Accessor(o); err == nil {
				c.emitResource(p.Kind, pb.ResourceAction_RESOURCE_ACTION_DELETE, ObjectMeta{UID: string(m.GetUID()), Namespace: m.GetNamespace(), Name: m.GetName()})
			}
		},
	})
}

func (c *Collector) emitObject(p Profile, o any) {
	if obj, ok := p.summarize(o); ok {
		c.emitResource(p.Kind, upsert, obj)
	}
}

func (c *Collector) emitResource(kind string, action pb.ResourceAction, obj referable) {
	if !c.live.Load() {
		return // initial list is delivered via Snapshot on connect
	}
	if f := c.resourceFrame(kind, action, obj); f != nil {
		c.out.Offer(f)
	}
}

func (c *Collector) resourceFrame(kind string, action pb.ResourceAction, obj referable) *pb.AgentFrame {
	f, err := protocol.ResourceFrame(kind, action, obj.ref(), obj)
	if err != nil {
		c.log.Error("encode failed", "kind", kind, "err", err)
		return nil
	}
	return f
}

func (c *Collector) emitEvent(o any) {
	if !c.live.Load() {
		return
	}
	if e, ok := o.(*corev1.Event); ok {
		c.out.Offer(protocol.EventFrame(protocol.EventToPB(SanitizeEvent(e))))
	}
}

// Snapshot re-sends the full current state from the local cache (no API
// server calls). Called on every (re)connect so the backend can rebuild
// state after drops or restarts. A new snapshot cancels one in progress.
func (c *Collector) Snapshot() {
	c.snapMu.Lock()
	if c.snapCancel != nil {
		c.snapCancel()
	}
	ctx, cancel := context.WithCancel(c.rootCtx)
	c.snapCancel = cancel
	c.snapMu.Unlock()

	go func() {
		defer cancel()
		// The markers let the control plane tell "not sent" from "deleted
		// while disconnected": every object of these kinds comes between them.
		kinds := c.Kinds()
		if c.out.Put(ctx, protocol.SnapshotFrame(pb.Snapshot_PHASE_BEGIN, kinds)) != nil {
			return
		}
		counts := map[string]int{}
		for _, a := range c.active {
			for _, o := range a.informer.GetStore().List() {
				obj, ok := a.summarize(o)
				if !ok {
					continue
				}
				f := c.resourceFrame(a.Kind, upsert, obj)
				if f == nil {
					continue
				}
				if c.out.Put(ctx, f) != nil { // blocks: snapshots must not drop
					return
				}
				counts[a.Kind]++
			}
		}
		if c.out.Put(ctx, protocol.SnapshotFrame(pb.Snapshot_PHASE_END, kinds)) != nil {
			return
		}
		c.log.Info("snapshot sent", "counts", counts)
	}()
}

func (c *Collector) metricsLoop(ctx context.Context) {
	t := time.NewTicker(c.interval)
	defer t.Stop()
	var lastWarn time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		m, err := c.collectMetrics(ctx)
		if err != nil {
			// metrics-server is optional; don't spam logs if it's missing.
			if time.Since(lastWarn) > 10*time.Minute {
				c.log.Warn("metrics.k8s.io unavailable (is metrics-server installed?)", "err", err)
				lastWarn = time.Now()
			}
			continue
		}
		c.out.Offer(protocol.MetricsFrame(protocol.MetricsToPB(*m)))
	}
}

func (c *Collector) collectMetrics(ctx context.Context) (*protocol.Metrics, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	api := c.metrics.MetricsV1beta1()

	nodes, err := api.NodeMetricses().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	pods, err := api.PodMetricses("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}

	out := &protocol.Metrics{CollectedAt: time.Now().UTC()}
	for _, n := range nodes.Items {
		out.Nodes = append(out.Nodes, protocol.UsageSample{
			Name:        n.Name,
			CPUMilli:    n.Usage.Cpu().MilliValue(),
			MemoryBytes: n.Usage.Memory().Value(),
		})
	}
	for _, p := range pods.Items {
		var cpu, mem int64
		for _, ct := range p.Containers {
			cpu += ct.Usage.Cpu().MilliValue()
			mem += ct.Usage.Memory().Value()
		}
		out.Pods = append(out.Pods, protocol.PodUsageSample{Namespace: p.Namespace, Name: p.Name, CPUMilli: cpu, MemoryBytes: mem})
	}
	return out, nil
}
