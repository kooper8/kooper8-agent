package collector

import (
	"fmt"
	"sort"
	"strconv"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	storagev1 "k8s.io/api/storage/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
)

// Wire shapes for the collected kinds. Same rules as sanitize.go:
// every field is an explicit choice, and none may carry a value from a
// Secret, a ConfigMap, an env var or an annotation outside the allowlist.

// Metadata is the summary of metadata-only kinds: custom resources and
// Helm's release Secrets. Their content is never read: the agent watches
// them through the metadata API, so the API server does not send it.
type Metadata struct {
	ObjectMeta
}

// ConfigMap: the data's keys, never a value (pruneConfigMap drops them
// before the cache). The same rule as Helm history's ConfigMap diffs.
type ConfigMap struct {
	ObjectMeta
	Keys       []string `json:"keys"`
	BinaryKeys []string `json:"binaryKeys,omitempty"`
	Immutable  bool     `json:"immutable,omitempty"`
}

// Secret: its type and the data's keys, never a value.
type Secret struct {
	ObjectMeta
	Type      string   `json:"type"`
	Keys      []string `json:"keys"`
	Immutable bool     `json:"immutable,omitempty"`
}

type Namespace struct {
	ObjectMeta
	Phase string `json:"phase"`
}

type Service struct {
	ObjectMeta
	Type         string   `json:"type"`
	ClusterIP    string   `json:"clusterIP,omitempty"`
	ExternalName string   `json:"externalName,omitempty"`
	Ports        []string `json:"ports,omitempty"` // 80:8080/TCP, 443:https/TCP, 30080 on nodes
	Selector     string   `json:"selector,omitempty"`
	External     []string `json:"external,omitempty"` // load balancer IPs and hostnames
}

type PersistentVolumeClaim struct {
	ObjectMeta
	Phase         string   `json:"phase"`
	StorageClass  string   `json:"storageClass,omitempty"`
	VolumeName    string   `json:"volumeName,omitempty"`
	AccessModes   []string `json:"accessModes,omitempty"`
	RequestBytes  int64    `json:"requestBytes,omitempty"`
	CapacityBytes int64    `json:"capacityBytes,omitempty"`
}

type PersistentVolume struct {
	ObjectMeta
	Phase         string   `json:"phase"`
	StorageClass  string   `json:"storageClass,omitempty"`
	CapacityBytes int64    `json:"capacityBytes,omitempty"`
	AccessModes   []string `json:"accessModes,omitempty"`
	ReclaimPolicy string   `json:"reclaimPolicy,omitempty"`
	Claim         string   `json:"claim,omitempty"` // namespace/name
}

type ReplicaSet struct {
	ObjectMeta
	Replicas          int32    `json:"replicas"`
	ReadyReplicas     int32    `json:"readyReplicas"`
	AvailableReplicas int32    `json:"availableReplicas"`
	Images            []string `json:"images"`
	Selector          string   `json:"selector,omitempty"`
}

type StatefulSet struct {
	ObjectMeta
	Replicas           int32    `json:"replicas"`
	ReadyReplicas      int32    `json:"readyReplicas"`
	CurrentReplicas    int32    `json:"currentReplicas"`
	UpdatedReplicas    int32    `json:"updatedReplicas"`
	AvailableReplicas  int32    `json:"availableReplicas"`
	Generation         int64    `json:"generation"`
	ObservedGeneration int64    `json:"observedGeneration"`
	ServiceName        string   `json:"serviceName,omitempty"`
	Images             []string `json:"images"`
	Selector           string   `json:"selector,omitempty"`
}

type DaemonSet struct {
	ObjectMeta
	Desired            int32    `json:"desired"`
	Current            int32    `json:"current"`
	Ready              int32    `json:"ready"`
	Updated            int32    `json:"updated"`
	Available          int32    `json:"available"`
	Misscheduled       int32    `json:"misscheduled,omitempty"`
	Generation         int64    `json:"generation"`
	ObservedGeneration int64    `json:"observedGeneration"`
	Images             []string `json:"images"`
	Selector           string   `json:"selector,omitempty"`
}

type Job struct {
	ObjectMeta
	Completions    *int32            `json:"completions,omitempty"`
	Parallelism    *int32            `json:"parallelism,omitempty"`
	Active         int32             `json:"active"`
	Succeeded      int32             `json:"succeeded"`
	Failed         int32             `json:"failed"`
	Suspended      bool              `json:"suspended,omitempty"`
	StartedAt      *time.Time        `json:"startedAt,omitempty"`
	CompletedAt    *time.Time        `json:"completedAt,omitempty"`
	Images         []string          `json:"images"`
	Conditions     map[string]string `json:"conditions,omitempty"`
	FailureReasons []string          `json:"failureReasons,omitempty"`
}

type CronJob struct {
	ObjectMeta
	Schedule        string     `json:"schedule"`
	TimeZone        string     `json:"timeZone,omitempty"`
	Suspended       bool       `json:"suspended,omitempty"`
	Active          []string   `json:"active,omitempty"` // names of running Jobs
	LastScheduledAt *time.Time `json:"lastScheduledAt,omitempty"`
	LastSucceededAt *time.Time `json:"lastSucceededAt,omitempty"`
	Images          []string   `json:"images"`
}

type IngressPath struct {
	Path    string `json:"path,omitempty"`
	Backend string `json:"backend"` // service:port, or Kind/name for a resource backend
}

type IngressRule struct {
	Host  string        `json:"host,omitempty"`
	Paths []IngressPath `json:"paths,omitempty"`
}

type Ingress struct {
	ObjectMeta
	Class          string        `json:"class,omitempty"`
	DefaultBackend string        `json:"defaultBackend,omitempty"`
	Rules          []IngressRule `json:"rules,omitempty"`
	TLSHosts       []string      `json:"tlsHosts,omitempty"`
	External       []string      `json:"external,omitempty"`
}

type NetworkPolicy struct {
	ObjectMeta
	PodSelector  string   `json:"podSelector"` // "" selects every pod in the namespace
	PolicyTypes  []string `json:"policyTypes,omitempty"`
	IngressRules int      `json:"ingressRules"`
	EgressRules  int      `json:"egressRules"`
}

type HorizontalPodAutoscaler struct {
	ObjectMeta
	Target          string            `json:"target"` // Kind/name
	MinReplicas     int32             `json:"minReplicas"`
	MaxReplicas     int32             `json:"maxReplicas"`
	CurrentReplicas int32             `json:"currentReplicas"`
	DesiredReplicas int32             `json:"desiredReplicas"`
	Metrics         []string          `json:"metrics,omitempty"` // cpu 80%, memory 512Mi, Pods/requests_per_second 100
	Conditions      map[string]string `json:"conditions,omitempty"`
	Limited         string            `json:"limited,omitempty"` // ScalingLimited reason when true
}

type PodDisruptionBudget struct {
	ObjectMeta
	MinAvailable       string `json:"minAvailable,omitempty"`
	MaxUnavailable     string `json:"maxUnavailable,omitempty"`
	Selector           string `json:"selector,omitempty"`
	CurrentHealthy     int32  `json:"currentHealthy"`
	DesiredHealthy     int32  `json:"desiredHealthy"`
	DisruptionsAllowed int32  `json:"disruptionsAllowed"`
	ExpectedPods       int32  `json:"expectedPods"`
}

type StorageClass struct {
	ObjectMeta
	Provisioner    string `json:"provisioner"`
	ReclaimPolicy  string `json:"reclaimPolicy,omitempty"`
	BindingMode    string `json:"bindingMode,omitempty"`
	AllowExpansion bool   `json:"allowExpansion,omitempty"`
	Default        bool   `json:"default,omitempty"`
}

// ---- helpers ----

func images(t corev1.PodTemplateSpec) []string {
	var out []string
	for _, c := range t.Spec.Containers {
		out = append(out, c.Image)
	}
	return out
}

// selectorString renders a label selector the way kubectl accepts it:
// app=web,tier in (a,b). An empty selector renders as "".
func selectorString(s *metav1.LabelSelector) string {
	if s == nil {
		return ""
	}
	sel, err := metav1.LabelSelectorAsSelector(s)
	if err != nil {
		return metav1.FormatLabelSelector(s)
	}
	return sel.String()
}

func timePtr(t *metav1.Time) *time.Time {
	if t == nil || t.IsZero() {
		return nil
	}
	v := t.Time
	return &v
}

func modes(in []corev1.PersistentVolumeAccessMode) []string {
	var out []string
	for _, m := range in {
		out = append(out, string(m))
	}
	return out
}

func deref[T any](p *T) T {
	var zero T
	if p == nil {
		return zero
	}
	return *p
}

// ---- summaries ----

func SanitizeMetadata(m *metav1.PartialObjectMetadata) Metadata {
	return Metadata{ObjectMeta: sanitizeMeta(m)}
}

// HelmRevision is one stored revision of a Helm release: a Secret with
// label owner=helm, read through the metadata API. Helm's labels carry
// the release, revision and status; the encoded release (chart, values,
// rendered manifest) is in the Secret's data, which is never read.
type HelmRevision struct {
	ObjectMeta
	Release   string     `json:"release"`
	Revision  int        `json:"revision"`
	Status    string     `json:"status"`
	UpdatedAt *time.Time `json:"updatedAt,omitempty"`
}

func SanitizeHelmRevision(m *metav1.PartialObjectMetadata) HelmRevision {
	l := m.GetLabels()
	out := HelmRevision{ObjectMeta: sanitizeMeta(m), Release: l["name"], Status: l["status"]}
	out.Revision, _ = strconv.Atoi(l["version"])
	if sec, err := strconv.ParseInt(l["modifiedAt"], 10, 64); err == nil && sec > 0 {
		t := time.Unix(sec, 0).UTC()
		out.UpdatedAt = &t
	}
	return out
}

// sortedKeys returns m's keys in order: the wire must not churn on map order.
func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func SanitizeConfigMap(c *corev1.ConfigMap) ConfigMap {
	out := ConfigMap{ObjectMeta: sanitizeMeta(c), Keys: sortedKeys(c.Data), Immutable: deref(c.Immutable)}
	if len(c.BinaryData) > 0 {
		out.BinaryKeys = sortedKeys(c.BinaryData)
	}
	return out
}

func SanitizeSecret(s *corev1.Secret) Secret {
	keys := map[string]struct{}{}
	for k := range s.Data {
		keys[k] = struct{}{}
	}
	for k := range s.StringData {
		keys[k] = struct{}{}
	}
	return Secret{ObjectMeta: sanitizeMeta(s), Type: string(s.Type), Keys: sortedKeys(keys), Immutable: deref(s.Immutable)}
}

func SanitizeNamespace(n *corev1.Namespace) Namespace {
	return Namespace{ObjectMeta: sanitizeMeta(n), Phase: string(n.Status.Phase)}
}

func SanitizeService(s *corev1.Service) Service {
	out := Service{
		ObjectMeta: sanitizeMeta(s), Type: string(s.Spec.Type), ClusterIP: s.Spec.ClusterIP,
		ExternalName: s.Spec.ExternalName,
	}
	if len(s.Spec.Selector) > 0 {
		out.Selector = labels.SelectorFromSet(s.Spec.Selector).String()
	}
	for _, p := range s.Spec.Ports {
		port := fmt.Sprintf("%d", p.Port)
		if t := p.TargetPort.String(); t != "" && t != "0" && t != port {
			port += ":" + t
		}
		port += "/" + string(p.Protocol)
		if p.NodePort != 0 {
			port += fmt.Sprintf(" (node %d)", p.NodePort)
		}
		out.Ports = append(out.Ports, port)
	}
	for _, i := range s.Status.LoadBalancer.Ingress {
		out.External = append(out.External, firstNonEmpty(i.IP, i.Hostname))
	}
	return out
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

func SanitizePVC(c *corev1.PersistentVolumeClaim) PersistentVolumeClaim {
	return PersistentVolumeClaim{
		ObjectMeta: sanitizeMeta(c), Phase: string(c.Status.Phase), StorageClass: deref(c.Spec.StorageClassName),
		VolumeName: c.Spec.VolumeName, AccessModes: modes(c.Spec.AccessModes),
		RequestBytes:  c.Spec.Resources.Requests.Storage().Value(),
		CapacityBytes: c.Status.Capacity.Storage().Value(),
	}
}

func SanitizePV(v *corev1.PersistentVolume) PersistentVolume {
	out := PersistentVolume{
		ObjectMeta: sanitizeMeta(v), Phase: string(v.Status.Phase), StorageClass: v.Spec.StorageClassName,
		CapacityBytes: v.Spec.Capacity.Storage().Value(), AccessModes: modes(v.Spec.AccessModes),
		ReclaimPolicy: string(v.Spec.PersistentVolumeReclaimPolicy),
	}
	if r := v.Spec.ClaimRef; r != nil {
		out.Claim = r.Namespace + "/" + r.Name
	}
	return out
}

func SanitizeReplicaSet(r *appsv1.ReplicaSet) ReplicaSet {
	return ReplicaSet{
		ObjectMeta: sanitizeMeta(r), Replicas: deref(r.Spec.Replicas), ReadyReplicas: r.Status.ReadyReplicas,
		AvailableReplicas: r.Status.AvailableReplicas, Images: images(r.Spec.Template), Selector: selectorString(r.Spec.Selector),
	}
}

func SanitizeStatefulSet(s *appsv1.StatefulSet) StatefulSet {
	return StatefulSet{
		ObjectMeta: sanitizeMeta(s), Replicas: deref(s.Spec.Replicas), ReadyReplicas: s.Status.ReadyReplicas,
		CurrentReplicas: s.Status.CurrentReplicas, UpdatedReplicas: s.Status.UpdatedReplicas,
		AvailableReplicas: s.Status.AvailableReplicas, Generation: s.Generation,
		ObservedGeneration: s.Status.ObservedGeneration, ServiceName: s.Spec.ServiceName,
		Images: images(s.Spec.Template), Selector: selectorString(s.Spec.Selector),
	}
}

func SanitizeDaemonSet(d *appsv1.DaemonSet) DaemonSet {
	st := d.Status
	return DaemonSet{
		ObjectMeta: sanitizeMeta(d), Desired: st.DesiredNumberScheduled, Current: st.CurrentNumberScheduled,
		Ready: st.NumberReady, Updated: st.UpdatedNumberScheduled, Available: st.NumberAvailable,
		Misscheduled: st.NumberMisscheduled, Generation: d.Generation, ObservedGeneration: st.ObservedGeneration,
		Images: images(d.Spec.Template), Selector: selectorString(d.Spec.Selector),
	}
}

func SanitizeJob(j *batchv1.Job) Job {
	out := Job{
		ObjectMeta: sanitizeMeta(j), Completions: j.Spec.Completions, Parallelism: j.Spec.Parallelism,
		Active: j.Status.Active, Succeeded: j.Status.Succeeded, Failed: j.Status.Failed,
		Suspended: deref(j.Spec.Suspend), StartedAt: timePtr(j.Status.StartTime),
		CompletedAt: timePtr(j.Status.CompletionTime), Images: images(j.Spec.Template),
	}
	for _, c := range j.Status.Conditions {
		if out.Conditions == nil {
			out.Conditions = map[string]string{}
		}
		out.Conditions[string(c.Type)] = string(c.Status)
		if c.Type == batchv1.JobFailed && c.Status == corev1.ConditionTrue && c.Reason != "" {
			out.FailureReasons = append(out.FailureReasons, c.Reason)
		}
	}
	return out
}

func SanitizeCronJob(c *batchv1.CronJob) CronJob {
	out := CronJob{
		ObjectMeta: sanitizeMeta(c), Schedule: c.Spec.Schedule, TimeZone: deref(c.Spec.TimeZone),
		Suspended: deref(c.Spec.Suspend), LastScheduledAt: timePtr(c.Status.LastScheduleTime),
		LastSucceededAt: timePtr(c.Status.LastSuccessfulTime), Images: images(c.Spec.JobTemplate.Spec.Template),
	}
	for _, a := range c.Status.Active {
		out.Active = append(out.Active, a.Name)
	}
	return out
}

func ingressBackend(b *networkingv1.IngressBackend) string {
	switch {
	case b == nil:
		return ""
	case b.Service != nil:
		port := b.Service.Port.Name
		if port == "" {
			port = fmt.Sprintf("%d", b.Service.Port.Number)
		}
		return b.Service.Name + ":" + port
	case b.Resource != nil:
		return b.Resource.Kind + "/" + b.Resource.Name
	}
	return ""
}

func SanitizeIngress(i *networkingv1.Ingress) Ingress {
	out := Ingress{ObjectMeta: sanitizeMeta(i), Class: deref(i.Spec.IngressClassName), DefaultBackend: ingressBackend(i.Spec.DefaultBackend)}
	for _, r := range i.Spec.Rules {
		rule := IngressRule{Host: r.Host}
		if r.HTTP != nil {
			for _, p := range r.HTTP.Paths {
				rule.Paths = append(rule.Paths, IngressPath{Path: p.Path, Backend: ingressBackend(&p.Backend)})
			}
		}
		out.Rules = append(out.Rules, rule)
	}
	for _, t := range i.Spec.TLS {
		out.TLSHosts = append(out.TLSHosts, t.Hosts...)
	}
	for _, l := range i.Status.LoadBalancer.Ingress {
		out.External = append(out.External, firstNonEmpty(l.IP, l.Hostname))
	}
	return out
}

func SanitizeNetworkPolicy(n *networkingv1.NetworkPolicy) NetworkPolicy {
	out := NetworkPolicy{
		ObjectMeta: sanitizeMeta(n), PodSelector: selectorString(&n.Spec.PodSelector),
		IngressRules: len(n.Spec.Ingress), EgressRules: len(n.Spec.Egress),
	}
	for _, t := range n.Spec.PolicyTypes {
		out.PolicyTypes = append(out.PolicyTypes, string(t))
	}
	return out
}

func SanitizeHPA(h *autoscalingv2.HorizontalPodAutoscaler) HorizontalPodAutoscaler {
	out := HorizontalPodAutoscaler{
		ObjectMeta: sanitizeMeta(h), Target: h.Spec.ScaleTargetRef.Kind + "/" + h.Spec.ScaleTargetRef.Name,
		MinReplicas: deref(h.Spec.MinReplicas), MaxReplicas: h.Spec.MaxReplicas,
		CurrentReplicas: h.Status.CurrentReplicas, DesiredReplicas: h.Status.DesiredReplicas,
	}
	if out.MinReplicas == 0 {
		out.MinReplicas = 1 // the API default
	}
	for _, m := range h.Spec.Metrics {
		out.Metrics = append(out.Metrics, hpaMetric(m))
	}
	for _, c := range h.Status.Conditions {
		if out.Conditions == nil {
			out.Conditions = map[string]string{}
		}
		out.Conditions[string(c.Type)] = string(c.Status)
		if c.Type == autoscalingv2.ScalingLimited && c.Status == corev1.ConditionTrue {
			out.Limited = c.Reason
		}
	}
	return out
}

func hpaMetric(m autoscalingv2.MetricSpec) string {
	target := func(t autoscalingv2.MetricTarget) string {
		switch {
		case t.AverageUtilization != nil:
			return fmt.Sprintf("%d%%", *t.AverageUtilization)
		case t.AverageValue != nil:
			return t.AverageValue.String()
		case t.Value != nil:
			return t.Value.String()
		}
		return "?"
	}
	switch {
	case m.Resource != nil:
		return string(m.Resource.Name) + " " + target(m.Resource.Target)
	case m.ContainerResource != nil:
		return m.ContainerResource.Container + "/" + string(m.ContainerResource.Name) + " " + target(m.ContainerResource.Target)
	case m.Pods != nil:
		return "Pods/" + m.Pods.Metric.Name + " " + target(m.Pods.Target)
	case m.Object != nil:
		return m.Object.DescribedObject.Kind + "/" + m.Object.Metric.Name + " " + target(m.Object.Target)
	case m.External != nil:
		return "External/" + m.External.Metric.Name + " " + target(m.External.Target)
	}
	return string(m.Type)
}

func SanitizePDB(p *policyv1.PodDisruptionBudget) PodDisruptionBudget {
	out := PodDisruptionBudget{
		ObjectMeta: sanitizeMeta(p), Selector: selectorString(p.Spec.Selector),
		CurrentHealthy: p.Status.CurrentHealthy, DesiredHealthy: p.Status.DesiredHealthy,
		DisruptionsAllowed: p.Status.DisruptionsAllowed, ExpectedPods: p.Status.ExpectedPods,
	}
	if v := p.Spec.MinAvailable; v != nil {
		out.MinAvailable = v.String()
	}
	if v := p.Spec.MaxUnavailable; v != nil {
		out.MaxUnavailable = v.String()
	}
	return out
}

func SanitizeStorageClass(s *storagev1.StorageClass) StorageClass {
	out := StorageClass{
		ObjectMeta: sanitizeMeta(s), Provisioner: s.Provisioner, AllowExpansion: deref(s.AllowVolumeExpansion),
		Default: s.Annotations["storageclass.kubernetes.io/is-default-class"] == "true",
	}
	if s.ReclaimPolicy != nil {
		out.ReclaimPolicy = string(*s.ReclaimPolicy)
	}
	if s.VolumeBindingMode != nil {
		out.BindingMode = string(*s.VolumeBindingMode)
	}
	return out
}
