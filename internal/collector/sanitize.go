package collector

import (
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/oper8-live/oper8-protocol/protocol"
	pb "github.com/oper8-live/oper8-protocol/protocol/kubeagentv2"
)

// Sanitization policy: we ship an explicit allowlist of fields, never the raw
// object. This is the second layer; prune.go is the first, and runs before
// objects enter the cache. Raw objects leak secrets in ways people forget about:
//   - container env values and args (--password=..., DATABASE_URL=...)
//   - the kubectl.kubernetes.io/last-applied-configuration annotation, which
//     contains the full manifest including env values
//   - managedFields, volumes with inline credentials, etc.
// Adding a field here is a security decision. Review it like one.

var allowedAnnotations = map[string]bool{
	"deployment.kubernetes.io/revision":           true,
	"kubectl.kubernetes.io/restartedAt":           true,
	"storageclass.kubernetes.io/is-default-class": true,
	// Who manages the object: a Helm release, an Argo CD application.
	// Names only; plans warn that a change will be reverted by them.
	"meta.helm.sh/release-name":      true,
	"meta.helm.sh/release-namespace": true,
	"argocd.argoproj.io/tracking-id": true,
}

type ObjectMeta struct {
	UID             string            `json:"uid"`
	Namespace       string            `json:"namespace,omitempty"`
	Name            string            `json:"name"`
	Labels          map[string]string `json:"labels,omitempty"`
	Annotations     map[string]string `json:"annotations,omitempty"`
	OwnerKind       string            `json:"ownerKind,omitempty"`
	OwnerName       string            `json:"ownerName,omitempty"`
	CreatedAt       time.Time         `json:"createdAt"`
	DeletingAt      *time.Time        `json:"deletingAt,omitempty"` // set while finalizers hold a deleted object
	ResourceVersion string            `json:"resourceVersion"`
	LastWriter      *Writer           `json:"lastWriter,omitempty"`
}

// Writer is the field manager that last wrote an object's spec or metadata:
// kubectl-edit, helm, argocd-controller, oper8. Status writes by
// controllers are not counted.
type Writer struct {
	Manager   string    `json:"manager"`
	Operation string    `json:"operation"` // Apply or Update
	Time      time.Time `json:"time"`
}

type Container struct {
	Name                  string `json:"name"`
	Image                 string `json:"image"`
	Ready                 bool   `json:"ready"`
	RestartCount          int32  `json:"restartCount"`
	State                 string `json:"state"` // running | waiting | terminated
	Reason                string `json:"reason,omitempty"`
	LastTerminationReason string `json:"lastTerminationReason,omitempty"`
	LastExitCode          int32  `json:"lastExitCode,omitempty"`
	CPURequestMilli       int64  `json:"cpuRequestMilli,omitempty"`
	MemoryLimitBytes      int64  `json:"memoryLimitBytes,omitempty"`
	// For rightsizing. Resources reports that these two are known (agents
	// before them leave both absent, which is not the same as unset).
	CPULimitMilli      int64 `json:"cpuLimitMilli,omitempty"`
	MemoryRequestBytes int64 `json:"memoryRequestBytes,omitempty"`
	Resources          bool  `json:"resources,omitempty"`
	// ImageDigest is the digest the container runs (sha256:...), from its
	// status; empty until the kubelet reports it.
	ImageDigest string `json:"imageDigest,omitempty"`
	// ImageLocal: the image has no registry digest (docker://sha256:...,
	// a bare sha256:...): it was built or loaded on the node rather than
	// pulled, so a scanner that pulls images cannot scan it.
	ImageLocal bool `json:"imageLocal,omitempty"`
}

type Pod struct {
	ObjectMeta
	Phase      string            `json:"phase"`
	NodeName   string            `json:"nodeName,omitempty"`
	Containers []Container       `json:"containers"`
	Conditions map[string]string `json:"conditions,omitempty"`
	Security   *PodSecurity      `json:"security,omitempty"`
}

type Deployment struct {
	ObjectMeta
	Replicas           int32             `json:"replicas"`
	ReadyReplicas      int32             `json:"readyReplicas"`
	UpdatedReplicas    int32             `json:"updatedReplicas"`
	AvailableReplicas  int32             `json:"availableReplicas"`
	Generation         int64             `json:"generation"`
	ObservedGeneration int64             `json:"observedGeneration"`
	Images             []string          `json:"images"`
	Conditions         map[string]string `json:"conditions,omitempty"`
	Selector           string            `json:"selector,omitempty"`
	Paused             bool              `json:"paused,omitempty"`
}

type Node struct {
	ObjectMeta
	Ready          bool              `json:"ready"`
	Unschedulable  bool              `json:"unschedulable"`
	KubeletVersion string            `json:"kubeletVersion"`
	CPUAllocMilli  int64             `json:"cpuAllocMilli"`
	MemAllocBytes  int64             `json:"memAllocBytes"`
	Taints         []string          `json:"taints,omitempty"`
	Conditions     map[string]string `json:"conditions,omitempty"`
}

// Event is the sanitized event; its JSON shape is part of the wire protocol.
type Event = protocol.Event

// referable is any sanitized object: they all embed ObjectMeta.
type referable interface{ ref() *pb.ObjectRef }

func (m ObjectMeta) ref() *pb.ObjectRef {
	return &pb.ObjectRef{Uid: m.UID, Namespace: m.Namespace, Name: m.Name}
}

func sanitizeMeta(m metav1.Object) ObjectMeta {
	out := ObjectMeta{
		UID:             string(m.GetUID()),
		Namespace:       m.GetNamespace(),
		Name:            m.GetName(),
		Labels:          m.GetLabels(),
		CreatedAt:       m.GetCreationTimestamp().Time,
		ResourceVersion: m.GetResourceVersion(),
	}
	if w := lastWriter(m.GetManagedFields()); w != nil {
		out.LastWriter = &Writer{Manager: w.Manager, Operation: string(w.Operation), Time: w.Time.Time}
	}
	if d := m.GetDeletionTimestamp(); d != nil {
		t := d.Time
		out.DeletingAt = &t
	}
	for k, v := range m.GetAnnotations() {
		if allowedAnnotations[k] {
			if out.Annotations == nil {
				out.Annotations = map[string]string{}
			}
			out.Annotations[k] = v
		}
	}
	if owners := m.GetOwnerReferences(); len(owners) > 0 {
		out.OwnerKind, out.OwnerName = owners[0].Kind, owners[0].Name
	}
	return out
}

func SanitizePod(p *corev1.Pod) Pod {
	out := Pod{
		ObjectMeta: sanitizeMeta(p),
		Phase:      string(p.Status.Phase),
		NodeName:   p.Spec.NodeName,
		Conditions: map[string]string{},
	}
	statuses := map[string]corev1.ContainerStatus{}
	for _, s := range p.Status.ContainerStatuses {
		statuses[s.Name] = s
	}
	for _, c := range p.Spec.Containers {
		// Deliberately NOT copied: c.Env, c.EnvFrom, c.Args, c.Command.
		ct := Container{
			Name:               c.Name,
			Image:              c.Image,
			CPURequestMilli:    c.Resources.Requests.Cpu().MilliValue(),
			MemoryLimitBytes:   c.Resources.Limits.Memory().Value(),
			CPULimitMilli:      c.Resources.Limits.Cpu().MilliValue(),
			MemoryRequestBytes: c.Resources.Requests.Memory().Value(),
			Resources:          true,
		}
		if s, ok := statuses[c.Name]; ok {
			ct.Ready, ct.RestartCount = s.Ready, s.RestartCount
			ct.ImageDigest = imageDigest(s.ImageID)
			ct.ImageLocal = imageLocal(s.ImageID)
			switch {
			case s.State.Running != nil:
				ct.State = "running"
			case s.State.Waiting != nil:
				ct.State, ct.Reason = "waiting", s.State.Waiting.Reason
			case s.State.Terminated != nil:
				ct.State, ct.Reason = "terminated", s.State.Terminated.Reason
			}
			if t := s.LastTerminationState.Terminated; t != nil {
				ct.LastTerminationReason, ct.LastExitCode = t.Reason, t.ExitCode
			}
		}
		out.Containers = append(out.Containers, ct)
	}
	for _, c := range p.Status.Conditions {
		out.Conditions[string(c.Type)] = string(c.Status)
	}
	out.Security = sanitizePodSecurity(p)
	return out
}

func SanitizeDeployment(d *appsv1.Deployment) Deployment {
	out := Deployment{
		ObjectMeta:         sanitizeMeta(d),
		ReadyReplicas:      d.Status.ReadyReplicas,
		UpdatedReplicas:    d.Status.UpdatedReplicas,
		AvailableReplicas:  d.Status.AvailableReplicas,
		Generation:         d.Generation,
		ObservedGeneration: d.Status.ObservedGeneration,
		Conditions:         map[string]string{},
		Selector:           selectorString(d.Spec.Selector),
		Paused:             d.Spec.Paused,
	}
	if d.Spec.Replicas != nil {
		out.Replicas = *d.Spec.Replicas
	}
	out.Images = images(d.Spec.Template)
	for _, c := range d.Status.Conditions {
		out.Conditions[string(c.Type)] = string(c.Status)
	}
	return out
}

func SanitizeNode(n *corev1.Node) Node {
	out := Node{
		ObjectMeta:     sanitizeMeta(n),
		Unschedulable:  n.Spec.Unschedulable,
		KubeletVersion: n.Status.NodeInfo.KubeletVersion,
		CPUAllocMilli:  n.Status.Allocatable.Cpu().MilliValue(),
		MemAllocBytes:  n.Status.Allocatable.Memory().Value(),
		Conditions:     map[string]string{},
	}
	for _, c := range n.Status.Conditions {
		out.Conditions[string(c.Type)] = string(c.Status)
		if c.Type == corev1.NodeReady {
			out.Ready = c.Status == corev1.ConditionTrue
		}
	}
	for _, t := range n.Spec.Taints {
		out.Taints = append(out.Taints, t.Key+"="+t.Value+":"+string(t.Effect))
	}
	return out
}

const maxEventMessage = 1024

func SanitizeEvent(e *corev1.Event) Event {
	last := e.LastTimestamp.Time
	if last.IsZero() {
		last = e.EventTime.Time
	}
	msg := e.Message
	if len(msg) > maxEventMessage {
		msg = msg[:maxEventMessage] + "…"
	}
	return Event{
		UID:       string(e.UID),
		Namespace: e.Namespace,
		Type:      e.Type,
		Reason:    e.Reason,
		Message:   msg, // free text: may still contain sensitive data from controllers
		ObjKind:   e.InvolvedObject.Kind,
		ObjName:   e.InvolvedObject.Name,
		Count:     e.Count,
		LastSeen:  last,
	}
}

// imageLocal: imageID names no registry (no repo@digest), as the runtime
// reports an image it never pulled.
func imageLocal(id string) bool {
	return id != "" && !strings.Contains(id, "@")
}

// imageDigest is the sha256 digest of a container status's imageID
// (docker.io/library/nginx@sha256:..., or a bare sha256:...).
func imageDigest(id string) string {
	if i := strings.LastIndex(id, "@"); i >= 0 {
		id = id[i+1:]
	}
	if d, ok := strings.CutPrefix(id, "sha256:"); ok && len(d) == 64 && strings.Trim(d, "0123456789abcdef") == "" {
		return id
	}
	return ""
}
