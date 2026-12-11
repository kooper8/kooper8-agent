package collector

import (
	appsv1 "k8s.io/api/apps/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	storagev1 "k8s.io/api/storage/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Pruning is the first sanitization layer. It runs as the informer's
// transform, before an object enters the agent's cache, and builds a new
// object of the same type from an allowlist of fields. Nothing else of the
// original is kept: env values, args, probes, volumes, annotations,
// managedFields, ConfigMap and Secret data never reach the cache, and the
// cache holds a fraction of the memory full objects would take.
//
// Each prune function constructs; none deletes from or mutates its input.
// That makes them safe on objects client-go still holds elsewhere, and
// idempotent, which client-go requires of transforms.
//
// The summaries in sanitize.go are the second layer: they read the pruned
// object and decide the wire shape. TestPruneKeepsSummary checks that
// pruning never removes a field a summary reads.

func pruneMeta(m metav1.ObjectMeta) metav1.ObjectMeta {
	out := metav1.ObjectMeta{
		Name:              m.Name,
		Namespace:         m.Namespace,
		UID:               m.UID,
		ResourceVersion:   m.ResourceVersion,
		Generation:        m.Generation,
		CreationTimestamp: m.CreationTimestamp,
		DeletionTimestamp: m.DeletionTimestamp,
		Labels:            m.Labels,
	}
	for k, v := range m.Annotations {
		if allowedAnnotations[k] {
			if out.Annotations == nil {
				out.Annotations = map[string]string{}
			}
			out.Annotations[k] = v
		}
	}
	// Of managedFields, only who last wrote spec or metadata, and when: the
	// change ledger attributes changes with it. The field paths are dropped;
	// they can name ConfigMap and Secret keys.
	if w := lastWriter(m.ManagedFields); w != nil {
		out.ManagedFields = []metav1.ManagedFieldsEntry{{Manager: w.Manager, Operation: w.Operation, Time: w.Time}}
	}
	for _, o := range m.OwnerReferences {
		out.OwnerReferences = append(out.OwnerReferences, metav1.OwnerReference{
			APIVersion: o.APIVersion, Kind: o.Kind, Name: o.Name, UID: o.UID, Controller: o.Controller,
		})
	}
	return out
}

// lastWriter is the most recent managedFields entry for the main resource
// (not a subresource such as status), or nil.
func lastWriter(entries []metav1.ManagedFieldsEntry) *metav1.ManagedFieldsEntry {
	var last *metav1.ManagedFieldsEntry
	for i := range entries {
		e := &entries[i]
		// Status writes are controllers reporting, not someone changing
		// the object; a scale subresource write (kubectl scale) is.
		if e.Subresource == "status" || e.Time == nil {
			continue
		}
		if last == nil || e.Time.After(last.Time.Time) {
			last = e
		}
	}
	return last
}

func pruneConditions[C any](in []C, f func(C) C) []C {
	if len(in) == 0 {
		return nil
	}
	out := make([]C, len(in))
	for i, c := range in {
		out[i] = f(c)
	}
	return out
}

// pruneContainers keeps what identifies a container and what it asks of
// the node. Deliberately dropped: Command, Args, Env, EnvFrom (secrets in
// plain sight), probes (HTTP headers carry tokens), volume mounts,
// lifecycle hooks and security context.
func pruneContainers(in []corev1.Container) []corev1.Container {
	if len(in) == 0 {
		return nil
	}
	out := make([]corev1.Container, len(in))
	for i, c := range in {
		out[i] = corev1.Container{
			Name:  c.Name,
			Image: c.Image,
			Resources: corev1.ResourceRequirements{
				Requests: c.Resources.Requests,
				Limits:   c.Resources.Limits,
			},
		}
		for _, p := range c.Ports {
			out[i].Ports = append(out[i].Ports, corev1.ContainerPort{Name: p.Name, ContainerPort: p.ContainerPort, HostPort: p.HostPort, Protocol: p.Protocol})
		}
		out[i].SecurityContext = pruneSecurityContext(c.SecurityContext)
	}
	return out
}

func prunePodTemplate(t corev1.PodTemplateSpec) corev1.PodTemplateSpec {
	return corev1.PodTemplateSpec{
		ObjectMeta: metav1.ObjectMeta{Labels: t.Labels},
		Spec:       corev1.PodSpec{Containers: pruneContainers(t.Spec.Containers)},
	}
}

func pruneSelector(s *metav1.LabelSelector) *metav1.LabelSelector {
	if s == nil {
		return nil
	}
	return s.DeepCopy() // only labels and operators: nothing to drop
}

func pruneContainerStatuses(in []corev1.ContainerStatus) []corev1.ContainerStatus {
	if len(in) == 0 {
		return nil
	}
	out := make([]corev1.ContainerStatus, len(in))
	for i, s := range in {
		// State messages are free text from the runtime; only reasons and
		// exit codes are kept.
		out[i] = corev1.ContainerStatus{
			Name: s.Name, Ready: s.Ready, RestartCount: s.RestartCount,
			// ImageID carries the digest the container runs, which matches
			// it to its image scan.
			ImageID:              s.ImageID,
			State:                pruneContainerState(s.State),
			LastTerminationState: pruneContainerState(s.LastTerminationState),
		}
	}
	return out
}

func pruneContainerState(s corev1.ContainerState) corev1.ContainerState {
	var out corev1.ContainerState
	if s.Running != nil {
		out.Running = &corev1.ContainerStateRunning{StartedAt: s.Running.StartedAt}
	}
	if s.Waiting != nil {
		out.Waiting = &corev1.ContainerStateWaiting{Reason: s.Waiting.Reason}
	}
	if t := s.Terminated; t != nil {
		out.Terminated = &corev1.ContainerStateTerminated{Reason: t.Reason, ExitCode: t.ExitCode, FinishedAt: t.FinishedAt}
	}
	return out
}

func prunePod(p *corev1.Pod) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: pruneMeta(p.ObjectMeta),
		Spec: corev1.PodSpec{
			NodeName:   p.Spec.NodeName,
			Containers: pruneContainers(p.Spec.Containers),
			// For Pod Security Standards: see security.go.
			InitContainers:               pruneSecurityContainers(p.Spec.InitContainers),
			EphemeralContainers:          pruneEphemeral(p.Spec.EphemeralContainers),
			Volumes:                      pruneHostPathVolumes(p.Spec.Volumes),
			SecurityContext:              prunePodSecurityContext(p.Spec.SecurityContext),
			HostNetwork:                  p.Spec.HostNetwork,
			HostPID:                      p.Spec.HostPID,
			HostIPC:                      p.Spec.HostIPC,
			ServiceAccountName:           p.Spec.ServiceAccountName,
			AutomountServiceAccountToken: p.Spec.AutomountServiceAccountToken,
		},
		Status: corev1.PodStatus{
			Phase:             p.Status.Phase,
			ContainerStatuses: pruneContainerStatuses(p.Status.ContainerStatuses),
			Conditions: pruneConditions(p.Status.Conditions, func(c corev1.PodCondition) corev1.PodCondition {
				return corev1.PodCondition{Type: c.Type, Status: c.Status}
			}),
		},
	}
}

func pruneNode(n *corev1.Node) *corev1.Node {
	return &corev1.Node{
		ObjectMeta: pruneMeta(n.ObjectMeta),
		Spec:       corev1.NodeSpec{Unschedulable: n.Spec.Unschedulable, Taints: n.Spec.Taints},
		Status: corev1.NodeStatus{
			Allocatable: n.Status.Allocatable,
			NodeInfo:    corev1.NodeSystemInfo{KubeletVersion: n.Status.NodeInfo.KubeletVersion},
			Conditions: pruneConditions(n.Status.Conditions, func(c corev1.NodeCondition) corev1.NodeCondition {
				return corev1.NodeCondition{Type: c.Type, Status: c.Status}
			}),
		},
	}
}

func pruneNamespace(n *corev1.Namespace) *corev1.Namespace {
	return &corev1.Namespace{ObjectMeta: pruneMeta(n.ObjectMeta), Status: corev1.NamespaceStatus{Phase: n.Status.Phase}}
}

func pruneService(s *corev1.Service) *corev1.Service {
	out := &corev1.Service{
		ObjectMeta: pruneMeta(s.ObjectMeta),
		Spec: corev1.ServiceSpec{
			Type: s.Spec.Type, ClusterIP: s.Spec.ClusterIP, ExternalName: s.Spec.ExternalName,
			Selector: s.Spec.Selector,
		},
	}
	for _, p := range s.Spec.Ports {
		out.Spec.Ports = append(out.Spec.Ports, corev1.ServicePort{
			Name: p.Name, Protocol: p.Protocol, Port: p.Port, TargetPort: p.TargetPort, NodePort: p.NodePort,
		})
	}
	for _, i := range s.Status.LoadBalancer.Ingress {
		out.Status.LoadBalancer.Ingress = append(out.Status.LoadBalancer.Ingress, corev1.LoadBalancerIngress{IP: i.IP, Hostname: i.Hostname})
	}
	return out
}

func prunePVC(c *corev1.PersistentVolumeClaim) *corev1.PersistentVolumeClaim {
	return &corev1.PersistentVolumeClaim{
		ObjectMeta: pruneMeta(c.ObjectMeta),
		Spec: corev1.PersistentVolumeClaimSpec{
			AccessModes: c.Spec.AccessModes, StorageClassName: c.Spec.StorageClassName, VolumeName: c.Spec.VolumeName,
			Resources: corev1.VolumeResourceRequirements{Requests: c.Spec.Resources.Requests},
		},
		Status: corev1.PersistentVolumeClaimStatus{Phase: c.Status.Phase, Capacity: c.Status.Capacity},
	}
}

// prunePV drops the volume source entirely: CSI volume attributes, iSCSI,
// RBD and flex options can all carry credentials.
func prunePV(v *corev1.PersistentVolume) *corev1.PersistentVolume {
	out := &corev1.PersistentVolume{
		ObjectMeta: pruneMeta(v.ObjectMeta),
		Spec: corev1.PersistentVolumeSpec{
			Capacity: v.Spec.Capacity, AccessModes: v.Spec.AccessModes, StorageClassName: v.Spec.StorageClassName,
			PersistentVolumeReclaimPolicy: v.Spec.PersistentVolumeReclaimPolicy,
		},
		Status: corev1.PersistentVolumeStatus{Phase: v.Status.Phase},
	}
	if r := v.Spec.ClaimRef; r != nil {
		out.Spec.ClaimRef = &corev1.ObjectReference{Namespace: r.Namespace, Name: r.Name}
	}
	return out
}

func pruneDeployment(d *appsv1.Deployment) *appsv1.Deployment {
	return &appsv1.Deployment{
		ObjectMeta: pruneMeta(d.ObjectMeta),
		Spec: appsv1.DeploymentSpec{
			Replicas: d.Spec.Replicas, Selector: pruneSelector(d.Spec.Selector), Paused: d.Spec.Paused,
			Template: prunePodTemplate(d.Spec.Template),
		},
		Status: appsv1.DeploymentStatus{
			ObservedGeneration: d.Status.ObservedGeneration,
			ReadyReplicas:      d.Status.ReadyReplicas, UpdatedReplicas: d.Status.UpdatedReplicas,
			AvailableReplicas: d.Status.AvailableReplicas,
			Conditions: pruneConditions(d.Status.Conditions, func(c appsv1.DeploymentCondition) appsv1.DeploymentCondition {
				return appsv1.DeploymentCondition{Type: c.Type, Status: c.Status, Reason: c.Reason}
			}),
		},
	}
}

func pruneReplicaSet(r *appsv1.ReplicaSet) *appsv1.ReplicaSet {
	return &appsv1.ReplicaSet{
		ObjectMeta: pruneMeta(r.ObjectMeta),
		Spec: appsv1.ReplicaSetSpec{
			Replicas: r.Spec.Replicas, Selector: pruneSelector(r.Spec.Selector), Template: prunePodTemplate(r.Spec.Template),
		},
		Status: appsv1.ReplicaSetStatus{ReadyReplicas: r.Status.ReadyReplicas, AvailableReplicas: r.Status.AvailableReplicas},
	}
}

func pruneStatefulSet(s *appsv1.StatefulSet) *appsv1.StatefulSet {
	return &appsv1.StatefulSet{
		ObjectMeta: pruneMeta(s.ObjectMeta),
		Spec: appsv1.StatefulSetSpec{
			Replicas: s.Spec.Replicas, Selector: pruneSelector(s.Spec.Selector), ServiceName: s.Spec.ServiceName,
			Template: prunePodTemplate(s.Spec.Template),
		},
		Status: appsv1.StatefulSetStatus{
			ObservedGeneration: s.Status.ObservedGeneration,
			ReadyReplicas:      s.Status.ReadyReplicas, CurrentReplicas: s.Status.CurrentReplicas,
			UpdatedReplicas: s.Status.UpdatedReplicas, AvailableReplicas: s.Status.AvailableReplicas,
		},
	}
}

func pruneDaemonSet(d *appsv1.DaemonSet) *appsv1.DaemonSet {
	return &appsv1.DaemonSet{
		ObjectMeta: pruneMeta(d.ObjectMeta),
		Spec:       appsv1.DaemonSetSpec{Selector: pruneSelector(d.Spec.Selector), Template: prunePodTemplate(d.Spec.Template)},
		Status: appsv1.DaemonSetStatus{
			ObservedGeneration:     d.Status.ObservedGeneration,
			DesiredNumberScheduled: d.Status.DesiredNumberScheduled, CurrentNumberScheduled: d.Status.CurrentNumberScheduled,
			NumberReady: d.Status.NumberReady, UpdatedNumberScheduled: d.Status.UpdatedNumberScheduled,
			NumberAvailable: d.Status.NumberAvailable, NumberMisscheduled: d.Status.NumberMisscheduled,
		},
	}
}

func pruneJob(j *batchv1.Job) *batchv1.Job {
	return &batchv1.Job{
		ObjectMeta: pruneMeta(j.ObjectMeta),
		Spec: batchv1.JobSpec{
			Completions: j.Spec.Completions, Parallelism: j.Spec.Parallelism, Suspend: j.Spec.Suspend,
			Template: prunePodTemplate(j.Spec.Template),
		},
		Status: batchv1.JobStatus{
			Active: j.Status.Active, Succeeded: j.Status.Succeeded, Failed: j.Status.Failed,
			StartTime: j.Status.StartTime, CompletionTime: j.Status.CompletionTime,
			Conditions: pruneConditions(j.Status.Conditions, func(c batchv1.JobCondition) batchv1.JobCondition {
				return batchv1.JobCondition{Type: c.Type, Status: c.Status, Reason: c.Reason}
			}),
		},
	}
}

func pruneCronJob(c *batchv1.CronJob) *batchv1.CronJob {
	out := &batchv1.CronJob{
		ObjectMeta: pruneMeta(c.ObjectMeta),
		Spec: batchv1.CronJobSpec{
			Schedule: c.Spec.Schedule, TimeZone: c.Spec.TimeZone, Suspend: c.Spec.Suspend,
			JobTemplate: batchv1.JobTemplateSpec{Spec: batchv1.JobSpec{Template: prunePodTemplate(c.Spec.JobTemplate.Spec.Template)}},
		},
		Status: batchv1.CronJobStatus{LastScheduleTime: c.Status.LastScheduleTime, LastSuccessfulTime: c.Status.LastSuccessfulTime},
	}
	for _, a := range c.Status.Active {
		out.Status.Active = append(out.Status.Active, corev1.ObjectReference{Name: a.Name})
	}
	return out
}

func pruneIngress(i *networkingv1.Ingress) *networkingv1.Ingress {
	out := &networkingv1.Ingress{
		ObjectMeta: pruneMeta(i.ObjectMeta),
		Spec:       networkingv1.IngressSpec{IngressClassName: i.Spec.IngressClassName, DefaultBackend: i.Spec.DefaultBackend},
	}
	for _, r := range i.Spec.Rules {
		rule := networkingv1.IngressRule{Host: r.Host}
		if r.HTTP != nil {
			rule.HTTP = &networkingv1.HTTPIngressRuleValue{}
			for _, p := range r.HTTP.Paths {
				rule.HTTP.Paths = append(rule.HTTP.Paths, networkingv1.HTTPIngressPath{Path: p.Path, PathType: p.PathType, Backend: p.Backend})
			}
		}
		out.Spec.Rules = append(out.Spec.Rules, rule)
	}
	for _, t := range i.Spec.TLS {
		out.Spec.TLS = append(out.Spec.TLS, networkingv1.IngressTLS{Hosts: t.Hosts}) // the Secret's name is dropped too
	}
	for _, l := range i.Status.LoadBalancer.Ingress {
		out.Status.LoadBalancer.Ingress = append(out.Status.LoadBalancer.Ingress, networkingv1.IngressLoadBalancerIngress{IP: l.IP, Hostname: l.Hostname})
	}
	return out
}

func pruneNetworkPolicy(n *networkingv1.NetworkPolicy) *networkingv1.NetworkPolicy {
	// Rules are kept whole: peers and ports are selectors, CIDRs and
	// numbers, and network reachability checks need all of them.
	return &networkingv1.NetworkPolicy{
		ObjectMeta: pruneMeta(n.ObjectMeta),
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: *n.Spec.PodSelector.DeepCopy(), PolicyTypes: n.Spec.PolicyTypes,
			Ingress: deepCopyAll(n.Spec.Ingress), Egress: deepCopyAll(n.Spec.Egress),
		},
	}
}

func deepCopyAll[T any, PT interface {
	*T
	DeepCopy() *T
}](in []T) []T {
	if len(in) == 0 {
		return nil
	}
	out := make([]T, len(in))
	for i := range in {
		out[i] = *PT(&in[i]).DeepCopy()
	}
	return out
}

func pruneHPA(h *autoscalingv2.HorizontalPodAutoscaler) *autoscalingv2.HorizontalPodAutoscaler {
	return &autoscalingv2.HorizontalPodAutoscaler{
		ObjectMeta: pruneMeta(h.ObjectMeta),
		Spec: autoscalingv2.HorizontalPodAutoscalerSpec{
			ScaleTargetRef: h.Spec.ScaleTargetRef, MinReplicas: h.Spec.MinReplicas, MaxReplicas: h.Spec.MaxReplicas,
			Metrics: deepCopyAll(h.Spec.Metrics),
		},
		Status: autoscalingv2.HorizontalPodAutoscalerStatus{
			CurrentReplicas: h.Status.CurrentReplicas, DesiredReplicas: h.Status.DesiredReplicas,
			Conditions: pruneConditions(h.Status.Conditions, func(c autoscalingv2.HorizontalPodAutoscalerCondition) autoscalingv2.HorizontalPodAutoscalerCondition {
				return autoscalingv2.HorizontalPodAutoscalerCondition{Type: c.Type, Status: c.Status, Reason: c.Reason}
			}),
		},
	}
}

func prunePDB(p *policyv1.PodDisruptionBudget) *policyv1.PodDisruptionBudget {
	return &policyv1.PodDisruptionBudget{
		ObjectMeta: pruneMeta(p.ObjectMeta),
		Spec: policyv1.PodDisruptionBudgetSpec{
			MinAvailable: p.Spec.MinAvailable, MaxUnavailable: p.Spec.MaxUnavailable, Selector: pruneSelector(p.Spec.Selector),
		},
		Status: policyv1.PodDisruptionBudgetStatus{
			CurrentHealthy: p.Status.CurrentHealthy, DesiredHealthy: p.Status.DesiredHealthy,
			DisruptionsAllowed: p.Status.DisruptionsAllowed, ExpectedPods: p.Status.ExpectedPods,
		},
	}
}

// pruneStorageClass drops parameters: some provisioners take credentials
// there directly.
func pruneStorageClass(s *storagev1.StorageClass) *storagev1.StorageClass {
	return &storagev1.StorageClass{
		ObjectMeta: pruneMeta(s.ObjectMeta), Provisioner: s.Provisioner, ReclaimPolicy: s.ReclaimPolicy,
		VolumeBindingMode: s.VolumeBindingMode, AllowVolumeExpansion: s.AllowVolumeExpansion,
	}
}

func pruneEvent(e *corev1.Event) *corev1.Event {
	msg := e.Message
	if len(msg) > maxEventMessage {
		msg = msg[:maxEventMessage] + "…"
	}
	return &corev1.Event{
		ObjectMeta: metav1.ObjectMeta{Name: e.Name, Namespace: e.Namespace, UID: e.UID, ResourceVersion: e.ResourceVersion},
		Type:       e.Type, Reason: e.Reason, Message: msg, Count: e.Count,
		InvolvedObject: corev1.ObjectReference{Kind: e.InvolvedObject.Kind, Name: e.InvolvedObject.Name},
		LastTimestamp:  e.LastTimestamp, EventTime: e.EventTime,
	}
}

// pruneConfigMap keeps the data's keys and drops every value before the
// object is cached: the agent lists ConfigMaps whole (RBAC cannot narrow
// list to metadata), and a value must not outlive the transform.
func pruneConfigMap(c *corev1.ConfigMap) *corev1.ConfigMap {
	out := &corev1.ConfigMap{ObjectMeta: pruneMeta(c.ObjectMeta), Immutable: c.Immutable}
	if len(c.Data) > 0 {
		out.Data = make(map[string]string, len(c.Data))
		for k := range c.Data {
			out.Data[k] = ""
		}
	}
	if len(c.BinaryData) > 0 {
		out.BinaryData = make(map[string][]byte, len(c.BinaryData))
		for k := range c.BinaryData {
			out.BinaryData[k] = nil
		}
	}
	return out
}

// pruneSecret: as pruneConfigMap. Type says what the keys hold (tls,
// dockerconfigjson, a ServiceAccount token); it is not a value.
func pruneSecret(s *corev1.Secret) *corev1.Secret {
	out := &corev1.Secret{ObjectMeta: pruneMeta(s.ObjectMeta), Type: s.Type, Immutable: s.Immutable}
	keys := make(map[string][]byte, len(s.Data)+len(s.StringData))
	for k := range s.Data {
		keys[k] = nil
	}
	for k := range s.StringData { // write-only, never returned by the API server; kept for safety
		keys[k] = nil
	}
	if len(keys) > 0 {
		out.Data = keys
	}
	return out
}

func pruneMetadata(m *metav1.PartialObjectMetadata) *metav1.PartialObjectMetadata {
	return &metav1.PartialObjectMetadata{TypeMeta: m.TypeMeta, ObjectMeta: pruneMeta(m.ObjectMeta)}
}
