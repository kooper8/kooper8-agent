package collector

import (
	"time"

	appsv1 "k8s.io/api/apps/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	storagev1 "k8s.io/api/storage/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// planted is hidden in every place a secret tends to end up in a real
// object. Nothing that leaves the collector may contain it.
const planted = "s3cr3t-hunter2"

var (
	t0   = metav1.NewTime(time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC))
	t1   = metav1.NewTime(time.Date(2026, 12, 1, 10, 5, 0, 0, time.UTC))
	i32  = func(v int32) *int32 { return &v }
	str  = func(v string) *string { return &v }
	yes  = func() *bool { v := true; return &v }
	no   = func() *bool { v := false; return &v }
	i64  = func(v int64) *int64 { return &v }
	qty  = resource.MustParse
	ioIS = intstr.FromInt32
)

// fullMeta has secrets in annotations (including what kubectl apply
// writes) and in managedFields.
func fullMeta(ns, name string) metav1.ObjectMeta {
	return metav1.ObjectMeta{
		Name: name, Namespace: ns, UID: types.UID("uid-" + name), ResourceVersion: "42", Generation: 3,
		CreationTimestamp: t0,
		Labels:            map[string]string{"app": name, "tier": "backend"},
		Annotations: map[string]string{
			"kubectl.kubernetes.io/last-applied-configuration": `{"data":{"password":"` + planted + `"}}`,
			"vault.hashicorp.com/agent-inject-token":           planted,
			"deployment.kubernetes.io/revision":                "7",
		},
		OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: name + "-abc", UID: "owner-uid", Controller: yes()}},
		ManagedFields: []metav1.ManagedFieldsEntry{
			{
				Manager: "kubectl", Operation: metav1.ManagedFieldsOperationApply, Time: &t0,
				FieldsV1: &metav1.FieldsV1{Raw: []byte(`{"f:data":{"f:` + planted + `":{}}}`)},
			},
			{
				Manager: "kubectl-edit", Operation: metav1.ManagedFieldsOperationUpdate, Time: &t1,
				FieldsV1: &metav1.FieldsV1{Raw: []byte(`{"f:spec":{"f:` + planted + `":{}}}`)},
			},
			{
				Manager: "kube-controller-manager", Operation: metav1.ManagedFieldsOperationUpdate, Time: &t1, Subresource: "status",
				FieldsV1: &metav1.FieldsV1{Raw: []byte(`{"f:status":{}}`)},
			},
		},
		Finalizers: []string{"example.com/" + planted},
	}
}

func fullContainer(name string) corev1.Container {
	return corev1.Container{
		Name: name, Image: "corp/" + name + ":1.2.3",
		Command: []string{"/app", "--db-password=" + planted},
		Args:    []string{"--token", planted},
		Env: []corev1.EnvVar{
			{Name: "DB_PASSWORD", Value: planted},
			{Name: "FROM_SECRET", ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: planted}, Key: "k"}}},
		},
		EnvFrom: []corev1.EnvFromSource{{SecretRef: &corev1.SecretEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: planted}}}},
		Ports:   []corev1.ContainerPort{{Name: "http", ContainerPort: 8080, Protocol: corev1.ProtocolTCP}},
		Resources: corev1.ResourceRequirements{
			Requests: corev1.ResourceList{corev1.ResourceCPU: qty("250m"), corev1.ResourceMemory: qty("128Mi")},
			Limits:   corev1.ResourceList{corev1.ResourceMemory: qty("256Mi")},
		},
		LivenessProbe: &corev1.Probe{ProbeHandler: corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{
			Path: "/healthz", HTTPHeaders: []corev1.HTTPHeader{{Name: "Authorization", Value: "Bearer " + planted}},
		}}},
		Lifecycle: &corev1.Lifecycle{PreStop: &corev1.LifecycleHandler{Exec: &corev1.ExecAction{Command: []string{"curl", "-u", planted}}}},
		SecurityContext: &corev1.SecurityContext{
			RunAsUser: i64(0), AllowPrivilegeEscalation: no(), Capabilities: &corev1.Capabilities{Add: []corev1.Capability{"NET_ADMIN"}, Drop: []corev1.Capability{"ALL"}},
			SELinuxOptions: &corev1.SELinuxOptions{User: planted},
			WindowsOptions: &corev1.WindowsSecurityContextOptions{GMSACredentialSpec: str(planted)},
			SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeLocalhost, LocalhostProfile: str(planted)},
		},
	}
}

func fullPodSpec() corev1.PodSpec {
	return corev1.PodSpec{
		NodeName:       "node-1",
		InitContainers: []corev1.Container{fullContainer("init")},
		Containers:     []corev1.Container{fullContainer("api"), fullContainer("sidecar")},
		Volumes: []corev1.Volume{{Name: "creds", VolumeSource: corev1.VolumeSource{CSI: &corev1.CSIVolumeSource{
			Driver: "secrets-store", VolumeAttributes: map[string]string{"token": planted},
		}}}, {Name: "sock", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/run/containerd/containerd.sock"}}}},
		HostNetwork:        true,
		ServiceAccountName: "api",
		SecurityContext: &corev1.PodSecurityContext{
			RunAsNonRoot: yes(), SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
			SELinuxOptions: &corev1.SELinuxOptions{Level: planted}, Sysctls: []corev1.Sysctl{{Name: "kernel.x", Value: planted}},
			WindowsOptions: &corev1.WindowsSecurityContextOptions{GMSACredentialSpec: str(planted)},
		},
		ImagePullSecrets: []corev1.LocalObjectReference{{Name: planted}},
	}
}

func fullTemplate(name string) corev1.PodTemplateSpec {
	m := fullMeta("", "")
	return corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": name}, Annotations: m.Annotations}, Spec: fullPodSpec()}
}

func fullSelector(name string) *metav1.LabelSelector {
	return &metav1.LabelSelector{
		MatchLabels:      map[string]string{"app": name},
		MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "tier", Operator: metav1.LabelSelectorOpIn, Values: []string{"backend", "web"}}},
	}
}

func fullPod() *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: fullMeta("prod", "api-0"),
		Spec:       fullPodSpec(),
		Status: corev1.PodStatus{
			Phase:   corev1.PodRunning,
			Message: planted,
			Conditions: []corev1.PodCondition{
				{Type: corev1.PodReady, Status: corev1.ConditionFalse, Message: planted, Reason: "ContainersNotReady"},
			},
			ContainerStatuses: []corev1.ContainerStatus{
				{
					Name: "api", Ready: false, RestartCount: 4,
					State:                corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff", Message: planted}},
					LastTerminationState: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{Reason: "Error", ExitCode: 1, Message: planted, FinishedAt: t1}},
				},
				{Name: "sidecar", Ready: true, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: t0}}},
			},
		},
	}
}

func fullNode() *corev1.Node {
	return &corev1.Node{
		ObjectMeta: fullMeta("", "node-1"),
		Spec:       corev1.NodeSpec{Unschedulable: true, Taints: []corev1.Taint{{Key: "dedicated", Value: "gpu", Effect: corev1.TaintEffectNoSchedule}}},
		Status: corev1.NodeStatus{
			Allocatable: corev1.ResourceList{corev1.ResourceCPU: qty("4"), corev1.ResourceMemory: qty("16Gi")},
			NodeInfo:    corev1.NodeSystemInfo{KubeletVersion: "v1.37.0", BootID: planted},
			Conditions:  []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue, Message: planted}},
		},
	}
}

func fullDeployment() *appsv1.Deployment {
	return &appsv1.Deployment{
		ObjectMeta: fullMeta("prod", "api"),
		Spec:       appsv1.DeploymentSpec{Replicas: i32(3), Selector: fullSelector("api"), Paused: true, Template: fullTemplate("api")},
		Status: appsv1.DeploymentStatus{
			ObservedGeneration: 3, ReadyReplicas: 2, UpdatedReplicas: 3, AvailableReplicas: 2,
			Conditions: []appsv1.DeploymentCondition{{Type: appsv1.DeploymentAvailable, Status: corev1.ConditionFalse, Message: planted}},
		},
	}
}

// fixtures returns one fully populated object per profile kind.
func fixtures() map[string]any {
	pvMode := corev1.PersistentVolumeFilesystem
	reclaim := corev1.PersistentVolumeReclaimRetain
	binding := storagev1.VolumeBindingWaitForFirstConsumer
	prefix := networkingv1.PathTypePrefix
	return map[string]any{
		"Pod":        fullPod(),
		"Node":       fullNode(),
		"Deployment": fullDeployment(),
		"Namespace": &corev1.Namespace{ObjectMeta: fullMeta("", "prod"), Status: corev1.NamespaceStatus{
			Phase: corev1.NamespaceActive, Conditions: []corev1.NamespaceCondition{{Message: planted}},
		}},
		"Service": &corev1.Service{
			ObjectMeta: fullMeta("prod", "api"),
			Spec: corev1.ServiceSpec{
				Type: corev1.ServiceTypeLoadBalancer, ClusterIP: "10.0.0.10", Selector: map[string]string{"app": "api"},
				Ports: []corev1.ServicePort{
					{Name: "http", Protocol: corev1.ProtocolTCP, Port: 80, TargetPort: intstr.FromString("http"), NodePort: 30080},
					{Name: "metrics", Protocol: corev1.ProtocolTCP, Port: 9090, TargetPort: ioIS(9090)},
				},
				LoadBalancerSourceRanges: []string{planted},
			},
			Status: corev1.ServiceStatus{LoadBalancer: corev1.LoadBalancerStatus{Ingress: []corev1.LoadBalancerIngress{{IP: "203.0.113.7"}, {Hostname: "lb.example.com"}}}},
		},
		"PersistentVolumeClaim": &corev1.PersistentVolumeClaim{
			ObjectMeta: fullMeta("prod", "data-db-0"),
			Spec: corev1.PersistentVolumeClaimSpec{
				AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce}, StorageClassName: str("fast"),
				VolumeName: "pv-1", VolumeMode: &pvMode,
				Resources:  corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: qty("10Gi")}},
				DataSource: &corev1.TypedLocalObjectReference{Kind: "VolumeSnapshot", Name: planted},
			},
			Status: corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound, Capacity: corev1.ResourceList{corev1.ResourceStorage: qty("10Gi")}},
		},
		"PersistentVolume": &corev1.PersistentVolume{
			ObjectMeta: fullMeta("", "pv-1"),
			Spec: corev1.PersistentVolumeSpec{
				Capacity: corev1.ResourceList{corev1.ResourceStorage: qty("10Gi")}, AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
				StorageClassName: "fast", PersistentVolumeReclaimPolicy: reclaim,
				ClaimRef: &corev1.ObjectReference{Namespace: "prod", Name: "data-db-0", UID: "claim-uid"},
				PersistentVolumeSource: corev1.PersistentVolumeSource{CSI: &corev1.CSIPersistentVolumeSource{
					Driver: "ebs", VolumeHandle: "vol-1", VolumeAttributes: map[string]string{"password": planted},
				}},
			},
			Status: corev1.PersistentVolumeStatus{Phase: corev1.VolumeBound, Message: planted},
		},
		"ReplicaSet": &appsv1.ReplicaSet{
			ObjectMeta: fullMeta("prod", "api-abc"),
			Spec:       appsv1.ReplicaSetSpec{Replicas: i32(3), Selector: fullSelector("api"), Template: fullTemplate("api")},
			Status:     appsv1.ReplicaSetStatus{ReadyReplicas: 2, AvailableReplicas: 2, Conditions: []appsv1.ReplicaSetCondition{{Message: planted}}},
		},
		"StatefulSet": &appsv1.StatefulSet{
			ObjectMeta: fullMeta("prod", "db"),
			Spec: appsv1.StatefulSetSpec{
				Replicas: i32(3), Selector: fullSelector("db"), ServiceName: "db", Template: fullTemplate("db"),
				VolumeClaimTemplates: []corev1.PersistentVolumeClaim{{ObjectMeta: fullMeta("", "data")}},
			},
			Status: appsv1.StatefulSetStatus{ObservedGeneration: 3, ReadyReplicas: 2, CurrentReplicas: 3, UpdatedReplicas: 1, AvailableReplicas: 2},
		},
		"DaemonSet": &appsv1.DaemonSet{
			ObjectMeta: fullMeta("kube-system", "agent"),
			Spec:       appsv1.DaemonSetSpec{Selector: fullSelector("agent"), Template: fullTemplate("agent")},
			Status: appsv1.DaemonSetStatus{
				ObservedGeneration: 3, DesiredNumberScheduled: 5, CurrentNumberScheduled: 5, NumberReady: 4,
				UpdatedNumberScheduled: 5, NumberAvailable: 4, NumberMisscheduled: 1,
			},
		},
		"Job": &batchv1.Job{
			ObjectMeta: fullMeta("prod", "migrate"),
			Spec:       batchv1.JobSpec{Completions: i32(1), Parallelism: i32(1), Suspend: yes(), Template: fullTemplate("migrate")},
			Status: batchv1.JobStatus{
				Active: 0, Succeeded: 0, Failed: 3, StartTime: &t0, CompletionTime: &t1,
				Conditions: []batchv1.JobCondition{{Type: batchv1.JobFailed, Status: corev1.ConditionTrue, Reason: "BackoffLimitExceeded", Message: planted}},
			},
		},
		"CronJob": &batchv1.CronJob{
			ObjectMeta: fullMeta("prod", "nightly"),
			Spec: batchv1.CronJobSpec{
				Schedule: "0 3 * * *", TimeZone: str("Europe/London"), Suspend: yes(),
				JobTemplate: batchv1.JobTemplateSpec{ObjectMeta: fullMeta("", ""), Spec: batchv1.JobSpec{Template: fullTemplate("nightly")}},
			},
			Status: batchv1.CronJobStatus{
				Active:           []corev1.ObjectReference{{Name: "nightly-1", Namespace: "prod", UID: "job-uid"}},
				LastScheduleTime: &t0, LastSuccessfulTime: &t1,
			},
		},
		"Ingress": &networkingv1.Ingress{
			ObjectMeta: fullMeta("prod", "api"),
			Spec: networkingv1.IngressSpec{
				IngressClassName: str("nginx"),
				DefaultBackend:   &networkingv1.IngressBackend{Service: &networkingv1.IngressServiceBackend{Name: "default", Port: networkingv1.ServiceBackendPort{Number: 80}}},
				TLS:              []networkingv1.IngressTLS{{Hosts: []string{"api.example.com"}, SecretName: planted}},
				Rules: []networkingv1.IngressRule{{Host: "api.example.com", IngressRuleValue: networkingv1.IngressRuleValue{HTTP: &networkingv1.HTTPIngressRuleValue{
					Paths: []networkingv1.HTTPIngressPath{
						{Path: "/", PathType: &prefix, Backend: networkingv1.IngressBackend{Service: &networkingv1.IngressServiceBackend{Name: "api", Port: networkingv1.ServiceBackendPort{Name: "http"}}}},
						{Path: "/static", PathType: &prefix, Backend: networkingv1.IngressBackend{Resource: &corev1.TypedLocalObjectReference{Kind: "Bucket", Name: "assets"}}},
					},
				}}}},
			},
			Status: networkingv1.IngressStatus{LoadBalancer: networkingv1.IngressLoadBalancerStatus{Ingress: []networkingv1.IngressLoadBalancerIngress{{IP: "203.0.113.8"}}}},
		},
		"NetworkPolicy": &networkingv1.NetworkPolicy{
			ObjectMeta: fullMeta("prod", "deny-all"),
			Spec: networkingv1.NetworkPolicySpec{
				PodSelector: *fullSelector("api"),
				PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress},
				Ingress:     []networkingv1.NetworkPolicyIngressRule{{From: []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: "10.0.0.0/8"}}}}},
				Egress:      []networkingv1.NetworkPolicyEgressRule{{}, {}},
			},
		},
		"HorizontalPodAutoscaler": &autoscalingv2.HorizontalPodAutoscaler{
			ObjectMeta: fullMeta("prod", "api"),
			Spec: autoscalingv2.HorizontalPodAutoscalerSpec{
				ScaleTargetRef: autoscalingv2.CrossVersionObjectReference{APIVersion: "apps/v1", Kind: "Deployment", Name: "api"},
				MinReplicas:    i32(2), MaxReplicas: 10,
				Metrics: []autoscalingv2.MetricSpec{
					{Type: autoscalingv2.ResourceMetricSourceType, Resource: &autoscalingv2.ResourceMetricSource{Name: corev1.ResourceCPU, Target: autoscalingv2.MetricTarget{Type: autoscalingv2.UtilizationMetricType, AverageUtilization: i32(80)}}},
					{Type: autoscalingv2.PodsMetricSourceType, Pods: &autoscalingv2.PodsMetricSource{Metric: autoscalingv2.MetricIdentifier{Name: "rps"}, Target: autoscalingv2.MetricTarget{Type: autoscalingv2.AverageValueMetricType, AverageValue: ptrQty("100")}}},
				},
			},
			Status: autoscalingv2.HorizontalPodAutoscalerStatus{
				CurrentReplicas: 10, DesiredReplicas: 12,
				Conditions: []autoscalingv2.HorizontalPodAutoscalerCondition{{Type: autoscalingv2.ScalingLimited, Status: corev1.ConditionTrue, Reason: "TooManyReplicas", Message: planted}},
			},
		},
		"PodDisruptionBudget": &policyv1.PodDisruptionBudget{
			ObjectMeta: fullMeta("prod", "api"),
			Spec:       policyv1.PodDisruptionBudgetSpec{MinAvailable: ptrIS(intstr.FromString("50%")), Selector: fullSelector("api")},
			Status: policyv1.PodDisruptionBudgetStatus{
				CurrentHealthy: 2, DesiredHealthy: 2, DisruptionsAllowed: 0, ExpectedPods: 3,
				DisruptedPods: map[string]metav1.Time{planted: t0},
			},
		},
		"StorageClass": &storagev1.StorageClass{
			ObjectMeta:  withAnnotation(fullMeta("", "fast"), "storageclass.kubernetes.io/is-default-class", "true"),
			Provisioner: "ebs.csi.aws.com", ReclaimPolicy: &reclaim, VolumeBindingMode: &binding, AllowVolumeExpansion: yes(),
			Parameters: map[string]string{"csi.storage.k8s.io/provisioner-secret-name": planted, "password": planted},
		},
		"ConfigMap": &corev1.ConfigMap{ObjectMeta: fullMeta("prod", "settings"), Immutable: yes(),
			Data:       map[string]string{"app.yaml": "db: postgres://u:" + planted + "@db", "LOG_LEVEL": planted},
			BinaryData: map[string][]byte{"cert.der": []byte(planted)}},
		"Secret": &corev1.Secret{ObjectMeta: fullMeta("prod", "db-creds"), Type: corev1.SecretTypeOpaque,
			Data:       map[string][]byte{"password": []byte(planted), "username": []byte(planted)},
			StringData: map[string]string{"url": planted}},
		"ClusterRole": &rbacv1.ClusterRole{ObjectMeta: fullMeta("", "reader"),
			Rules:           []rbacv1.PolicyRule{{Verbs: []string{"get"}, APIGroups: []string{""}, Resources: []string{"secrets"}, ResourceNames: []string{"app-creds"}}},
			AggregationRule: &rbacv1.AggregationRule{ClusterRoleSelectors: []metav1.LabelSelector{{MatchLabels: map[string]string{"x": planted}}}}},
		"Role": &rbacv1.Role{ObjectMeta: fullMeta("prod", "deployer"),
			Rules: []rbacv1.PolicyRule{{Verbs: []string{"*"}, APIGroups: []string{"apps"}, Resources: []string{"deployments"}}, {Verbs: []string{"get"}, NonResourceURLs: []string{"/healthz"}}}},
		"ClusterRoleBinding": &rbacv1.ClusterRoleBinding{ObjectMeta: fullMeta("", "readers"),
			RoleRef:  rbacv1.RoleRef{APIGroup: rbacGroup, Kind: "ClusterRole", Name: "reader"},
			Subjects: []rbacv1.Subject{{Kind: "Group", APIGroup: rbacGroup, Name: "sre"}, {Kind: "ServiceAccount", Name: "api", Namespace: "prod"}}},
		"RoleBinding": &rbacv1.RoleBinding{ObjectMeta: fullMeta("prod", "deployers"),
			RoleRef:  rbacv1.RoleRef{APIGroup: rbacGroup, Kind: "Role", Name: "deployer"},
			Subjects: []rbacv1.Subject{{Kind: "User", APIGroup: rbacGroup, Name: "ana@example.com"}}},
		"HelmRevision": func() *metav1.PartialObjectMetadata {
			m := fullMeta("prod", "sh.helm.release.v1.api.v3")
			for k, v := range map[string]string{"owner": "helm", "name": "api", "version": "3", "status": "deployed", "modifiedAt": "1764790000"} {
				m.Labels[k] = v
			}
			return &metav1.PartialObjectMetadata{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"}, ObjectMeta: m}
		}(),
	}
}

func ptrQty(s string) *resource.Quantity             { q := resource.MustParse(s); return &q }
func ptrIS(v intstr.IntOrString) *intstr.IntOrString { return &v }

func withAnnotation(m metav1.ObjectMeta, k, v string) metav1.ObjectMeta {
	m.Annotations[k] = v
	return m
}
