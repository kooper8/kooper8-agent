package collector

import (
	"reflect"
	"testing"

	corev1 "k8s.io/api/core/v1"
)

func TestPodSecurityFacts(t *testing.T) {
	unconfined := &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeUnconfined}
	unmasked := corev1.UnmaskedProcMount
	p := &corev1.Pod{Spec: corev1.PodSpec{
		ServiceAccountName: "api", AutomountServiceAccountToken: no(), HostPID: true,
		SecurityContext: &corev1.PodSecurityContext{RunAsNonRoot: yes(), SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault}},
		Volumes:         []corev1.Volume{{Name: "root", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/"}}}, {Name: "tmp"}},
		InitContainers:  []corev1.Container{{Name: "init", SecurityContext: &corev1.SecurityContext{Privileged: yes(), RunAsUser: i64(0)}}},
		Containers: []corev1.Container{
			// Hardened: inherits runAsNonRoot and RuntimeDefault from the pod.
			{Name: "app", SecurityContext: &corev1.SecurityContext{AllowPrivilegeEscalation: no(), Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}, Add: []corev1.Capability{"NET_BIND_SERVICE"}}}},
			{Name: "agent", Ports: []corev1.ContainerPort{{ContainerPort: 9100, HostPort: 9100}},
				SecurityContext: &corev1.SecurityContext{RunAsNonRoot: no(), SeccompProfile: unconfined, ProcMount: &unmasked}},
		},
		EphemeralContainers: []corev1.EphemeralContainer{{EphemeralContainerCommon: corev1.EphemeralContainerCommon{Name: "dbg"}}},
	}}
	got := sanitizePodSecurity(p)
	want := &PodSecurity{
		ServiceAccount: "api", HostPID: true, HostPaths: []string{"/"}, HostPorts: []int32{9100},
		Privileged: []string{"init"}, AddedCaps: []string{"app:NET_BIND_SERVICE"},
		NoDropAll: []string{"init", "agent", "dbg"}, Escalation: []string{"init", "agent", "dbg"},
		MayRunAsRoot: []string{"agent"}, RunAsRoot: []string{"init"},
		SeccompUnconfined: []string{"agent"}, UnmaskedProc: []string{"agent"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("\n got  %+v\n want %+v", got, want)
	}
	// What summarizing the pruned pod gives is the same.
	if again := sanitizePodSecurity(prunePod(p)); !reflect.DeepEqual(again, want) {
		t.Fatalf("pruned: %+v", again)
	}
	// Nothing set: the defaults, which restricted rejects.
	bare := sanitizePodSecurity(&corev1.Pod{Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "c"}}}})
	if !bare.AutomountToken || !reflect.DeepEqual(bare.MayRunAsRoot, []string{"c"}) || !reflect.DeepEqual(bare.SeccompUnset, []string{"c"}) {
		t.Fatalf("bare: %+v", bare)
	}
}
