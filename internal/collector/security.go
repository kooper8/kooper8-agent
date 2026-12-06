package collector

import (
	"slices"

	corev1 "k8s.io/api/core/v1"
)

// PodSecurity is what Pod Security Standards look at, reduced to facts:
// no env, args, volumes' sources other than host paths, SELinux options or
// Windows credential specs leave the cluster. Container lists name every
// container (init and ephemeral included) for which the fact holds.
type PodSecurity struct {
	ServiceAccount string `json:"serviceAccount,omitempty"`
	// AutomountToken: the pod gets a ServiceAccount token (the default).
	AutomountToken bool     `json:"automountToken"`
	HostNetwork    bool     `json:"hostNetwork,omitempty"`
	HostPID        bool     `json:"hostPID,omitempty"`
	HostIPC        bool     `json:"hostIPC,omitempty"`
	HostPaths      []string `json:"hostPaths,omitempty"`
	HostPorts      []int32  `json:"hostPorts,omitempty"`
	Privileged     []string `json:"privileged,omitempty"`
	// AddedCaps: "container:CAP" for each capability added.
	AddedCaps []string `json:"addedCaps,omitempty"`
	// NoDropAll: containers that do not drop ALL capabilities.
	NoDropAll []string `json:"noDropAll,omitempty"`
	// Escalation: containers that do not set allowPrivilegeEscalation=false.
	Escalation []string `json:"escalation,omitempty"`
	// MayRunAsRoot: containers without runAsNonRoot=true or a non-zero
	// runAsUser (container or pod level).
	MayRunAsRoot []string `json:"mayRunAsRoot,omitempty"`
	// RunAsRoot: containers that set runAsUser=0.
	RunAsRoot []string `json:"runAsRoot,omitempty"`
	// SeccompUnconfined: containers whose effective seccomp is Unconfined;
	// SeccompUnset: containers with none set at all.
	SeccompUnconfined []string `json:"seccompUnconfined,omitempty"`
	SeccompUnset      []string `json:"seccompUnset,omitempty"`
	// UnmaskedProc: containers with procMount Unmasked.
	UnmaskedProc []string `json:"unmaskedProc,omitempty"`
}

// pruneSecurityContext keeps the fields Pod Security Standards check.
func pruneSecurityContext(s *corev1.SecurityContext) *corev1.SecurityContext {
	if s == nil {
		return nil
	}
	out := &corev1.SecurityContext{
		Privileged: s.Privileged, AllowPrivilegeEscalation: s.AllowPrivilegeEscalation,
		RunAsUser: s.RunAsUser, RunAsNonRoot: s.RunAsNonRoot, ProcMount: s.ProcMount,
	}
	if s.Capabilities != nil {
		out.Capabilities = &corev1.Capabilities{Add: s.Capabilities.Add, Drop: s.Capabilities.Drop}
	}
	if s.SeccompProfile != nil {
		out.SeccompProfile = &corev1.SeccompProfile{Type: s.SeccompProfile.Type}
	}
	return out
}

func prunePodSecurityContext(s *corev1.PodSecurityContext) *corev1.PodSecurityContext {
	if s == nil {
		return nil
	}
	out := &corev1.PodSecurityContext{RunAsUser: s.RunAsUser, RunAsNonRoot: s.RunAsNonRoot}
	if s.SeccompProfile != nil {
		out.SeccompProfile = &corev1.SeccompProfile{Type: s.SeccompProfile.Type}
	}
	return out
}

// pruneSecurityContainers keeps a container's name, image, host ports and
// security context: for init and ephemeral containers, whose resources
// the summaries do not show.
func pruneSecurityContainers(in []corev1.Container) []corev1.Container {
	if len(in) == 0 {
		return nil
	}
	out := make([]corev1.Container, len(in))
	for i, c := range in {
		out[i] = corev1.Container{Name: c.Name, Image: c.Image, SecurityContext: pruneSecurityContext(c.SecurityContext)}
		for _, p := range c.Ports {
			if p.HostPort != 0 {
				out[i].Ports = append(out[i].Ports, corev1.ContainerPort{ContainerPort: p.ContainerPort, HostPort: p.HostPort, Protocol: p.Protocol})
			}
		}
	}
	return out
}

func pruneEphemeral(in []corev1.EphemeralContainer) []corev1.EphemeralContainer {
	if len(in) == 0 {
		return nil
	}
	out := make([]corev1.EphemeralContainer, len(in))
	for i, c := range in {
		out[i] = corev1.EphemeralContainer{EphemeralContainerCommon: corev1.EphemeralContainerCommon{
			Name: c.Name, Image: c.Image, SecurityContext: pruneSecurityContext(c.SecurityContext)}}
	}
	return out
}

// pruneHostPathVolumes keeps host path volumes only, by path.
func pruneHostPathVolumes(in []corev1.Volume) []corev1.Volume {
	var out []corev1.Volume
	for _, v := range in {
		if v.HostPath != nil {
			out = append(out, corev1.Volume{Name: v.Name, VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: v.HostPath.Path}}})
		}
	}
	return out
}

type securityView struct {
	name string
	sc   *corev1.SecurityContext
}

func sanitizePodSecurity(p *corev1.Pod) *PodSecurity {
	s := &PodSecurity{
		ServiceAccount: p.Spec.ServiceAccountName,
		AutomountToken: p.Spec.AutomountServiceAccountToken == nil || *p.Spec.AutomountServiceAccountToken,
		HostNetwork:    p.Spec.HostNetwork, HostPID: p.Spec.HostPID, HostIPC: p.Spec.HostIPC,
	}
	for _, v := range p.Spec.Volumes {
		if v.HostPath != nil {
			s.HostPaths = append(s.HostPaths, v.HostPath.Path)
		}
	}
	var all []securityView
	for _, list := range [][]corev1.Container{p.Spec.InitContainers, p.Spec.Containers} {
		for _, c := range list {
			all = append(all, securityView{c.Name, c.SecurityContext})
			for _, port := range c.Ports {
				if port.HostPort != 0 && !slices.Contains(s.HostPorts, port.HostPort) {
					s.HostPorts = append(s.HostPorts, port.HostPort)
				}
			}
		}
	}
	for _, c := range p.Spec.EphemeralContainers {
		all = append(all, securityView{c.Name, c.SecurityContext})
	}
	pod := p.Spec.SecurityContext
	if pod == nil {
		pod = &corev1.PodSecurityContext{}
	}
	for _, c := range all {
		sc := c.sc
		if sc == nil {
			sc = &corev1.SecurityContext{}
		}
		if sc.Privileged != nil && *sc.Privileged {
			s.Privileged = append(s.Privileged, c.name)
		}
		dropAll := false
		if sc.Capabilities != nil {
			for _, cap := range sc.Capabilities.Add {
				s.AddedCaps = append(s.AddedCaps, c.name+":"+string(cap))
			}
			dropAll = slices.Contains(sc.Capabilities.Drop, "ALL")
		}
		if !dropAll {
			s.NoDropAll = append(s.NoDropAll, c.name)
		}
		if sc.AllowPrivilegeEscalation == nil || *sc.AllowPrivilegeEscalation {
			s.Escalation = append(s.Escalation, c.name)
		}
		user, nonRoot := pod.RunAsUser, pod.RunAsNonRoot
		if sc.RunAsUser != nil {
			user = sc.RunAsUser
		}
		if sc.RunAsNonRoot != nil {
			nonRoot = sc.RunAsNonRoot
		}
		if user != nil && *user == 0 {
			s.RunAsRoot = append(s.RunAsRoot, c.name)
		}
		if !(nonRoot != nil && *nonRoot) && !(user != nil && *user > 0) {
			s.MayRunAsRoot = append(s.MayRunAsRoot, c.name)
		}
		seccomp := pod.SeccompProfile
		if sc.SeccompProfile != nil {
			seccomp = sc.SeccompProfile
		}
		switch {
		case seccomp == nil:
			s.SeccompUnset = append(s.SeccompUnset, c.name)
		case seccomp.Type == corev1.SeccompProfileTypeUnconfined:
			s.SeccompUnconfined = append(s.SeccompUnconfined, c.name)
		}
		if sc.ProcMount != nil && *sc.ProcMount == corev1.UnmaskedProcMount {
			s.UnmaskedProc = append(s.UnmaskedProc, c.name)
		}
	}
	return s
}
