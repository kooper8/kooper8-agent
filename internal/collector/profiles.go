package collector

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// A Profile is everything the agent knows about collecting one resource
// type: where it is served, how it is pruned before it is cached, and how
// it is summarized for the wire. Adding a profile is a security decision:
// its prune and summary functions decide what leaves the cluster, and
// TestProfilesStripPlantedSecrets must cover it.
type Profile struct {
	// Kind is the name on the wire (Resource.kind): the plain Kind for
	// the built-in profiles, Kind.group for custom resources.
	Kind       string
	GVR        schema.GroupVersionResource
	Namespaced bool
	// MetadataOnly profiles are watched through the metadata API: the API
	// server sends names, labels and owners, never spec, data or status.
	MetadataOnly bool
	// LabelSelector limits a metadata-only profile to matching objects.
	LabelSelector string

	prune     func(any) any
	summarize func(any) (referable, bool)
}

// typed builds the profile of a built-in kind collected with a typed
// informer.
func typed[T any, S referable](kind, group, version, resource string, namespaced bool, prune func(*T) *T, sum func(*T) S) Profile {
	return Profile{
		Kind:       kind,
		GVR:        schema.GroupVersionResource{Group: group, Version: version, Resource: resource},
		Namespaced: namespaced,
		prune: func(o any) any {
			if t, ok := o.(*T); ok {
				return prune(t)
			}
			return o
		},
		summarize: func(o any) (referable, bool) {
			t, ok := o.(*T)
			if !ok {
				return nil, false
			}
			return sum(t), true
		},
	}
}

// metadataProfile builds the profile of a kind collected through the
// metadata API.
func metadataProfile(kind string, gvr schema.GroupVersionResource, namespaced bool) Profile {
	return Profile{
		Kind: kind, GVR: gvr, Namespaced: namespaced, MetadataOnly: true,
		prune: func(o any) any {
			if m, ok := o.(*metav1.PartialObjectMetadata); ok {
				return pruneMetadata(m)
			}
			return o
		},
		summarize: func(o any) (referable, bool) {
			m, ok := o.(*metav1.PartialObjectMetadata)
			if !ok {
				return nil, false
			}
			return SanitizeMetadata(m), true
		},
	}
}

// builtinProfiles are collected unless excluded. The order is the snapshot
// order: things that contain or schedule others before what they contain,
// so a console rebuilding its state sees parents first.
func builtinProfiles() []Profile {
	return []Profile{
		typed("Namespace", "", "v1", "namespaces", false, pruneNamespace, SanitizeNamespace),
		typed("Node", "", "v1", "nodes", false, pruneNode, SanitizeNode),
		typed("StorageClass", "storage.k8s.io", "v1", "storageclasses", false, pruneStorageClass, SanitizeStorageClass),
		typed("PersistentVolume", "", "v1", "persistentvolumes", false, prunePV, SanitizePV),
		typed("Deployment", "apps", "v1", "deployments", true, pruneDeployment, SanitizeDeployment),
		typed("StatefulSet", "apps", "v1", "statefulsets", true, pruneStatefulSet, SanitizeStatefulSet),
		typed("DaemonSet", "apps", "v1", "daemonsets", true, pruneDaemonSet, SanitizeDaemonSet),
		typed("ReplicaSet", "apps", "v1", "replicasets", true, pruneReplicaSet, SanitizeReplicaSet),
		typed("CronJob", "batch", "v1", "cronjobs", true, pruneCronJob, SanitizeCronJob),
		typed("Job", "batch", "v1", "jobs", true, pruneJob, SanitizeJob),
		typed("Service", "", "v1", "services", true, pruneService, SanitizeService),
		typed("Ingress", "networking.k8s.io", "v1", "ingresses", true, pruneIngress, SanitizeIngress),
		typed("NetworkPolicy", "networking.k8s.io", "v1", "networkpolicies", true, pruneNetworkPolicy, SanitizeNetworkPolicy),
		typed("HorizontalPodAutoscaler", "autoscaling", "v2", "horizontalpodautoscalers", true, pruneHPA, SanitizeHPA),
		typed("PodDisruptionBudget", "policy", "v1", "poddisruptionbudgets", true, prunePDB, SanitizePDB),
		typed("PersistentVolumeClaim", "", "v1", "persistentvolumeclaims", true, prunePVC, SanitizePVC),
		typed("Pod", "", "v1", "pods", true, prunePod, SanitizePod),
	}
}

// Opt-in ConfigMap and Secret profiles: names, labels, owners, a Secret's
// type and the data's keys, never a value. The agent lists them whole (the
// list permission RBAC grants would let it read values anyway) and prunes
// every value in the informer's transform, before the object is cached.
// Off by default because that permission is broad.
var (
	configMapProfile = typed("ConfigMap", "", "v1", "configmaps", true, pruneConfigMap, SanitizeConfigMap)
	secretProfile    = typed("Secret", "", "v1", "secrets", true, pruneSecret, SanitizeSecret)
)

// helmProfile collects Helm's release Secrets (owner=helm) as HelmRevision,
// metadata only. Opt-in like secretProfile: listing Secrets' metadata
// needs the list permission, which RBAC cannot narrow to metadata.
var helmProfile = Profile{
	Kind: "HelmRevision", GVR: schema.GroupVersionResource{Version: "v1", Resource: "secrets"}, Namespaced: true,
	MetadataOnly: true, LabelSelector: "owner=helm",
	prune: func(o any) any {
		if m, ok := o.(*metav1.PartialObjectMetadata); ok {
			return pruneMetadata(m)
		}
		return o
	},
	summarize: func(o any) (referable, bool) {
		m, ok := o.(*metav1.PartialObjectMetadata)
		if !ok {
			return nil, false
		}
		return SanitizeHelmRevision(m), true
	},
}

// customKind is the wire kind of a resource outside the built-in profiles.
func customKind(kind, group string) string {
	if group == "" {
		return kind
	}
	return kind + "." + group
}

var _ referable = Metadata{}

var builtinByKind = func() map[string]Profile {
	m := map[string]Profile{}
	for _, p := range builtinProfiles() {
		m[p.Kind] = p
	}
	return m
}()

// Summarize returns obj (a typed object of a built-in kind, as client-go
// returns it) the way the agent collects it: pruned, then summarized. It is
// how objects outside the watch stream, such as a write's before and after,
// leave the cluster under the same rules.
func Summarize(kind string, obj any) (any, bool) {
	p, ok := builtinByKind[kind]
	if !ok {
		return nil, false
	}
	return p.summarize(p.prune(obj))
}
