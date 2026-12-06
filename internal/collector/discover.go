package collector

import (
	"context"
	"fmt"
	"slices"
	"strings"

	authzv1 "k8s.io/api/authorization/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/kubernetes"
)

// MaxExtraResources caps the custom resources one agent collects: each is
// a watch on the API server and an entry in the gateway's state.
const MaxExtraResources = 32

// Options says what to collect beyond the built-in profiles.
type Options struct {
	// Exclude lists wire kinds not to collect, e.g. ReplicaSet.
	Exclude []string
	// ConfigMaps and Secrets turn on their metadata-only profiles.
	ConfigMaps bool
	Secrets    bool
	// HelmReleases turns on HelmRevision: Helm's release Secrets,
	// metadata only.
	HelmReleases bool
	// RBAC turns on Role, ClusterRole and their bindings.
	RBAC bool
	// Extra lists further resources, usually custom resources, to collect
	// metadata-only. The version is taken from discovery.
	Extra []schema.GroupResource
}

// Skipped is a profile that is not collected, and why.
type Skipped struct {
	Kind   string
	Reason string
}

// AccessFunc reports whether the agent may perform verb on a resource in
// every namespace.
type AccessFunc func(ctx context.Context, gvr schema.GroupVersionResource, verb string) (bool, error)

// SSARAccess asks the API server with SelfSubjectAccessReviews, which every
// authenticated identity may create.
func SSARAccess(kube kubernetes.Interface) AccessFunc {
	return func(ctx context.Context, gvr schema.GroupVersionResource, verb string) (bool, error) {
		r, err := kube.AuthorizationV1().SelfSubjectAccessReviews().Create(ctx, &authzv1.SelfSubjectAccessReview{
			Spec: authzv1.SelfSubjectAccessReviewSpec{ResourceAttributes: &authzv1.ResourceAttributes{
				Verb: verb, Group: gvr.Group, Version: gvr.Version, Resource: gvr.Resource,
			}},
		}, metav1.CreateOptions{})
		if err != nil {
			return false, err
		}
		return r.Status.Allowed, nil
	}
}

// ParseExtra parses "group/resource" entries, e.g. argoproj.io/applications.
func ParseExtra(entries []string) ([]schema.GroupResource, error) {
	var out []schema.GroupResource
	for _, e := range entries {
		group, resource, ok := strings.Cut(e, "/")
		if !ok || group == "" || !dnsLabel(resource) || !dnsSubdomain(group) {
			return nil, fmt.Errorf("%q: want group/resource, e.g. argoproj.io/applications", e)
		}
		gr := schema.GroupResource{Group: group, Resource: resource}
		if !slices.Contains(out, gr) {
			out = append(out, gr)
		}
	}
	if len(out) > MaxExtraResources {
		return nil, fmt.Errorf("at most %d extra resources", MaxExtraResources)
	}
	return out, nil
}

func dnsLabel(s string) bool {
	if s == "" || len(s) > 63 {
		return false
	}
	for i, r := range s {
		ok := r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' && i > 0 && i < len(s)-1
		if !ok {
			return false
		}
	}
	return true
}

func dnsSubdomain(s string) bool {
	if len(s) > 253 {
		return false
	}
	for _, p := range strings.Split(s, ".") {
		if !dnsLabel(p) {
			return false
		}
	}
	return true
}

// catalog is every profile the agent can collect without Extra.
func catalog() []Profile {
	return append(append(builtinProfiles(), configMapProfile, secretProfile, helmProfile), rbacProfiles...)
}

// Resolve decides what to collect: the profiles that Options turn on, the
// API server serves, and RBAC lets the agent list and watch. A profile that
// is not served or not permitted is skipped rather than failing the agent,
// so it runs with whatever its Helm values granted. Errors are returned
// only when the API server cannot answer for a built-in profile.
func Resolve(ctx context.Context, disc discovery.DiscoveryInterface, access AccessFunc, opts Options) ([]Profile, []Skipped, error) {
	var want []Profile
	for _, p := range builtinProfiles() {
		if !slices.Contains(opts.Exclude, p.Kind) {
			want = append(want, p)
		}
	}
	if opts.ConfigMaps && !slices.Contains(opts.Exclude, configMapProfile.Kind) {
		want = append(want, configMapProfile)
	}
	if opts.Secrets && !slices.Contains(opts.Exclude, secretProfile.Kind) {
		want = append(want, secretProfile)
	}
	if opts.HelmReleases && !slices.Contains(opts.Exclude, helmProfile.Kind) {
		want = append(want, helmProfile)
	}
	for _, p := range rbacProfiles {
		if opts.RBAC && !slices.Contains(opts.Exclude, p.Kind) {
			want = append(want, p)
		}
	}

	r := resolver{disc: disc, lists: map[string]*metav1.APIResourceList{}}
	var (
		out     []Profile
		skipped []Skipped
	)
	for _, p := range want {
		res, err := r.lookup(p.GVR)
		if err != nil {
			return nil, nil, fmt.Errorf("discovery for %s: %w", p.Kind, err)
		}
		if reason := servable(res, p.GVR); reason != "" {
			skipped = append(skipped, Skipped{Kind: p.Kind, Reason: reason})
			continue
		}
		if reason := checkAccess(ctx, access, p.GVR); reason != "" {
			skipped = append(skipped, Skipped{Kind: p.Kind, Reason: reason})
			continue
		}
		out = append(out, p)
	}

	known := map[schema.GroupResource]bool{}
	for _, p := range catalog() {
		known[p.GVR.GroupResource()] = true
	}
	for _, gr := range opts.Extra {
		name := gr.String()
		if known[gr] {
			skipped = append(skipped, Skipped{Kind: name, Reason: "has a built-in profile; use it instead"})
			continue
		}
		gvr, res, err := r.preferred(gr)
		if err != nil {
			skipped = append(skipped, Skipped{Kind: name, Reason: err.Error()})
			continue
		}
		kind := customKind(res.Kind, gr.Group)
		if slices.Contains(opts.Exclude, kind) {
			continue
		}
		if reason := servable(res, gvr); reason != "" {
			skipped = append(skipped, Skipped{Kind: kind, Reason: reason})
			continue
		}
		if reason := checkAccess(ctx, access, gvr); reason != "" {
			skipped = append(skipped, Skipped{Kind: kind, Reason: reason})
			continue
		}
		out = append(out, metadataProfile(kind, gvr, res.Namespaced))
	}
	return out, skipped, nil
}

type resolver struct {
	disc  discovery.DiscoveryInterface
	lists map[string]*metav1.APIResourceList // by group/version; nil when not served
}

// lookup finds a resource in discovery. It returns nil, nil when the API
// server does not serve it.
func (r *resolver) lookup(gvr schema.GroupVersionResource) (*metav1.APIResource, error) {
	gv := gvr.GroupVersion().String()
	list, seen := r.lists[gv]
	if !seen {
		var err error
		list, err = r.disc.ServerResourcesForGroupVersion(gv)
		if apierrors.IsNotFound(err) {
			list, err = nil, nil
		}
		if err != nil {
			return nil, err
		}
		r.lists[gv] = list
	}
	if list == nil {
		return nil, nil
	}
	for i := range list.APIResources {
		if list.APIResources[i].Name == gvr.Resource {
			return &list.APIResources[i], nil
		}
	}
	return nil, nil
}

// preferred resolves a group/resource to the group's preferred version.
func (r *resolver) preferred(gr schema.GroupResource) (schema.GroupVersionResource, *metav1.APIResource, error) {
	groups, err := r.disc.ServerGroups()
	if err != nil {
		return schema.GroupVersionResource{}, nil, fmt.Errorf("discovery: %w", err)
	}
	for _, g := range groups.Groups {
		if g.Name != gr.Group {
			continue
		}
		gvr := gr.WithVersion(g.PreferredVersion.Version)
		res, err := r.lookup(gvr)
		if err != nil {
			return gvr, nil, fmt.Errorf("discovery: %w", err)
		}
		if res == nil {
			return gvr, nil, fmt.Errorf("not served by this API server")
		}
		return gvr, res, nil
	}
	return schema.GroupVersionResource{}, nil, fmt.Errorf("API group %s is not served by this API server", gr.Group)
}

// servable reports why a discovered resource cannot be collected, or "".
func servable(res *metav1.APIResource, gvr schema.GroupVersionResource) string {
	if res == nil {
		return fmt.Sprintf("%s is not served by this API server", gvr.GroupVersion())
	}
	if !slices.Contains(res.Verbs, "list") || !slices.Contains(res.Verbs, "watch") {
		return "the API server does not support list and watch for it"
	}
	return ""
}

func checkAccess(ctx context.Context, access AccessFunc, gvr schema.GroupVersionResource) string {
	for _, verb := range []string{"list", "watch"} {
		ok, err := access(ctx, gvr, verb)
		if err != nil {
			return fmt.Sprintf("access check failed: %v", err)
		}
		if !ok {
			return fmt.Sprintf("RBAC does not allow %s cluster-wide", verb)
		}
	}
	return ""
}
