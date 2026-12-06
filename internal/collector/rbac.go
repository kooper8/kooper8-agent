package collector

import (
	rbacv1 "k8s.io/api/rbac/v1"
)

// RBAC objects, for the RBAC analyzer: who may do what. Rules and bindings
// name verbs, resources and subjects, never data. Opt-in (collect.rbac):
// it maps the cluster's permissions for the control plane.

type PolicyRule struct {
	Verbs           []string `json:"verbs"`
	APIGroups       []string `json:"apiGroups,omitempty"`
	Resources       []string `json:"resources,omitempty"`
	ResourceNames   []string `json:"resourceNames,omitempty"`
	NonResourceURLs []string `json:"nonResourceURLs,omitempty"`
}

// Role is a Role or ClusterRole. An aggregated ClusterRole's rules are
// those the controller filled in.
type Role struct {
	ObjectMeta
	Rules      []PolicyRule `json:"rules"`
	Aggregated bool         `json:"aggregated,omitempty"`
}

type Subject struct {
	Kind      string `json:"kind"` // User, Group, ServiceAccount
	Name      string `json:"name"`
	Namespace string `json:"namespace,omitempty"`
}

// RoleBinding is a RoleBinding or ClusterRoleBinding.
type RoleBinding struct {
	ObjectMeta
	RoleKind string    `json:"roleKind"` // Role or ClusterRole
	RoleName string    `json:"roleName"`
	Subjects []Subject `json:"subjects"`
}

var rbacGroup = rbacv1.SchemeGroupVersion.Group

// rbacProfiles: opt-in, like the metadata-only profiles.
var rbacProfiles = []Profile{
	typed("ClusterRole", rbacGroup, "v1", "clusterroles", false, pruneClusterRole, SanitizeClusterRole),
	typed("ClusterRoleBinding", rbacGroup, "v1", "clusterrolebindings", false, pruneClusterRoleBinding, SanitizeClusterRoleBinding),
	typed("Role", rbacGroup, "v1", "roles", true, pruneRole, SanitizeRole),
	typed("RoleBinding", rbacGroup, "v1", "rolebindings", true, pruneRoleBinding, SanitizeRoleBinding),
}

func pruneRules(in []rbacv1.PolicyRule) []rbacv1.PolicyRule {
	out := make([]rbacv1.PolicyRule, len(in))
	for i, r := range in {
		out[i] = rbacv1.PolicyRule{Verbs: r.Verbs, APIGroups: r.APIGroups, Resources: r.Resources, ResourceNames: r.ResourceNames, NonResourceURLs: r.NonResourceURLs}
	}
	return out
}

func pruneSubjects(in []rbacv1.Subject) []rbacv1.Subject {
	out := make([]rbacv1.Subject, len(in))
	for i, s := range in {
		out[i] = rbacv1.Subject{Kind: s.Kind, APIGroup: s.APIGroup, Name: s.Name, Namespace: s.Namespace}
	}
	return out
}

func pruneRole(r *rbacv1.Role) *rbacv1.Role {
	return &rbacv1.Role{ObjectMeta: pruneMeta(r.ObjectMeta), Rules: pruneRules(r.Rules)}
}

func pruneClusterRole(r *rbacv1.ClusterRole) *rbacv1.ClusterRole {
	out := &rbacv1.ClusterRole{ObjectMeta: pruneMeta(r.ObjectMeta), Rules: pruneRules(r.Rules)}
	if r.AggregationRule != nil {
		out.AggregationRule = &rbacv1.AggregationRule{} // that it is one; selectors are not needed
	}
	return out
}

func pruneRoleBinding(b *rbacv1.RoleBinding) *rbacv1.RoleBinding {
	return &rbacv1.RoleBinding{ObjectMeta: pruneMeta(b.ObjectMeta), RoleRef: b.RoleRef, Subjects: pruneSubjects(b.Subjects)}
}

func pruneClusterRoleBinding(b *rbacv1.ClusterRoleBinding) *rbacv1.ClusterRoleBinding {
	return &rbacv1.ClusterRoleBinding{ObjectMeta: pruneMeta(b.ObjectMeta), RoleRef: b.RoleRef, Subjects: pruneSubjects(b.Subjects)}
}

func sanitizeRules(in []rbacv1.PolicyRule) []PolicyRule {
	out := make([]PolicyRule, len(in))
	for i, r := range in {
		out[i] = PolicyRule{Verbs: r.Verbs, APIGroups: r.APIGroups, Resources: r.Resources, ResourceNames: r.ResourceNames, NonResourceURLs: r.NonResourceURLs}
	}
	return out
}

func sanitizeSubjects(in []rbacv1.Subject) []Subject {
	out := make([]Subject, len(in))
	for i, s := range in {
		out[i] = Subject{Kind: s.Kind, Name: s.Name, Namespace: s.Namespace}
	}
	return out
}

func SanitizeRole(r *rbacv1.Role) Role {
	return Role{ObjectMeta: sanitizeMeta(r), Rules: sanitizeRules(r.Rules)}
}

func SanitizeClusterRole(r *rbacv1.ClusterRole) Role {
	return Role{ObjectMeta: sanitizeMeta(r), Rules: sanitizeRules(r.Rules), Aggregated: r.AggregationRule != nil}
}

func SanitizeRoleBinding(b *rbacv1.RoleBinding) RoleBinding {
	return RoleBinding{ObjectMeta: sanitizeMeta(b), RoleKind: b.RoleRef.Kind, RoleName: b.RoleRef.Name, Subjects: sanitizeSubjects(b.Subjects)}
}

func SanitizeClusterRoleBinding(b *rbacv1.ClusterRoleBinding) RoleBinding {
	return RoleBinding{ObjectMeta: sanitizeMeta(b), RoleKind: b.RoleRef.Kind, RoleName: b.RoleRef.Name, Subjects: sanitizeSubjects(b.Subjects)}
}
