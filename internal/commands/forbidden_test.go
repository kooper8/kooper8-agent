package commands

import (
	"context"
	"errors"
	"strings"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8stesting "k8s.io/client-go/testing"

	"github.com/kooper8/kooper8-protocol/redact"
)

func TestForbiddenUnderImpersonationIsExplained(t *testing.T) {
	pods := schema.GroupResource{Resource: "pods"}
	cases := []struct {
		name, apiMsg string
		impersonate  bool
		want, reject []string
	}{
		{
			name:        "agent may not impersonate (constrained impersonation wording)",
			apiMsg:      `User "system:serviceaccount:kooper8:kooper8" cannot impersonate-on:user-info:get resource "pods" in API group "" in the namespace "default"`,
			impersonate: true,
			want: []string{`not allowed to impersonate "alice@corp.com"`, `groups ["oncall"]`,
				"write.impersonate.users", "write.impersonate.groups", "impersonate-on:user-info:get"},
		},
		{
			name:        "agent may not impersonate (legacy wording)",
			apiMsg:      `User "system:serviceaccount:kooper8:kooper8" cannot impersonate resource "users" in API group "" at the cluster scope`,
			impersonate: true,
			want:        []string{`not allowed to impersonate "alice@corp.com"`, "write.impersonate.users"},
		},
		{
			name:        "impersonated person lacks RBAC",
			apiMsg:      `User "alice@corp.com" cannot get resource "pods" in API group "" in the namespace "default"`,
			impersonate: true,
			want:        []string{`"alice@corp.com" (groups ["oncall"]) is not allowed to do this`, "their own Kubernetes RBAC"},
			reject:      []string{"write.impersonate"},
		},
		{
			name: "GKE Warden protects a managed namespace",
			apiMsg: `User "alice@corp.com" cannot patch resource "deployments" in API group "apps" in the namespace "kube-system": ` +
				`GKE Warden authz [denied by managed-namespaces-limitation]: the namespace "kube-system" is managed and the request's verb "patch" is denied`,
			impersonate: true,
			want:        []string{"GKE blocks this change", "no Kubernetes RBAC can grant it", "managed-namespaces-limitation"},
			reject:      []string{"their own Kubernetes RBAC", "write.impersonate"},
		},
		{
			name:   "agent acting as itself: error passed through",
			apiMsg: `User "system:serviceaccount:kooper8:kooper8" cannot get resource "pods" in API group "" in the namespace "default"`,
			reject: []string{"impersonat", "RBAC must grant"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e, priv, cs, _ := newExecutor(t, Policy{EnableLogs: true, ImpersonateActors: tc.impersonate}, logPod())
			e.Redactor, _ = redact.New(nil)
			cs.PrependReactor("get", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
				return true, nil, apierrors.NewForbidden(pods, "web-1", errors.New(tc.apiMsg))
			})
			p := payload("read_logs", "default", "web-1")
			p.Actor = &logReader
			res := e.Handle(context.Background(), sign(t, priv, p))
			if res.OK {
				t.Fatalf("expected failure, got %+v", res)
			}
			for _, w := range tc.want {
				if !strings.Contains(res.Error, w) {
					t.Errorf("error %q lacks %q", res.Error, w)
				}
			}
			for _, r := range tc.reject {
				if strings.Contains(res.Error, r) {
					t.Errorf("error %q should not contain %q", res.Error, r)
				}
			}
		})
	}
}
