package commands

import (
	"bytes"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

func TestScopeCheck(t *testing.T) {
	mapper := meta.NewDefaultRESTMapper(nil)
	mapper.Add(schema.GroupVersionKind{Version: "v1", Kind: "Service"}, meta.RESTScopeNamespace)
	mapper.Add(schema.GroupVersionKind{Group: "rbac.authorization.k8s.io", Version: "v1", Kind: "ClusterRole"}, meta.RESTScopeRoot)
	env := &helmEnv{mapper: mapper}

	const service = "apiVersion: v1\nkind: Service\nmetadata:\n  name: web\n"
	for name, tc := range map[string]struct {
		manifest     string
		clusterScope bool
		wantErr      string
	}{
		"in scope":             {manifest: "---\n" + service},
		"own namespace":        {manifest: "---\n" + service + "  namespace: shop\n"},
		"other namespace":      {manifest: "---\n" + service + "  namespace: kube-system\n", wantErr: "kube-system"},
		"cluster-scoped":       {manifest: "---\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: admin2\n", wantErr: "cluster-scoped"},
		"cluster-scoped ok":    {manifest: "---\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: admin2\n", clusterScope: true},
		"unknown kind refused": {manifest: "---\napiVersion: x.io/v1\nkind: Widget\nmetadata:\n  name: w\n", wantErr: "no Widget"},
	} {
		t.Run(name, func(t *testing.T) {
			s := scopeCheck{env: env, policy: Policy{HelmAllowClusterScoped: tc.clusterScope}, namespace: "shop"}
			in := bytes.NewBufferString(tc.manifest)
			out, err := s.Run(in)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Fatalf("got %v, want error containing %q", err, tc.wantErr)
			case tc.wantErr == "" && out.String() != tc.manifest:
				t.Fatalf("manifest changed: %q", out.String())
			}
		})
	}
}
