package commands

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/oper8-live/oper8-protocol/protocol"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"helm.sh/helm/v3/pkg/action"
	"helm.sh/helm/v3/pkg/chart"
	"helm.sh/helm/v3/pkg/chartutil"
	kubefake "helm.sh/helm/v3/pkg/kube/fake"
	"helm.sh/helm/v3/pkg/storage"
	"helm.sh/helm/v3/pkg/storage/driver"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
)

const testChartDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

const (
	deployTpl = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ .Release.Name }}
spec:
  replicas: {{ .Values.replicaCount }}
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web}}
    spec: {containers: [{name: web, image: nginx}]}
`
	serviceTpl = `apiVersion: v1
kind: Service
metadata:
  name: {{ .Release.Name }}
spec:
  ports: [{port: 80}]
`
	notesTpl       = "Visit http://{{ .Release.Name }} — token=ghp_abcdefghijklmnopqrstuvwxyz0123456789"
	clusterRoleTpl = `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: {{ .Release.Name }}
rules: []
`
	otherNsTpl = `apiVersion: v1
kind: Service
metadata:
  name: sneaky
  namespace: kube-system
spec:
  ports: [{port: 80}]
`
	widgetTpl = `apiVersion: example.com/v1
kind: Widget
metadata:
  name: {{ .Release.Name }}
`
	widgetCRD = `apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: widgets.example.com
spec:
  group: example.com
  scope: Namespaced
  names: {kind: Widget, plural: widgets}
  versions: [{name: v1, served: true, storage: true}]
`
)

func TestHelmInstallLifecycle(t *testing.T) {
	archive := chartArchive(t, "shop", "1.0.0", map[string]string{
		"deploy.yaml": deployTpl, "service.yaml": serviceTpl, "NOTES.txt": notesTpl,
	}, nil)
	f := newHelmFixture(t, Policy{HelmNamespaces: []string{"web"}}, archive)

	// Preflight: rendered with the values, every object dry-run as alice.
	m := mutationOf(t, f.priv(installPayload(true, `{"replicaCount":3}`)))
	h := m.Helm
	require.True(t, m.DryRun, "dry run")
	require.Equal(t, "null", string(m.Before))
	require.NotNil(t, h)
	require.Len(t, h.Objects, 2)
	require.NotEmpty(t, h.ObjectsDigest)
	for _, o := range h.Objects {
		require.True(t, o.Verified, "object not verified: %+v", o)
		require.Equal(t, "web", o.Namespace, "object not in its namespace: %+v", o)
	}
	require.NotContains(t, h.Notes, "ghp_", "notes not redacted")
	require.Contains(t, h.Notes, "Visit http://shop")
	require.NotNil(t, f.actors[0], "helm did not run as the requesting person")
	require.Equal(t, "alice@corp.com", f.actors[0].User, "helm did not run as the requesting person")
	_, err := f.cfg.Releases.Last("shop")
	require.Error(t, err, "a dry run stored a release")

	// Execute with a stale object set: refused before anything is written.
	p := installPayload(false, `{"replicaCount":3}`)
	p.Params[protocol.HelmExpectAbsent], p.Params[protocol.HelmExpectObjects] = "true", "sha256:"+strings.Repeat("0", 64)
	res := f.priv(p)
	require.False(t, res.OK, "stale objects")
	require.Contains(t, res.Error, protocol.PreconditionFailed, "stale objects")

	p.Params[protocol.HelmExpectObjects] = h.ObjectsDigest
	p.Plan = "pl_123:abc"
	m = mutationOf(t, f.priv(p))
	assert.False(t, m.DryRun, "install")
	assert.Equal(t, 1, m.Helm.Revision)
	assert.Equal(t, "deployed", m.Helm.Status)
	rel, err := f.cfg.Releases.Last("shop")
	require.NoError(t, err)
	assert.Equal(t, "pl_123", rel.Labels["oper8.dev/plan"])
	assert.NotNil(t, rel.Config["replicaCount"])

	// The release exists now.
	res = f.priv(p)
	require.False(t, res.OK, "second install")
	require.Contains(t, res.Error, protocol.PreconditionFailed, "second install")
	res = f.priv(installPayload(true, ""))
	require.False(t, res.OK, "second preflight")
	require.Contains(t, res.Error, "exists already", "second preflight")

	// Uninstall: a dry run that names the objects, then the real one.
	u := payload(protocol.ActionHelmUninstall, "web", "shop")
	u.Actor, u.DryRun = &protocol.Actor{User: "bob@corp.com"}, true
	m = mutationOf(t, f.priv(u))
	assert.Equal(t, "null", string(m.After), "uninstall dry run")
	assert.Equal(t, 1, m.Helm.Revision, "uninstall dry run")
	assert.Len(t, m.Helm.Objects, 2, "uninstall dry run")
	u.DryRun, u.Params = false, map[string]string{protocol.HelmExpectRevision: "2"}
	res = f.priv(u)
	require.False(t, res.OK, "stale revision")
	require.Contains(t, res.Error, protocol.PreconditionFailed, "stale revision")
	u.Params[protocol.HelmExpectRevision] = "1"
	mutationOf(t, f.priv(u))
	_, err = f.cfg.Releases.Last("shop")
	require.Error(t, err, "the release is still there")
	res = f.priv(u)
	require.False(t, res.OK, "uninstalling twice")
	require.Contains(t, res.Error, "not found", "uninstalling twice")
}

func TestHelmInstallRefusals(t *testing.T) {
	existing := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1", "kind": "Service", "metadata": map[string]any{"name": "shop", "namespace": "web"},
	}}
	cases := []struct {
		name      string
		templates map[string]string
		crds      map[string]string
		pol       Policy
		existing  []runtime.Object
		params    map[string]string
		values    string
		want      string
	}{
		{name: "exists", templates: map[string]string{"s.yaml": serviceTpl}, existing: []runtime.Object{existing}, want: "exists already"},
		{name: "cluster-scoped", templates: map[string]string{"r.yaml": clusterRoleTpl}, want: "cluster-scoped"},
		{name: "cluster-scoped allowed", templates: map[string]string{"r.yaml": clusterRoleTpl}, pol: Policy{HelmAllowClusterScoped: true}},
		{name: "other namespace", templates: map[string]string{"o.yaml": otherNsTpl}, want: "own namespace"},
		{name: "crds refused", templates: map[string]string{"w.yaml": widgetTpl}, crds: map[string]string{"w.yaml": widgetCRD}, want: "CustomResourceDefinition"},
		{name: "crds allowed", templates: map[string]string{"w.yaml": widgetTpl}, crds: map[string]string{"w.yaml": widgetCRD}, pol: Policy{HelmAllowClusterScoped: true}},
		{name: "unknown kind", templates: map[string]string{"w.yaml": widgetTpl}, want: "the cluster has no Widget"},
		{name: "wrong chart", templates: map[string]string{"s.yaml": serviceTpl}, params: map[string]string{protocol.HelmChart: "other"}, want: `not "other"`},
		{name: "wrong version", templates: map[string]string{"s.yaml": serviceTpl}, params: map[string]string{protocol.HelmVersion: "2.0.0"}, want: "not 2.0.0"},
		{name: "bad values", templates: map[string]string{"s.yaml": serviceTpl}, values: `[1]`, want: "one JSON object"},
		{name: "namespace", templates: map[string]string{"s.yaml": serviceTpl}, pol: Policy{HelmNamespaces: []string{"other"}}, want: "HELM_NAMESPACES"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newHelmFixture(t, c.pol, chartArchive(t, "shop", "1.0.0", c.templates, c.crds), c.existing...)
			p := installPayload(true, c.values)
			for k, v := range c.params {
				p.Params[k] = v
			}
			res := f.priv(p)
			if c.want == "" {
				m := mutationOf(t, res)
				if c.crds != nil {
					require.Len(t, m.Helm.CRDs, 1)
					require.NotEmpty(t, m.Helm.Objects)
					require.Equal(t, crdDefined, m.Helm.Objects[0].Error)
				}
				return
			}
			require.False(t, res.OK)
			require.Contains(t, res.Error, c.want)
		})
	}
}

func TestHelmAuthorize(t *testing.T) {
	e, priv, _, _ := newExecutor(t, Policy{EnableWrite: true, EnableHelm: true})
	p := installPayload(true, "")
	res := e.Handle(context.Background(), sign(t, priv, p))
	require.False(t, res.OK, "helm without impersonation")
	require.Contains(t, res.Error, "impersonate", "helm without impersonation")
	e, priv, _, _ = newExecutor(t, Policy{EnableWrite: true, ImpersonateActors: true})
	res = e.Handle(context.Background(), sign(t, priv, p))
	require.False(t, res.OK, "helm disabled")
	require.Contains(t, res.Error, "ENABLE_HELM", "helm disabled")
	h := payload(protocol.ActionHelmHistory, "web", "shop")
	h.Manifest, h.Nonce = json.RawMessage(`{}`), "history-nonce-0000001"
	res = e.Handle(context.Background(), sign(t, priv, h))
	require.False(t, res.OK, "a manifest on helm_history")
	require.Contains(t, res.Error, "manifest", "a manifest on helm_history")

	tiers := func(p Policy) string { return strings.Join(p.Tiers(), ",") }
	require.NotContains(t, tiers(Policy{EnableWrite: true, EnableHelm: true}), "helm", "helm tier without impersonation")
	require.Contains(t, tiers(Policy{EnableWrite: true, EnableHelm: true, ImpersonateActors: true}), "helm", "helm tier missing")
	require.Greater(t, actions[protocol.ActionHelmInstall].timeout, actions[protocol.ActionScaleDeployment].timeout, "chart installs need more time than the default")
}

// chartArchive builds a chart archive with the given templates.
func chartArchive(t *testing.T, name, version string, templates map[string]string, crds map[string]string) []byte {
	t.Helper()
	ch := &chart.Chart{
		Metadata: &chart.Metadata{APIVersion: "v2", Name: name, Version: version, AppVersion: "1.2.3", Type: "application"},
		Values:   map[string]any{"replicaCount": 1},
	}
	for f, data := range templates {
		ch.Templates = append(ch.Templates, &chart.File{Name: "templates/" + f, Data: []byte(data)})
	}
	for f, data := range crds {
		ch.Files = append(ch.Files, &chart.File{Name: "crds/" + f, Data: []byte(data)})
	}
	dir := t.TempDir()
	path, err := chartutil.Save(ch, dir)
	require.NoError(t, err)
	b, err := os.ReadFile(path)
	require.NoError(t, err)
	return b
}

type staticFetcher struct{ data []byte }

func (f staticFetcher) Fetch(context.Context, map[string]string) ([]byte, error) { return f.data, nil }

type helmFixture struct {
	e      *Executor
	priv   func(protocol.CommandPayload) protocol.CommandResult
	dyn    *dynamicfake.FakeDynamicClient
	cfg    *action.Configuration
	actors []*protocol.Actor
}

func newHelmFixture(t *testing.T, pol Policy, archive []byte, existing ...runtime.Object) *helmFixture {
	t.Helper()
	pol.EnableWrite, pol.ImpersonateActors, pol.EnableHelm = true, true, true
	e, priv, _, _ := newExecutor(t, pol)
	mapper := meta.NewDefaultRESTMapper(nil)
	mapper.Add(schema.GroupVersionKind{Group: "apps", Version: "v1", Kind: "Deployment"}, meta.RESTScopeNamespace)
	mapper.Add(schema.GroupVersionKind{Version: "v1", Kind: "Service"}, meta.RESTScopeNamespace)
	mapper.Add(schema.GroupVersionKind{Group: "rbac.authorization.k8s.io", Version: "v1", Kind: "ClusterRole"}, meta.RESTScopeRoot)
	dyn := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme(), existing...)
	cfg := &action.Configuration{
		Releases:     storage.Init(driver.NewMemory()),
		KubeClient:   &kubefake.PrintingKubeClient{Out: io.Discard},
		Capabilities: chartutil.DefaultCapabilities,
		Log:          func(string, ...any) {},
	}
	f := &helmFixture{e: e, dyn: dyn, cfg: cfg}
	e.Helm = func(actor *protocol.Actor, namespace string) (*helmEnv, error) {
		f.actors = append(f.actors, actor)
		return &helmEnv{cfg: cfg, dyn: dyn, mapper: mapper, caps: func() (*chartutil.KubeVersion, chartutil.VersionSet, error) {
			return &chartutil.DefaultCapabilities.KubeVersion, chartutil.DefaultVersionSet, nil
		}}, nil
	}
	e.Charts = staticFetcher{archive}
	n := 0
	f.priv = func(p protocol.CommandPayload) protocol.CommandResult {
		n++
		p.Nonce = "helm-nonce-" + strings.Repeat("x", 8) + string(rune('a'+n))
		return e.Handle(context.Background(), sign(t, priv, p))
	}
	return f
}

func installPayload(dryRun bool, values string) protocol.CommandPayload {
	p := payload(protocol.ActionHelmInstall, "web", "shop")
	p.Actor = &protocol.Actor{User: "alice@corp.com", Groups: []string{"oncall"}}
	p.DryRun = dryRun
	p.Params = map[string]string{
		protocol.HelmSource: protocol.HelmSourceRepo, protocol.HelmChart: "shop", protocol.HelmVersion: "1.0.0",
		protocol.HelmChartURL: "https://charts.example.com/shop-1.0.0.tgz", protocol.HelmChartDigest: testChartDigest,
	}
	if values != "" {
		p.Manifest = json.RawMessage(values)
	}
	return p
}

func mutationOf(t *testing.T, res protocol.CommandResult) protocol.MutationResult {
	t.Helper()
	require.True(t, res.OK, "command failed: %s", res.Error)
	var m protocol.MutationResult
	require.NoError(t, json.Unmarshal([]byte(res.Output), &m))
	return m
}
