package commands

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"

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

	"github.com/kooper8/kooper8-protocol/protocol"
)

const testChartDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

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
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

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
	if !res.OK {
		t.Fatalf("command failed: %s", res.Error)
	}
	var m protocol.MutationResult
	if err := json.Unmarshal([]byte(res.Output), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestHelmInstallLifecycle(t *testing.T) {
	archive := chartArchive(t, "shop", "1.0.0", map[string]string{
		"deploy.yaml": deployTpl, "service.yaml": serviceTpl, "NOTES.txt": notesTpl,
	}, nil)
	f := newHelmFixture(t, Policy{HelmNamespaces: []string{"web"}}, archive)

	// Preflight: rendered with the values, every object dry-run as alice.
	m := mutationOf(t, f.priv(installPayload(true, `{"replicaCount":3}`)))
	h := m.Helm
	if !m.DryRun || string(m.Before) != "null" || h == nil || len(h.Objects) != 2 || h.ObjectsDigest == "" {
		t.Fatalf("dry run: %+v %+v", m, h)
	}
	for _, o := range h.Objects {
		if !o.Verified || o.Namespace != "web" {
			t.Fatalf("object not verified in its namespace: %+v", o)
		}
	}
	if strings.Contains(h.Notes, "ghp_") || !strings.Contains(h.Notes, "Visit http://shop") {
		t.Fatalf("notes not redacted: %q", h.Notes)
	}
	if f.actors[0] == nil || f.actors[0].User != "alice@corp.com" {
		t.Fatal("helm did not run as the requesting person")
	}
	if _, err := f.cfg.Releases.Last("shop"); err == nil {
		t.Fatal("a dry run stored a release")
	}

	// Execute with a stale object set: refused before anything is written.
	p := installPayload(false, `{"replicaCount":3}`)
	p.Params[protocol.HelmExpectAbsent], p.Params[protocol.HelmExpectObjects] = "true", "sha256:"+strings.Repeat("0", 64)
	if res := f.priv(p); res.OK || !strings.Contains(res.Error, protocol.PreconditionFailed) {
		t.Fatalf("stale objects: %+v", res)
	}

	p.Params[protocol.HelmExpectObjects] = h.ObjectsDigest
	p.Plan = "pl_123:abc"
	m = mutationOf(t, f.priv(p))
	if m.DryRun || m.Helm.Revision != 1 || m.Helm.Status != "deployed" {
		t.Fatalf("install: %+v %+v", m, m.Helm)
	}
	rel, err := f.cfg.Releases.Last("shop")
	if err != nil || rel.Labels["kooper8.dev/plan"] != "pl_123" || rel.Config["replicaCount"] == nil {
		t.Fatalf("stored release: %+v %v", rel, err)
	}

	// The release exists now.
	if res := f.priv(p); res.OK || !strings.Contains(res.Error, protocol.PreconditionFailed) {
		t.Fatalf("second install: %+v", res)
	}
	if res := f.priv(installPayload(true, "")); res.OK || !strings.Contains(res.Error, "exists already") {
		t.Fatalf("second preflight: %+v", res)
	}

	// Uninstall: a dry run that names the objects, then the real one.
	u := payload(protocol.ActionHelmUninstall, "web", "shop")
	u.Actor, u.DryRun = &protocol.Actor{User: "bob@corp.com"}, true
	m = mutationOf(t, f.priv(u))
	if string(m.After) != "null" || m.Helm.Revision != 1 || len(m.Helm.Objects) != 2 {
		t.Fatalf("uninstall dry run: %+v %+v", m, m.Helm)
	}
	u.DryRun, u.Params = false, map[string]string{protocol.HelmExpectRevision: "2"}
	if res := f.priv(u); res.OK || !strings.Contains(res.Error, protocol.PreconditionFailed) {
		t.Fatalf("stale revision: %+v", res)
	}
	u.Params[protocol.HelmExpectRevision] = "1"
	mutationOf(t, f.priv(u))
	if _, err := f.cfg.Releases.Last("shop"); err == nil {
		t.Fatal("the release is still there")
	}
	if res := f.priv(u); res.OK || !strings.Contains(res.Error, "not found") {
		t.Fatalf("uninstalling twice: %+v", res)
	}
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
				if c.crds != nil && (len(m.Helm.CRDs) != 1 || m.Helm.Objects[0].Error != crdDefined) {
					t.Fatalf("crds: %+v", m.Helm)
				}
				return
			}
			if res.OK || !strings.Contains(res.Error, c.want) {
				t.Fatalf("want %q, got %+v", c.want, res)
			}
		})
	}
}

func TestHelmAuthorize(t *testing.T) {
	e, priv, _, _ := newExecutor(t, Policy{EnableWrite: true, EnableHelm: true})
	p := installPayload(true, "")
	if res := e.Handle(context.Background(), sign(t, priv, p)); res.OK || !strings.Contains(res.Error, "impersonate") {
		t.Fatalf("helm without impersonation: %+v", res)
	}
	e, priv, _, _ = newExecutor(t, Policy{EnableWrite: true, ImpersonateActors: true})
	if res := e.Handle(context.Background(), sign(t, priv, p)); res.OK || !strings.Contains(res.Error, "ENABLE_HELM") {
		t.Fatalf("helm disabled: %+v", res)
	}
	h := payload(protocol.ActionHelmHistory, "web", "shop")
	h.Manifest, h.Nonce = json.RawMessage(`{}`), "history-nonce-0000001"
	if res := e.Handle(context.Background(), sign(t, priv, h)); res.OK || !strings.Contains(res.Error, "manifest") {
		t.Fatalf("a manifest on helm_history: %+v", res)
	}

	tiers := func(p Policy) string { return strings.Join(p.Tiers(), ",") }
	if s := tiers(Policy{EnableWrite: true, EnableHelm: true}); strings.Contains(s, "helm") {
		t.Fatalf("helm tier without impersonation: %s", s)
	}
	if s := tiers(Policy{EnableWrite: true, EnableHelm: true, ImpersonateActors: true}); !strings.Contains(s, "helm") {
		t.Fatalf("helm tier missing: %s", s)
	}
	if actions[protocol.ActionHelmInstall].timeout <= actions[protocol.ActionScaleDeployment].timeout {
		t.Fatal("chart installs need more time than the default")
	}
}

// Charts such as podinfo give their `helm test` pods a random name, so each
// render differs. Nothing installs those, so they must not make a plan stale.
func TestHelmRandomTestHookNames(t *testing.T) {
	random := func(annotations string) string {
		return `apiVersion: v1
kind: Service
metadata:
  name: {{ .Release.Name }}-{{ randAlphaNum 12 | lower }}
  annotations: {` + annotations + `}
spec:
  ports: [{port: 80}]
`
	}
	pol := Policy{HelmNamespaces: []string{"web"}}
	expect := func(h *protocol.HelmReport) map[string]string {
		return map[string]string{
			protocol.HelmReuseValues: "true", protocol.HelmExpectRevision: "1", protocol.HelmExpectObjects: h.ObjectsDigest,
		}
	}

	for _, event := range []string{"test", "test-success"} {
		f := newHelmFixture(t, pol, chartArchive(t, "shop", "1.0.0", map[string]string{
			"service.yaml": serviceTpl, "test.yaml": random(`"helm.sh/hook": ` + event),
		}, nil))
		h := mutationOf(t, f.priv(installPayload(true, ""))).Helm
		if len(h.Objects) != 2 {
			t.Fatalf("%s: the test hook is not reported: %+v", event, h.Objects)
		}
		p := installPayload(false, "")
		p.Params[protocol.HelmExpectAbsent], p.Params[protocol.HelmExpectObjects] = "true", h.ObjectsDigest
		mutationOf(t, f.priv(p))

		reuse := map[string]string{protocol.HelmReuseValues: "true"}
		h = mutationOf(t, f.priv(upgradePayload(true, `{"replicaCount":2}`, reuse))).Helm
		mutationOf(t, f.priv(upgradePayload(false, `{"replicaCount":2}`, expect(h))))
	}

	// Anything an install does create still has to match what was approved.
	for _, annotations := range []string{"", `"helm.sh/hook": pre-install`, `"helm.sh/hook": "pre-install,test"`} {
		f := newHelmFixture(t, pol, chartArchive(t, "shop", "1.0.0", map[string]string{"service.yaml": random(annotations)}, nil))
		h := mutationOf(t, f.priv(installPayload(true, ""))).Helm
		p := installPayload(false, "")
		p.Params[protocol.HelmExpectAbsent], p.Params[protocol.HelmExpectObjects] = "true", h.ObjectsDigest
		if res := f.priv(p); res.OK || !strings.Contains(res.Error, protocol.PreconditionFailed) {
			t.Fatalf("random name with {%s}: %+v", annotations, res)
		}
	}
}
