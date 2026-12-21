package commands

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/kooper8/kooper8-protocol/protocol"
	"github.com/kooper8/kooper8-protocol/redact"
)

func applyExecutor(t *testing.T, pol Policy) (*Executor, func(protocol.CommandPayload) protocol.CommandResult, *fake.Clientset) {
	t.Helper()
	v, priv := newVerifier(t)
	d := deployment("web", "", "1", "web:1")
	d.ResourceVersion = ""
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "cfg", Namespace: "default"},
		Data: map[string]string{"mode": "fast", "db_password": "hunter2-old"}}
	cs := fake.NewClientset(d, cm)
	r, err := redact.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	e := &Executor{
		Verifier: v, Policy: pol, Redactor: r,
		Clients: func(*protocol.Actor) (kubernetes.Interface, error) { return cs, nil },
		Log:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	run := func(p protocol.CommandPayload) protocol.CommandResult {
		return e.Handle(context.Background(), sign(t, priv, p))
	}
	return e, run, cs
}

func applyCmd(manifest string, mod func(*protocol.CommandPayload)) protocol.CommandPayload {
	var m map[string]any
	_ = json.Unmarshal([]byte(manifest), &m)
	md := m["metadata"].(map[string]any)
	ns, _ := md["namespace"].(string)
	if ns == "" {
		ns = "default"
	}
	return contract(protocol.ActionApplyManifest, ns, md["name"].(string), nil, func(p *protocol.CommandPayload) {
		p.Manifest = json.RawMessage(manifest)
		if mod != nil {
			mod(p)
		}
	})
}

const webEdit = `{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"web"},
 "spec":{"template":{"spec":{"containers":[{"name":"app","image":"web:2","env":[{"name":"LOG_LEVEL","value":"debug"}]}]}}}}`

func TestApplyTierAndChecks(t *testing.T) {
	_, run, _ := applyExecutor(t, Policy{EnableWrite: true})
	if res := run(applyCmd(webEdit, nil)); res.OK || !strings.Contains(res.Error, "ENABLE_APPLY") {
		t.Fatalf("apply without the tier: %+v", res)
	}
	_, run, _ = applyExecutor(t, Policy{EnableWrite: true, EnableApply: true, WriteNamespaces: []string{"shop"}})
	if res := run(applyCmd(webEdit, nil)); res.OK || !strings.Contains(res.Error, "WRITE_NAMESPACES") {
		t.Fatalf("outside the write namespaces: %+v", res)
	}
	_, run, _ = applyExecutor(t, Policy{EnableWrite: true, EnableApply: true})
	for manifest, want := range map[string]string{
		`{"apiVersion":"v1","kind":"Secret","metadata":{"name":"s"}}`:                                                                     "cannot be applied",
		`{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"web"},"spec":{"template":{"spec":{"hostNetwork":true}}}}`:        "hostNetwork",
		`{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"web"},"spec":{"template":{"spec":{"serviceAccountName":"ci"}}}}`: `service account "ci"`,
	} {
		if res := run(applyCmd(manifest, nil)); res.OK || !strings.Contains(res.Error, want) {
			t.Errorf("%s: %+v", manifest, res)
		}
	}
	// The command's name must be the manifest's.
	if res := run(applyCmd(webEdit, func(p *protocol.CommandPayload) { p.Name = "other" })); res.OK || !strings.Contains(res.Error, `not "other"`) {
		t.Fatalf("name mismatch: %+v", res)
	}
	// Other actions take no manifest.
	if res := run(contract("scale_deployment", "default", "web", map[string]string{"replicas": "2"}, func(p *protocol.CommandPayload) {
		p.Manifest = json.RawMessage(`{}`)
	})); res.OK || !strings.Contains(res.Error, "does not take a manifest") {
		t.Fatalf("manifest on scale: %+v", res)
	}
}

func TestApplyDryRunReport(t *testing.T) {
	e, run, cs := applyExecutor(t, Policy{EnableWrite: true, EnableApply: true})
	if !strings.Contains(strings.Join(e.Policy.Tiers(), ","), "apply") {
		t.Fatalf("tiers: %v", e.Policy.Tiers())
	}
	seen := recordOptions(cs)
	res := run(applyCmd(webEdit, func(p *protocol.CommandPayload) { p.DryRun = true }))
	m := decodeMutation(t, res)
	pa := (*seen)[0].(k8stesting.PatchActionImpl)
	if o := pa.GetPatchOptions(); len(o.DryRun) != 1 || o.FieldManager != "kooper8" || o.Force == nil || !*o.Force || pa.GetPatchType() != "application/apply-patch+yaml" {
		t.Fatalf("apply options: %+v %s", o, pa.GetPatchType())
	}
	r := m.Apply
	if r == nil || r.Created || m.Kind != "Deployment" || !strings.Contains(m.Message, "would be applied") {
		t.Fatalf("report: %+v", m)
	}
	got := map[string][2]string{}
	for _, c := range r.Changes {
		got[c.Path] = [2]string{string(c.Before), string(c.After)}
	}
	img := "spec.template.spec.containers[name=app].image"
	env := "spec.template.spec.containers[name=app].env[name=LOG_LEVEL].value"
	if got[img] != [2]string{`"web:1"`, `"web:2"`} || got[env] != [2]string{"", `"debug"`} {
		t.Fatalf("changes: %v", got)
	}
	// Only the fields the manifest sets: never the env var it leaves alone.
	if strings.Contains(res.Output, plantedEnv) || strings.Contains(res.Output, "DB_PASSWORD") {
		t.Fatalf("the report leaked a field outside the manifest: %s", res.Output)
	}
	var inv map[string]any
	if err := json.Unmarshal(r.Inverse, &inv); err != nil {
		t.Fatalf("inverse %q: %v", r.Inverse, err)
	}
	ctr := inv["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)["containers"].([]any)[0].(map[string]any)
	if inv["kind"] != "Deployment" || inv["metadata"].(map[string]any)["namespace"] != "default" || ctr["image"] != "web:1" {
		t.Fatalf("inverse: %s", r.Inverse)
	}
	// LOG_LEVEL did not exist: the inverse leaves it out, so applying it removes it.
	if strings.Contains(string(r.Inverse), "LOG_LEVEL") {
		t.Fatalf("inverse keeps an added field: %s", r.Inverse)
	}
}

func TestApplyCreatePreconditionsDelete(t *testing.T) {
	_, run, cs := applyExecutor(t, Policy{EnableWrite: true, EnableApply: true})
	newCM := `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"feature-flags"},"data":{"checkout":"on"}}`
	m := decodeMutation(t, run(applyCmd(newCM, func(p *protocol.CommandPayload) {
		p.Params = map[string]string{protocol.ApplyExpectAbsent: "true"}
	})))
	if !m.Apply.Created || m.Apply.Inverse != nil || !strings.Contains(m.Apply.InverseNote, "delete") || string(m.Before) != "null" {
		t.Fatalf("create: %+v %s", m.Apply, m.Before)
	}
	got, err := cs.CoreV1().ConfigMaps("default").Get(context.Background(), "feature-flags", metav1.GetOptions{})
	if err != nil || got.Data["checkout"] != "on" {
		t.Fatalf("created: %+v %v", got, err)
	}
	// It exists now: a plan that found it absent is stale.
	if res := run(applyCmd(newCM, func(p *protocol.CommandPayload) {
		p.Params = map[string]string{protocol.ApplyExpectAbsent: "true"}
	})); res.OK || !strings.HasPrefix(res.Error, protocol.PreconditionFailed) {
		t.Fatalf("expectAbsent on an existing object: %+v", res)
	}
	// A resourceVersion that is not the object's.
	if res := run(applyCmd(newCM, func(p *protocol.CommandPayload) { p.ResourceVersion = "999" })); res.OK || !strings.HasPrefix(res.Error, protocol.PreconditionFailed) {
		t.Fatalf("stale resourceVersion: %+v", res)
	}
	// The inverse of the create: delete, with the precondition.
	rv := got.ResourceVersion
	m = decodeMutation(t, run(applyCmd(`{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"feature-flags"}}`, func(p *protocol.CommandPayload) {
		p.Params = map[string]string{protocol.ApplyDelete: "true"}
		p.ResourceVersion = rv
	})))
	if !m.Apply.Deleted || string(m.After) != "null" {
		t.Fatalf("delete: %+v", m)
	}
	if _, err := cs.CoreV1().ConfigMaps("default").Get(context.Background(), "feature-flags", metav1.GetOptions{}); err == nil {
		t.Fatal("not deleted")
	}
	if res := run(applyCmd(`{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"feature-flags"}}`, func(p *protocol.CommandPayload) {
		p.Params = map[string]string{protocol.ApplyDelete: "true"}
	})); res.OK {
		t.Fatal("deleting what is not there")
	}
}

func TestApplyRedactsCredentials(t *testing.T) {
	_, run, _ := applyExecutor(t, Policy{EnableWrite: true, EnableApply: true})
	// A credential-named key: its old and new values stay in the cluster,
	// and there is no inverse (it would have to carry the old value).
	res := run(applyCmd(`{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cfg"},"data":{"mode":"slow","db_password":"hunter2-new"}}`,
		func(p *protocol.CommandPayload) { p.DryRun = true }))
	m := decodeMutation(t, res)
	if strings.Contains(res.Output, "hunter2") {
		t.Fatalf("a credential left the cluster: %s", res.Output)
	}
	if m.Apply.Redacted < 2 || m.Apply.Inverse != nil || !strings.Contains(m.Apply.InverseNote, "credential") {
		t.Fatalf("report: %+v", m.Apply)
	}
	paths := ""
	for _, c := range m.Apply.Changes {
		paths += c.Path + "=" + string(c.Before) + ">" + string(c.After) + " "
	}
	if !strings.Contains(paths, `data.mode="fast">"slow"`) || !strings.Contains(paths, `data.db_password="[REDACTED:credential-name]"`) {
		t.Fatalf("changes: %s", paths)
	}
	// The ConfigMap's summary is its metadata only.
	if strings.Contains(string(m.Before), "fast") {
		t.Fatalf("summary carries data: %s", m.Before)
	}
}

func TestProject(t *testing.T) {
	src := map[string]any{
		"a": "1", "b": map[string]any{"c": "2", "d": "3"},
		"list":   []any{map[string]any{"name": "x", "v": "1"}, map[string]any{"name": "y", "v": "2"}},
		"atomic": []any{"p", "q"},
	}
	shape := map[string]any{
		"b":      map[string]any{"c": "new"},
		"list":   []any{map[string]any{"name": "y", "v": "9"}, map[string]any{"name": "z", "v": "0"}},
		"atomic": []any{"r"}, "absent": "x",
	}
	got, _ := json.Marshal(project(src, shape))
	if string(got) != `{"atomic":["p","q"],"b":{"c":"2"},"list":[{"name":"y","v":"2"}]}` {
		t.Fatalf("project: %s", got)
	}
}
