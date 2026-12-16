package commands

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/oper8-live/oper8-protocol/protocol"
	"github.com/oper8-live/oper8-protocol/redact"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

const webEdit = `{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"web"},
 "spec":{"template":{"spec":{"containers":[{"name":"app","image":"web:2","env":[{"name":"LOG_LEVEL","value":"debug"}]}]}}}}`

func TestApplyTierAndChecks(t *testing.T) {
	_, run, _ := applyExecutor(t, Policy{EnableWrite: true})
	res := run(applyCmd(webEdit, nil))
	require.False(t, res.OK, "apply without the tier")
	require.Contains(t, res.Error, "ENABLE_APPLY", "apply without the tier")

	_, run, _ = applyExecutor(t, Policy{EnableWrite: true, EnableApply: true, WriteNamespaces: []string{"shop"}})
	res = run(applyCmd(webEdit, nil))
	require.False(t, res.OK, "outside the write namespaces")
	require.Contains(t, res.Error, "WRITE_NAMESPACES", "outside the write namespaces")

	_, run, _ = applyExecutor(t, Policy{EnableWrite: true, EnableApply: true})
	for manifest, want := range map[string]string{
		`{"apiVersion":"v1","kind":"Secret","metadata":{"name":"s"}}`:                                                                     "cannot be applied",
		`{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"web"},"spec":{"template":{"spec":{"hostNetwork":true}}}}`:        "hostNetwork",
		`{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"web"},"spec":{"template":{"spec":{"serviceAccountName":"ci"}}}}`: `service account "ci"`,
	} {
		res := run(applyCmd(manifest, nil))
		assert.False(t, res.OK, manifest)
		assert.Contains(t, res.Error, want, manifest)
	}
	// The command's name must be the manifest's.
	res = run(applyCmd(webEdit, func(p *protocol.CommandPayload) { p.Name = "other" }))
	require.False(t, res.OK, "name mismatch")
	require.Contains(t, res.Error, `not "other"`, "name mismatch")
	// Other actions take no manifest.
	res = run(contract("scale_deployment", "default", "web", map[string]string{"replicas": "2"}, func(p *protocol.CommandPayload) {
		p.Manifest = json.RawMessage(`{}`)
	}))
	require.False(t, res.OK, "manifest on scale")
	require.Contains(t, res.Error, "does not take a manifest", "manifest on scale")
}

func TestApplyDryRunReport(t *testing.T) {
	e, run, cs := applyExecutor(t, Policy{EnableWrite: true, EnableApply: true})
	require.Contains(t, strings.Join(e.Policy.Tiers(), ","), "apply")
	seen := recordOptions(cs)
	res := run(applyCmd(webEdit, func(p *protocol.CommandPayload) { p.DryRun = true }))
	m := decodeMutation(t, res)
	pa := (*seen)[0].(k8stesting.PatchActionImpl)
	o := pa.GetPatchOptions()
	require.Len(t, o.DryRun, 1)
	require.Equal(t, "oper8", o.FieldManager)
	require.NotNil(t, o.Force)
	require.True(t, *o.Force)
	require.Equal(t, types.ApplyYAMLPatchType, pa.GetPatchType())
	r := m.Apply
	require.NotNil(t, r, "report: %+v", m)
	require.False(t, r.Created)
	require.Equal(t, "Deployment", m.Kind)
	require.Contains(t, m.Message, "would be applied")
	got := map[string][2]string{}
	for _, c := range r.Changes {
		got[c.Path] = [2]string{string(c.Before), string(c.After)}
	}
	img := "spec.template.spec.containers[name=app].image"
	env := "spec.template.spec.containers[name=app].env[name=LOG_LEVEL].value"
	require.Equal(t, [2]string{`"web:1"`, `"web:2"`}, got[img], "changes: %v", got)
	require.Equal(t, [2]string{"", `"debug"`}, got[env], "changes: %v", got)
	// Only the fields the manifest sets: never the env var it leaves alone.
	require.NotContains(t, res.Output, plantedEnv, "the report leaked a field outside the manifest")
	require.NotContains(t, res.Output, "DB_PASSWORD", "the report leaked a field outside the manifest")
	var inv map[string]any
	require.NoError(t, json.Unmarshal(r.Inverse, &inv), "inverse %q", r.Inverse)
	ctr := inv["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)["containers"].([]any)[0].(map[string]any)
	require.Equal(t, "Deployment", inv["kind"], "inverse: %s", r.Inverse)
	require.Equal(t, "default", inv["metadata"].(map[string]any)["namespace"], "inverse: %s", r.Inverse)
	require.Equal(t, "web:1", ctr["image"], "inverse: %s", r.Inverse)
	// LOG_LEVEL did not exist: the inverse leaves it out, so applying it removes it.
	require.NotContains(t, string(r.Inverse), "LOG_LEVEL", "inverse keeps an added field")
}

func TestApplyCreatePreconditionsDelete(t *testing.T) {
	_, run, cs := applyExecutor(t, Policy{EnableWrite: true, EnableApply: true})
	newCM := `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"feature-flags"},"data":{"checkout":"on"}}`
	m := decodeMutation(t, run(applyCmd(newCM, func(p *protocol.CommandPayload) {
		p.Params = map[string]string{protocol.ApplyExpectAbsent: "true"}
	})))
	require.True(t, m.Apply.Created, "create")
	require.Nil(t, m.Apply.Inverse, "create")
	require.Contains(t, m.Apply.InverseNote, "delete", "create")
	require.Equal(t, "null", string(m.Before), "create")
	got, err := cs.CoreV1().ConfigMaps("default").Get(context.Background(), "feature-flags", metav1.GetOptions{})
	require.NoError(t, err)
	require.Equal(t, "on", got.Data["checkout"])
	// It exists now: a plan that found it absent is stale.
	res := run(applyCmd(newCM, func(p *protocol.CommandPayload) {
		p.Params = map[string]string{protocol.ApplyExpectAbsent: "true"}
	}))
	require.False(t, res.OK, "expectAbsent on an existing object")
	require.True(t, strings.HasPrefix(res.Error, protocol.PreconditionFailed), "expectAbsent on an existing object: %+v", res)
	// A resourceVersion that is not the object's.
	res = run(applyCmd(newCM, func(p *protocol.CommandPayload) { p.ResourceVersion = "999" }))
	require.False(t, res.OK, "stale resourceVersion")
	require.True(t, strings.HasPrefix(res.Error, protocol.PreconditionFailed), "stale resourceVersion: %+v", res)
	// The inverse of the create: delete, with the precondition.
	rv := got.ResourceVersion
	m = decodeMutation(t, run(applyCmd(`{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"feature-flags"}}`, func(p *protocol.CommandPayload) {
		p.Params = map[string]string{protocol.ApplyDelete: "true"}
		p.ResourceVersion = rv
	})))
	require.True(t, m.Apply.Deleted, "delete")
	require.Equal(t, "null", string(m.After), "delete")
	_, err = cs.CoreV1().ConfigMaps("default").Get(context.Background(), "feature-flags", metav1.GetOptions{})
	require.Error(t, err, "not deleted")
	res = run(applyCmd(`{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"feature-flags"}}`, func(p *protocol.CommandPayload) {
		p.Params = map[string]string{protocol.ApplyDelete: "true"}
	}))
	require.False(t, res.OK, "deleting what is not there")
}

func TestApplyRedactsCredentials(t *testing.T) {
	_, run, _ := applyExecutor(t, Policy{EnableWrite: true, EnableApply: true})
	// A credential-named key: its old and new values stay in the cluster,
	// and there is no inverse (it would have to carry the old value).
	res := run(applyCmd(`{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cfg"},"data":{"mode":"slow","db_password":"hunter2-new"}}`,
		func(p *protocol.CommandPayload) { p.DryRun = true }))
	m := decodeMutation(t, res)
	require.NotContains(t, res.Output, "hunter2", "a credential left the cluster")
	require.GreaterOrEqual(t, m.Apply.Redacted, 2)
	require.Nil(t, m.Apply.Inverse)
	require.Contains(t, m.Apply.InverseNote, "credential")
	paths := ""
	for _, c := range m.Apply.Changes {
		paths += c.Path + "=" + string(c.Before) + ">" + string(c.After) + " "
	}
	require.Contains(t, paths, `data.mode="fast">"slow"`)
	require.Contains(t, paths, `data.db_password="[REDACTED:credential-name]"`)
	// The ConfigMap's summary is its metadata only.
	require.NotContains(t, string(m.Before), "fast", "summary carries data")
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
	require.JSONEq(t, `{"atomic":["p","q"],"b":{"c":"2"},"list":[{"name":"y","v":"2"}]}`, string(got))
}

func applyExecutor(t *testing.T, pol Policy) (*Executor, func(protocol.CommandPayload) protocol.CommandResult, *fake.Clientset) {
	t.Helper()
	v, priv := newVerifier(t)
	d := deployment("web", "", "1", "web:1")
	d.ResourceVersion = ""
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "cfg", Namespace: "default"},
		Data: map[string]string{"mode": "fast", "db_password": "hunter2-old"}}
	cs := fake.NewClientset(d, cm)
	r, err := redact.New(nil)
	require.NoError(t, err)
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
