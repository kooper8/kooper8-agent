package commands

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"testing"

	"github.com/oper8-live/oper8-protocol/protocol"
	"github.com/oper8-live/oper8-protocol/redact"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

const manifestV1 = `---
# Source: web/templates/deployment.yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  annotations:
    kubectl.kubernetes.io/last-applied-configuration: '{"stringData":{"password":"leaked-in-annotation"}}'
spec:
  replicas: 2
  template:
    spec:
      containers:
      - name: web
        image: web:3.3.0
---
apiVersion: v1
kind: Secret
metadata:
  name: web-creds
stringData:
  password: hunter2-old
  user: admin
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: web-flags
data:
  FLAG_A: "on"
---
apiVersion: batch/v1
kind: CronJob
metadata:
  name: web-cleanup
spec:
  schedule: "0 * * * *"
`

const manifestV2 = `---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  replicas: 3
  template:
    spec:
      containers:
      - name: web
        image: web:3.4.1
---
apiVersion: v1
kind: Secret
metadata:
  name: web-creds
  labels:
    rotated: "yes"
stringData:
  password: hunter2-new
  user: admin
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: web-flags
data:
  FLAG_A: "off"
  FLAG_B: "secret-ish-config"
`

func TestHelmHistory(t *testing.T) {
	c := fake.NewSimpleClientset(
		releaseSecret(t, "shop", "web", 1, "1.2.0", "3.3.0", map[string]any{"image": map[string]any{"tag": "3.3.0"}, "db": map[string]any{"password": "v1-pass"}}, manifestV1),
		releaseSecret(t, "shop", "web", 2, "1.4.0", "3.4.1", map[string]any{"image": map[string]any{"tag": "3.4.1"}, "db": map[string]any{"password": "v2-pass"}, "replicas": 3}, manifestV2),
		releaseSecret(t, "shop", "other", 1, "9.9.9", "9", nil, ""),
	)
	out, err := helmHistory(context.Background(), c, &protocol.CommandPayload{Namespace: "shop", Name: "web"}, helmExecutor(t, true))
	require.NoError(t, err)
	// Nothing secret leaves: Secret and ConfigMap values, values, the
	// last-applied annotation.
	for _, leak := range []string{"hunter2", "v1-pass", "v2-pass", "leaked-in-annotation", "secret-ish-config", `"on"`, `"off"`} {
		assert.NotContains(t, out, leak)
	}
	var h protocol.HelmHistory
	require.NoError(t, json.Unmarshal([]byte(out), &h))
	require.Len(t, h.Revisions, 2)
	require.Equal(t, 1, h.Revisions[0].Revision)
	require.Equal(t, "1.4.0", h.Revisions[1].ChartVersion)
	require.Equal(t, "3.4.1", h.Revisions[1].AppVersion)
	assert.Len(t, h.Revisions[0].Objects, 4, "first revision")
	assert.Nil(t, h.Revisions[0].Changes, "first revision")
	ch := h.Revisions[1].Changes
	require.NotNil(t, ch)
	require.Equal(t, 1, ch.From)
	require.Equal(t, 2, ch.To)
	values := map[string]string{}
	for _, v := range ch.Values {
		values[v.Path] = v.Change
	}
	assert.Len(t, values, 3, "values")
	assert.Equal(t, "changed", values["image.tag"])
	assert.Equal(t, "changed", values["db.password"])
	assert.Equal(t, "added", values["replicas"])
	objs := map[string]protocol.HelmObjectChange{}
	for _, o := range ch.Objects {
		objs[o.Kind+"/"+o.Name] = o
	}
	require.Len(t, objs, 4, "objects: %+v", ch.Objects)
	d := objs["Deployment/web"]
	assert.Equal(t, "changed", d.Change, "deployment")
	assert.Contains(t, d.Diff, "-      - image: web:3.3.0", "deployment")
	assert.Contains(t, d.Diff, "+      - image: web:3.4.1", "deployment")
	assert.NotContains(t, d.Diff, "annotations", "deployment")
	assert.Contains(t, d.Diff, "+  replicas: 3", "deployment")
	s := objs["Secret/web-creds"]
	assert.Equal(t, "changed", s.Change, "secret")
	assert.Equal(t, []string{"password"}, s.HiddenKeys, "secret")
	assert.Contains(t, s.Diff, "+    rotated:", "secret")
	m := objs["ConfigMap/web-flags"]
	assert.Equal(t, "changed", m.Change, "configmap")
	assert.Equal(t, []string{"FLAG_A"}, m.HiddenKeys, "configmap")
	assert.Contains(t, m.Diff, "+  FLAG_B: (hidden)", "configmap")
	assert.Equal(t, "removed", objs["CronJob/web-cleanup"].Change, "cronjob")
	if assert.NotNil(t, h.Overall, "overall") {
		assert.Equal(t, 1, h.Overall.From, "overall")
		assert.Equal(t, 2, h.Overall.To, "overall")
		assert.Len(t, h.Overall.Objects, 4, "overall")
	}
}

func TestHelmHistoryRefused(t *testing.T) {
	c := fake.NewSimpleClientset(releaseSecret(t, "shop", "web", 1, "1.2.0", "3.3.0", nil, manifestV1))
	p := &protocol.CommandPayload{Namespace: "shop", Name: "web"}
	_, err := helmHistory(context.Background(), c, p, helmExecutor(t, false))
	require.ErrorContains(t, err, "collect.helmHistory=true", "disabled")
	p.Name = "missing"
	_, err = helmHistory(context.Background(), c, p, helmExecutor(t, true))
	require.ErrorContains(t, err, "no Helm release", "missing release")
}

func TestHelmHistoryUndecodable(t *testing.T) {
	bad := releaseSecret(t, "shop", "web", 2, "", "", nil, "")
	bad.Data["release"] = []byte("not base64!")
	c := fake.NewSimpleClientset(releaseSecret(t, "shop", "web", 1, "1.2.0", "3.3.0", nil, manifestV1), bad)
	out, err := helmHistory(context.Background(), c, &protocol.CommandPayload{Namespace: "shop", Name: "web"}, helmExecutor(t, true))
	require.NoError(t, err)
	var h protocol.HelmHistory
	json.Unmarshal([]byte(out), &h)
	assert.Len(t, h.Revisions, 1)
	assert.Equal(t, []int{2}, h.Undecodable)
	assert.Nil(t, h.Overall)
}

func TestUnifiedDiff(t *testing.T) {
	a := "a\nb\nc\nd\ne\nf\ng\nh\ni\nj\n"
	b := "a\nB\nc\nd\ne\nf\ng\nh\ni\nJ\nk\n"
	got := unifiedDiff(a, b, "old", "new")
	want := "--- old\n+++ new\n@@ -1,5 +1,5 @@\n a\n-b\n+B\n c\n d\n e\n@@ -7,4 +7,5 @@\n g\n h\n i\n-j\n+J\n+k\n"
	assert.Equal(t, want, got)
	assert.Empty(t, unifiedDiff("x\n", "x\n", "a", "b"), "equal texts diff")
	assert.Equal(t, "--- a\n+++ b\n@@ -0,0 +1,1 @@\n+x\n", unifiedDiff("", "x\n", "a", "b"), "added")
}

func TestHelmRevisionFiles(t *testing.T) {
	c := fake.NewSimpleClientset(
		releaseSecret(t, "shop", "web", 1, "1.2.0", "3.3.0", map[string]any{"image": map[string]any{"tag": "3.3.0"}, "db": map[string]any{"password": "v1-pass"}}, manifestV1),
		releaseSecret(t, "shop", "web", 2, "1.4.0", "3.4.1", map[string]any{"image": map[string]any{"tag": "3.4.1"}, "hosts": []any{"a.example.com"}}, manifestV2),
	)
	e := helmExecutor(t, true)
	p := &protocol.CommandPayload{Namespace: "shop", Name: "web", Params: map[string]string{"revision": "2"}}
	out, err := helmHistory(context.Background(), c, p, e)
	require.NoError(t, err)
	for _, leak := range []string{"hunter2", "v1-pass", "3.3.0\"", "a.example.com", "leaked-in-annotation", "secret-ish-config"} {
		assert.NotContains(t, out, leak)
	}
	var f protocol.HelmRevisionFiles
	must(t, json.Unmarshal([]byte(out), &f))
	require.Equal(t, 2, f.Revision)
	require.Equal(t, 1, f.Previous)
	require.NotEmpty(t, f.Files)
	require.NotEmpty(t, f.PreviousFiles)
	files := map[string]protocol.HelmFile{}
	for _, x := range f.Files {
		files[x.Path] = x
	}
	assert.Equal(t, "hosts:\n- (hidden)\nimage:\n  tag: (hidden)\n", files["values-prod.yaml"].Content, "values-prod.yaml")
	d := files["manifest/deployment-web.yaml"]
	assert.Contains(t, d.Content, "image: web:3.4.1", "deployment file")
	assert.Len(t, d.Objects, 1, "deployment file")
	s := files["manifest/secret-web-creds.yaml"]
	assert.Contains(t, s.Content, "password: (hidden)", "secret file")
	assert.Contains(t, s.Content, "rotated:", "secret file")
	prev := map[string]protocol.HelmFile{}
	for _, x := range f.PreviousFiles {
		prev[x.Path] = x
	}
	// Helm's "# Source:" path names the file; its last-applied copy is gone.
	pd := prev["web/templates/deployment.yaml"]
	assert.Contains(t, pd.Content, "image: web:3.3.0", "previous deployment file")
	assert.NotContains(t, pd.Content, "last-applied", "previous deployment file")
	assert.Contains(t, prev, "manifest/cronjob-web-cleanup.yaml", "previous files")

	// The oldest kept revision has no previous one.
	p.Params["revision"] = "1"
	out, err = helmHistory(context.Background(), c, p, e)
	must(t, err)
	f = protocol.HelmRevisionFiles{}
	must(t, json.Unmarshal([]byte(out), &f))
	assert.Zero(t, f.Previous, "first revision")
	assert.Nil(t, f.PreviousFiles, "first revision")
	for _, bad := range []map[string]string{{"revision": "9"}, {"revision": "x"}, {"revision": "0"}, {"other": "1"}} {
		p.Params = bad
		_, err := helmHistory(context.Background(), c, p, e)
		assert.Error(t, err, "params %v", bad)
	}
}

func TestHelmHooksAsFiles(t *testing.T) {
	d := &decodedRevision{}
	d.rel.Hooks = append(d.rel.Hooks, struct {
		Path     string `json:"path"`
		Manifest string `json:"manifest"`
	}{"web/templates/migrate-job.yaml", "apiVersion: batch/v1\nkind: Job\nmetadata:\n  name: web-migrate\n"})
	e := helmExecutor(t, true)
	for _, h := range d.rel.Hooks {
		for _, o := range renderManifest(h.Manifest, e) {
			o.source = h.Path
			d.hooks = append(d.hooks, o)
		}
	}
	files := filesOf(d)
	require.Len(t, files, 2)
	assert.Equal(t, "values-prod.yaml", files[0].Path)
	assert.Equal(t, "{}\n", files[0].Content)
	assert.Equal(t, "web/templates/migrate-job.yaml", files[1].Path)
	assert.True(t, files[1].Hook)
}

func must(t *testing.T, err error) {
	t.Helper()
	require.NoError(t, err)
}

// releaseSecret encodes a release record as Helm stores it.
func releaseSecret(t *testing.T, ns, name string, rev int, chartVersion, appVersion string, values map[string]any, manifest string) *corev1.Secret {
	t.Helper()
	rec := map[string]any{
		"name": name, "namespace": ns, "version": rev,
		"info":   map[string]any{"status": "superseded", "description": "Upgrade complete", "last_deployed": "2026-12-0" + strconv.Itoa(rev) + "T10:00:00Z"},
		"chart":  map[string]any{"metadata": map[string]any{"name": "web", "version": chartVersion, "appVersion": appVersion}, "templates": []any{}},
		"config": values, "manifest": manifest,
	}
	js, err := json.Marshal(rec)
	require.NoError(t, err)
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write(js)
	zw.Close()
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "sh.helm.release.v1." + name + ".v" + strconv.Itoa(rev),
			Labels: map[string]string{"owner": "helm", "name": name, "version": strconv.Itoa(rev)}},
		Type: "helm.sh/release.v1",
		Data: map[string][]byte{"release": []byte(base64.StdEncoding.EncodeToString(gz.Bytes()))},
	}
}

func helmExecutor(t *testing.T, enabled bool) *Executor {
	t.Helper()
	r, err := redact.New(nil)
	require.NoError(t, err)
	return &Executor{Policy: Policy{EnableHelmHistory: enabled}, Redactor: r}
}
