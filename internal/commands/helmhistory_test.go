package commands

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/oper8-live/oper8-protocol/protocol"
	"github.com/oper8-live/oper8-protocol/redact"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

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
	if err != nil {
		t.Fatal(err)
	}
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

func helmExecutor(t *testing.T, enabled bool) *Executor {
	t.Helper()
	r, err := redact.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &Executor{Policy: Policy{EnableHelmHistory: enabled}, Redactor: r}
}

func TestHelmHistory(t *testing.T) {
	c := fake.NewSimpleClientset(
		releaseSecret(t, "shop", "web", 1, "1.2.0", "3.3.0", map[string]any{"image": map[string]any{"tag": "3.3.0"}, "db": map[string]any{"password": "v1-pass"}}, manifestV1),
		releaseSecret(t, "shop", "web", 2, "1.4.0", "3.4.1", map[string]any{"image": map[string]any{"tag": "3.4.1"}, "db": map[string]any{"password": "v2-pass"}, "replicas": 3}, manifestV2),
		releaseSecret(t, "shop", "other", 1, "9.9.9", "9", nil, ""),
	)
	out, err := helmHistory(context.Background(), c, &protocol.CommandPayload{Namespace: "shop", Name: "web"}, helmExecutor(t, true))
	if err != nil {
		t.Fatal(err)
	}
	// Nothing secret leaves: Secret and ConfigMap values, values, the
	// last-applied annotation.
	for _, leak := range []string{"hunter2", "v1-pass", "v2-pass", "leaked-in-annotation", "secret-ish-config", `"on"`, `"off"`} {
		if strings.Contains(out, leak) {
			t.Errorf("output contains %q:\n%s", leak, out)
		}
	}
	var h protocol.HelmHistory
	if err := json.Unmarshal([]byte(out), &h); err != nil {
		t.Fatal(err)
	}
	if len(h.Revisions) != 2 || h.Revisions[0].Revision != 1 || h.Revisions[1].ChartVersion != "1.4.0" || h.Revisions[1].AppVersion != "3.4.1" {
		t.Fatalf("revisions: %+v", h.Revisions)
	}
	if len(h.Revisions[0].Objects) != 4 || h.Revisions[0].Changes != nil {
		t.Errorf("first revision: %+v", h.Revisions[0])
	}
	ch := h.Revisions[1].Changes
	if ch == nil || ch.From != 1 || ch.To != 2 {
		t.Fatalf("changes: %+v", ch)
	}
	values := map[string]string{}
	for _, v := range ch.Values {
		values[v.Path] = v.Change
	}
	if len(values) != 3 || values["image.tag"] != "changed" || values["db.password"] != "changed" || values["replicas"] != "added" {
		t.Errorf("values: %+v", ch.Values)
	}
	objs := map[string]protocol.HelmObjectChange{}
	for _, o := range ch.Objects {
		objs[o.Kind+"/"+o.Name] = o
	}
	if len(objs) != 4 {
		t.Fatalf("objects: %+v", ch.Objects)
	}
	if d := objs["Deployment/web"]; d.Change != "changed" || !strings.Contains(d.Diff, "-      - image: web:3.3.0") ||
		!strings.Contains(d.Diff, "+      - image: web:3.4.1") || strings.Contains(d.Diff, "annotations") || !strings.Contains(d.Diff, "+  replicas: 3") {
		t.Errorf("deployment: %+v", d)
	}
	if s := objs["Secret/web-creds"]; s.Change != "changed" || len(s.HiddenKeys) != 1 || s.HiddenKeys[0] != "password" || !strings.Contains(s.Diff, "+    rotated:") {
		t.Errorf("secret: %+v", s)
	}
	if m := objs["ConfigMap/web-flags"]; m.Change != "changed" || len(m.HiddenKeys) != 1 || m.HiddenKeys[0] != "FLAG_A" ||
		!strings.Contains(m.Diff, "+  FLAG_B: (hidden)") {
		t.Errorf("configmap: %+v", m)
	}
	if j := objs["CronJob/web-cleanup"]; j.Change != "removed" {
		t.Errorf("cronjob: %+v", j)
	}
	if h.Overall == nil || h.Overall.From != 1 || h.Overall.To != 2 || len(h.Overall.Objects) != 4 {
		t.Errorf("overall: %+v", h.Overall)
	}
}

func TestHelmHistoryRefused(t *testing.T) {
	c := fake.NewSimpleClientset(releaseSecret(t, "shop", "web", 1, "1.2.0", "3.3.0", nil, manifestV1))
	p := &protocol.CommandPayload{Namespace: "shop", Name: "web"}
	if _, err := helmHistory(context.Background(), c, p, helmExecutor(t, false)); err == nil || !strings.Contains(err.Error(), "collect.helmHistory=true") {
		t.Errorf("disabled: %v", err)
	}
	p.Name = "missing"
	if _, err := helmHistory(context.Background(), c, p, helmExecutor(t, true)); err == nil || !strings.Contains(err.Error(), "no Helm release") {
		t.Errorf("missing release: %v", err)
	}
}

func TestHelmHistoryUndecodable(t *testing.T) {
	bad := releaseSecret(t, "shop", "web", 2, "", "", nil, "")
	bad.Data["release"] = []byte("not base64!")
	c := fake.NewSimpleClientset(releaseSecret(t, "shop", "web", 1, "1.2.0", "3.3.0", nil, manifestV1), bad)
	out, err := helmHistory(context.Background(), c, &protocol.CommandPayload{Namespace: "shop", Name: "web"}, helmExecutor(t, true))
	if err != nil {
		t.Fatal(err)
	}
	var h protocol.HelmHistory
	json.Unmarshal([]byte(out), &h)
	if len(h.Revisions) != 1 || len(h.Undecodable) != 1 || h.Undecodable[0] != 2 || h.Overall != nil {
		t.Errorf("history: %+v", h)
	}
}

func TestUnifiedDiff(t *testing.T) {
	a := "a\nb\nc\nd\ne\nf\ng\nh\ni\nj\n"
	b := "a\nB\nc\nd\ne\nf\ng\nh\ni\nJ\nk\n"
	got := unifiedDiff(a, b, "old", "new")
	want := "--- old\n+++ new\n@@ -1,5 +1,5 @@\n a\n-b\n+B\n c\n d\n e\n@@ -7,4 +7,5 @@\n g\n h\n i\n-j\n+J\n+k\n"
	if got != want {
		t.Errorf("diff:\n%s\nwant:\n%s", got, want)
	}
	if unifiedDiff("x\n", "x\n", "a", "b") != "" {
		t.Error("equal texts diff")
	}
	if got := unifiedDiff("", "x\n", "a", "b"); got != "--- a\n+++ b\n@@ -0,0 +1,1 @@\n+x\n" {
		t.Errorf("added: %q", got)
	}
}

func TestHelmRevisionFiles(t *testing.T) {
	c := fake.NewSimpleClientset(
		releaseSecret(t, "shop", "web", 1, "1.2.0", "3.3.0", map[string]any{"image": map[string]any{"tag": "3.3.0"}, "db": map[string]any{"password": "v1-pass"}}, manifestV1),
		releaseSecret(t, "shop", "web", 2, "1.4.0", "3.4.1", map[string]any{"image": map[string]any{"tag": "3.4.1"}, "hosts": []any{"a.example.com"}}, manifestV2),
	)
	e := helmExecutor(t, true)
	p := &protocol.CommandPayload{Namespace: "shop", Name: "web", Params: map[string]string{"revision": "2"}}
	out, err := helmHistory(context.Background(), c, p, e)
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"hunter2", "v1-pass", "3.3.0\"", "a.example.com", "leaked-in-annotation", "secret-ish-config"} {
		if strings.Contains(out, leak) {
			t.Errorf("output contains %q", leak)
		}
	}
	var f protocol.HelmRevisionFiles
	must(t, json.Unmarshal([]byte(out), &f))
	if f.Revision != 2 || f.Previous != 1 || len(f.Files) == 0 || len(f.PreviousFiles) == 0 {
		t.Fatalf("files: %+v", f)
	}
	files := map[string]protocol.HelmFile{}
	for _, x := range f.Files {
		files[x.Path] = x
	}
	if v := files["values-prod.yaml"].Content; v != "hosts:\n- (hidden)\nimage:\n  tag: (hidden)\n" {
		t.Errorf("values-prod.yaml = %q", v)
	}
	if d := files["manifest/deployment-web.yaml"]; !strings.Contains(d.Content, "image: web:3.4.1") || len(d.Objects) != 1 {
		t.Errorf("deployment file: %+v", d)
	}
	if s := files["manifest/secret-web-creds.yaml"]; !strings.Contains(s.Content, "password: (hidden)") || !strings.Contains(s.Content, "rotated:") {
		t.Errorf("secret file: %+v", s)
	}
	prev := map[string]protocol.HelmFile{}
	for _, x := range f.PreviousFiles {
		prev[x.Path] = x
	}
	// Helm's "# Source:" path names the file; its last-applied copy is gone.
	if d := prev["web/templates/deployment.yaml"]; !strings.Contains(d.Content, "image: web:3.3.0") || strings.Contains(d.Content, "last-applied") {
		t.Errorf("previous deployment file: %+v", d)
	}
	if _, ok := prev["manifest/cronjob-web-cleanup.yaml"]; !ok {
		t.Errorf("previous files: %v", prev)
	}

	// The oldest kept revision has no previous one.
	p.Params["revision"] = "1"
	out, err = helmHistory(context.Background(), c, p, e)
	must(t, err)
	f = protocol.HelmRevisionFiles{}
	must(t, json.Unmarshal([]byte(out), &f))
	if f.Previous != 0 || f.PreviousFiles != nil {
		t.Errorf("first revision: %+v", f)
	}
	for _, bad := range []map[string]string{{"revision": "9"}, {"revision": "x"}, {"revision": "0"}, {"other": "1"}} {
		p.Params = bad
		if _, err := helmHistory(context.Background(), c, p, e); err == nil {
			t.Errorf("params %v: no error", bad)
		}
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
	if len(files) != 2 || files[0].Path != "values-prod.yaml" || files[0].Content != "{}\n" || files[1].Path != "web/templates/migrate-job.yaml" || !files[1].Hook {
		t.Errorf("files: %+v", files)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
