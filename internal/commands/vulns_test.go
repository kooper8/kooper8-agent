package commands

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/oper8-live/oper8-protocol/protocol"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

const reportPage1 = `{"metadata":{"continue":"p2"},"items":[{"metadata":{"namespace":"shop","labels":{
  "trivy-operator.resource.kind":"ReplicaSet","trivy-operator.resource.name":"web-7d9f8c6b5","trivy-operator.container.name":"app"}},
 "report":{"updateTimestamp":"2026-12-01T10:00:00Z","scanner":{"name":"Trivy","version":"0.58.0"},"registry":{"server":"index.docker.io"},
  "artifact":{"repository":"library/nginx","tag":"1.25","digest":"sha256:aaaa"},"os":{"family":"debian","name":"12.5"},
  "summary":{"criticalCount":1,"highCount":1,"mediumCount":0,"lowCount":3,"unknownCount":0},
  "vulnerabilities":[
   {"vulnerabilityID":"CVE-2024-0001","resource":"libssl3","installedVersion":"3.0.11-1","fixedVersion":"3.0.13-1","severity":"CRITICAL","score":9.8,
    "title":"OpenSSL:   a   bad\nthing","primaryLink":"https://avd.aquasec.com/nvd/cve-2024-0001"},
   {"vulnerabilityID":"CVE-2024-0002","resource":"zlib","installedVersion":"1.2","severity":"high","primaryLink":"javascript:alert(1)"},
   {"vulnerabilityID":"CVE-2024-0003","resource":"bash","installedVersion":"5","severity":"LOW"}]}}]}`

const reportPage2 = `{"metadata":{},"items":[{"metadata":{"namespace":"db","labels":{"trivy-operator.resource.kind":"StatefulSet","trivy-operator.resource.name":"pg"}},
 "report":{"artifact":{"repository":"postgres","tag":"16","digest":"not-a-digest"},"summary":{},"vulnerabilities":[]}}]}`

func vulnServer(t *testing.T, status int) kubernetes.Interface {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != vulnReportsPath {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if status != 200 {
			w.WriteHeader(status)
			fmt.Fprintf(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","code":%d,"reason":"%s"}`, status, map[int]string{403: "Forbidden", 404: "NotFound"}[status])
			return
		}
		if r.URL.Query().Get("continue") == "p2" {
			_, _ = io.WriteString(w, reportPage2)
			return
		}
		_, _ = io.WriteString(w, reportPage1)
	}))
	t.Cleanup(srv.Close)
	cs, err := kubernetes.NewForConfig(&rest.Config{Host: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	return cs
}

func TestVulnReportsCommand(t *testing.T) {
	run := func(cs kubernetes.Interface, params map[string]string) (protocol.CommandResult, protocol.VulnReports) {
		v, priv := newVerifier(t)
		var asked []*protocol.Actor
		e := &Executor{Verifier: v, Policy: Policy{ImpersonateActors: true},
			Clients: func(a *protocol.Actor) (kubernetes.Interface, error) { asked = append(asked, a); return cs, nil },
			Log:     slog.New(slog.NewTextHandler(io.Discard, nil))}
		p := payload(protocol.ActionVulnReports, "", "cluster")
		p.Actor, p.Params = &protocol.Actor{User: "ana@example.com"}, params
		res := e.Handle(context.Background(), sign(t, priv, p))
		if len(asked) > 0 && asked[0] != nil {
			t.Fatalf("ran as %v, not the agent", asked[0])
		}
		var out protocol.VulnReports
		_ = json.Unmarshal([]byte(res.Output), &out)
		return res, out
	}
	res, out := run(vulnServer(t, 200), nil)
	if !res.OK || !out.Available || len(out.Reports) != 2 {
		t.Fatalf("reports: %+v %+v", res, out)
	}
	r := out.Reports[0]
	if r.Namespace != "shop" || r.OwnerKind != "ReplicaSet" || r.OwnerName != "web-7d9f8c6b5" || r.Container != "app" || r.Digest != "sha256:aaaa" ||
		r.Repository != "library/nginx" || r.Registry != "index.docker.io" || r.Counts.Critical != 1 || r.Counts.Low != 3 || r.OS != "debian 12.5" || r.ScannedAt.IsZero() {
		t.Fatalf("report: %+v", r)
	}
	if len(r.Vulnerabilities) != 3 {
		t.Fatalf("vulns: %+v", r.Vulnerabilities)
	}
	c := r.Vulnerabilities[0]
	if c.ID != "CVE-2024-0001" || c.Score != 9.8 || c.Fixed != "3.0.13-1" || c.Title != "OpenSSL: a bad thing" || c.Link == "" {
		t.Fatalf("critical: %+v", c)
	}
	if h := r.Vulnerabilities[1]; h.Severity != "HIGH" || h.Link != "" {
		t.Fatalf("high (severity normalized, a non-https link dropped): %+v", h)
	}
	if out.Reports[1].Digest != "" || out.Reports[1].Namespace != "db" {
		t.Fatalf("second page: %+v", out.Reports[1])
	}
	// minSeverity lists fewer; counts stay.
	res, out = run(vulnServer(t, 200), map[string]string{"minSeverity": "HIGH"})
	if len(out.Reports) == 0 {
		t.Fatalf("minSeverity run: %+v", res)
	}
	if len(out.Reports[0].Vulnerabilities) != 2 || out.Reports[0].Counts.Low != 3 {
		t.Fatalf("minSeverity: %+v", out.Reports[0])
	}
	if res, _ := run(vulnServer(t, 200), map[string]string{"minSeverity": "urgent"}); res.OK {
		t.Fatal("bad minSeverity accepted")
	}
	if res, _ := run(vulnServer(t, 200), map[string]string{"x": "y"}); res.OK {
		t.Fatal("unknown param accepted")
	}
	// Not installed, or not allowed: an answer saying so, not an error.
	for status, want := range map[int][2]string{404: {"install Trivy Operator", protocol.VulnNoScanner}, 403: {"collect.vulnerabilityReports=true", protocol.VulnForbidden}} {
		res, out := run(vulnServer(t, status), nil)
		if !res.OK || out.Available || !strings.Contains(out.Reason, want[0]) || out.Code != want[1] {
			t.Fatalf("%d: %+v %+v", status, res, out)
		}
	}
}

func TestVulnReportsBounds(t *testing.T) {
	vulns := make([]string, maxVulnsPerReport+5)
	for i := range vulns {
		vulns[i] = fmt.Sprintf(`{"vulnerabilityID":"CVE-2024-%05d","resource":"p","installedVersion":"1","severity":"LOW","title":%q}`, i, strings.Repeat("x", 500))
	}
	page := `{"metadata":{},"items":[{"metadata":{"namespace":"a"},"report":{"artifact":{"repository":"r"},"vulnerabilities":[` + strings.Join(vulns, ",") + `]}}]}`
	out, err := readVulnReports(func(string) ([]byte, error) { return []byte(page), nil }, "LOW")
	if err != nil || len(out.Reports[0].Vulnerabilities) != maxVulnsPerReport || out.Reports[0].Omitted != 5 || len(out.Reports[0].Vulnerabilities[0].Title) > maxVulnTextLen+3 {
		t.Fatalf("bounds: %d listed, %d omitted, %v", len(out.Reports[0].Vulnerabilities), out.Reports[0].Omitted, err)
	}
}
