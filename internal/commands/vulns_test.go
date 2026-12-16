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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
		if len(asked) > 0 {
			require.Nil(t, asked[0], "ran as %v, not the agent", asked[0])
		}
		var out protocol.VulnReports
		_ = json.Unmarshal([]byte(res.Output), &out)
		return res, out
	}
	res, out := run(vulnServer(t, 200), nil)
	require.True(t, res.OK, "reports: %+v", res)
	require.True(t, out.Available)
	require.Len(t, out.Reports, 2)
	r := out.Reports[0]
	assert.Equal(t, "shop", r.Namespace)
	assert.Equal(t, "ReplicaSet", r.OwnerKind)
	assert.Equal(t, "web-7d9f8c6b5", r.OwnerName)
	assert.Equal(t, "app", r.Container)
	assert.Equal(t, "sha256:aaaa", r.Digest)
	assert.Equal(t, "library/nginx", r.Repository)
	assert.Equal(t, "index.docker.io", r.Registry)
	assert.Equal(t, 1, r.Counts.Critical)
	assert.Equal(t, 3, r.Counts.Low)
	assert.Equal(t, "debian 12.5", r.OS)
	assert.False(t, r.ScannedAt.IsZero(), "scannedAt")
	require.Len(t, r.Vulnerabilities, 3)
	c := r.Vulnerabilities[0]
	assert.Equal(t, "CVE-2024-0001", c.ID, "critical")
	assert.InDelta(t, 9.8, c.Score, 0, "critical")
	assert.Equal(t, "3.0.13-1", c.Fixed, "critical")
	assert.Equal(t, "OpenSSL: a bad thing", c.Title, "critical")
	assert.NotEmpty(t, c.Link, "critical")
	h := r.Vulnerabilities[1]
	assert.Equal(t, "HIGH", h.Severity, "severity normalized")
	assert.Empty(t, h.Link, "a non-https link dropped")
	assert.Empty(t, out.Reports[1].Digest, "second page")
	assert.Equal(t, "db", out.Reports[1].Namespace, "second page")
	// minSeverity lists fewer; counts stay.
	res, out = run(vulnServer(t, 200), map[string]string{"minSeverity": "HIGH"})
	require.NotEmpty(t, out.Reports, "minSeverity run: %+v", res)
	require.Len(t, out.Reports[0].Vulnerabilities, 2, "minSeverity")
	require.Equal(t, 3, out.Reports[0].Counts.Low, "minSeverity")
	res, _ = run(vulnServer(t, 200), map[string]string{"minSeverity": "urgent"})
	require.False(t, res.OK, "bad minSeverity accepted")
	res, _ = run(vulnServer(t, 200), map[string]string{"x": "y"})
	require.False(t, res.OK, "unknown param accepted")
	// Not installed, or not allowed: an answer saying so, not an error.
	for status, want := range map[int][2]string{404: {"install Trivy Operator", protocol.VulnNoScanner}, 403: {"collect.vulnerabilityReports=true", protocol.VulnForbidden}} {
		res, out := run(vulnServer(t, status), nil)
		require.True(t, res.OK, "%d: %+v", status, res)
		require.False(t, out.Available, status)
		require.Contains(t, out.Reason, want[0], status)
		require.Equal(t, want[1], out.Code, status)
	}
}

func TestVulnReportsBounds(t *testing.T) {
	vulns := make([]string, maxVulnsPerReport+5)
	for i := range vulns {
		vulns[i] = fmt.Sprintf(`{"vulnerabilityID":"CVE-2024-%05d","resource":"p","installedVersion":"1","severity":"LOW","title":%q}`, i, strings.Repeat("x", 500))
	}
	page := `{"metadata":{},"items":[{"metadata":{"namespace":"a"},"report":{"artifact":{"repository":"r"},"vulnerabilities":[` + strings.Join(vulns, ",") + `]}}]}`
	out, err := readVulnReports(func(string) ([]byte, error) { return []byte(page), nil }, "LOW")
	require.NoError(t, err)
	require.NotEmpty(t, out.Reports)
	require.Len(t, out.Reports[0].Vulnerabilities, maxVulnsPerReport)
	require.Equal(t, 5, out.Reports[0].Omitted)
	require.LessOrEqual(t, len(out.Reports[0].Vulnerabilities[0].Title), maxVulnTextLen+3)
}

func vulnServer(t *testing.T, status int) kubernetes.Interface {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != vulnReportsPath {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if status != http.StatusOK {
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
	require.NoError(t, err)
	return cs
}
