package commands

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/oper8-live/oper8-protocol/protocol"
	"github.com/oper8-live/oper8-protocol/redact"
)

func logPod() *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "web-1", Namespace: "default",
			Annotations: map[string]string{"kubectl.kubernetes.io/default-container": "api"}},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "proxy"}, {Name: "api"}}},
	}
}

var logReader = protocol.Actor{User: "alice@corp.com", Groups: []string{"oncall"}}

func TestLogsTierIsSeparateFromWrite(t *testing.T) {
	e, priv, _, _ := newExecutor(t, Policy{EnableWrite: true}, logPod())
	e.Redactor, _ = redact.New(nil)
	res := e.Handle(context.Background(), sign(t, priv, payload("read_logs", "default", "web-1")))
	if res.OK || !strings.Contains(res.Error, "ENABLE_LOGS=false") {
		t.Fatalf("logs with only write enabled: %+v", res)
	}
	e, priv, _, _ = newExecutor(t, Policy{EnableLogs: true}, logPod())
	e.Redactor, _ = redact.New(nil)
	res = e.Handle(context.Background(), sign(t, priv, payload("delete_pod", "default", "web-1")))
	if res.OK || !strings.Contains(res.Error, "ENABLE_WRITE=false") {
		t.Fatalf("write with only logs enabled: %+v", res)
	}
	if got := (Policy{EnableLogs: true}).Tiers(); fmt.Sprint(got) != "[read-meta read-logs]" {
		t.Fatalf("tiers %v", got)
	}
	if got := (Policy{EnableLogs: true, EnableWrite: true}).Tiers(); fmt.Sprint(got) != "[read-meta read-logs write]" {
		t.Fatalf("tiers %v", got)
	}
}

func TestLogNamespaces(t *testing.T) {
	e, priv, _, _ := newExecutor(t, Policy{EnableLogs: true, LogNamespaces: []string{"staging"}, WriteNamespaces: []string{"kube-system"}}, logPod())
	e.Redactor, _ = redact.New(nil)
	res := e.Handle(context.Background(), sign(t, priv, payload("read_logs", "kube-system", "coredns-1")))
	if res.OK || !strings.Contains(res.Error, "LOG_NAMESPACES") {
		t.Fatalf("got %+v", res)
	}
}

func TestReadLogs(t *testing.T) {
	e, priv, _, actors := newExecutor(t, Policy{EnableLogs: true, ImpersonateActors: true}, logPod())
	var agentLog bytes.Buffer
	e.Log = slog.New(slog.NewTextHandler(&agentLog, nil))

	p := payload("read_logs", "default", "web-1")
	p.Actor = &logReader
	if res := e.Handle(context.Background(), sign(t, priv, p)); res.OK || !strings.Contains(res.Error, "no redactor") {
		t.Fatalf("ran without a redactor: %+v", res)
	}

	e.Redactor, _ = redact.New(nil)
	p.Nonce, p.Params = "logs-nonce-00000002", map[string]string{"tailLines": "50", "previous": "false"}
	res := e.Handle(context.Background(), sign(t, priv, p))
	if !res.OK {
		t.Fatalf("read_logs failed: %+v", res)
	}
	var out LogResult
	if err := json.Unmarshal([]byte(res.Output), &out); err != nil {
		t.Fatal(err)
	}
	// The fake API server answers "fake logs"; the default container comes
	// from the pod's annotation.
	if out.Container != "api" || len(out.Lines) != 1 || out.Lines[0] != "fake logs" {
		t.Fatalf("output %+v", out)
	}
	if (*actors)[len(*actors)-1].User != logReader.User {
		t.Fatal("logs were not read as the requesting user")
	}
	if strings.Contains(agentLog.String(), "fake logs") || !strings.Contains(agentLog.String(), "bytes=") {
		t.Fatalf("the agent's own log carries log content: %s", agentLog.String())
	}

	for i, bad := range []map[string]string{
		{"tailLines": "0"}, {"tailLines": "5001"}, {"sinceSeconds": "-1"}, {"previous": "maybe"},
		{"container": "../etc"}, {"follow": "true"},
	} {
		p.Nonce, p.Params = fmt.Sprintf("logs-nonce-bad-%05d", i), bad
		if res := e.Handle(context.Background(), sign(t, priv, p)); res.OK {
			t.Errorf("accepted params %v", bad)
		}
	}
}

func TestProcessLogs(t *testing.T) {
	r, _ := redact.New(nil)
	raw := "2026-12-03T10:00:00Z starting\n" +
		"2026-12-03T10:00:01Z connecting with password=PLANTED-1\n" +
		"2026-12-03T10:00:02Z -----BEGIN PRIVATE KEY-----\n" +
		"2026-12-03T10:00:02Z PLANTED-2\n" +
		"2026-12-03T10:00:02Z -----END PRIVATE KEY-----\n" +
		"2026-12-03T10:00:03Z " + strings.Repeat("x", MaxLineBytes+10) + "\n" +
		"2026-12-03T10:00:04Z done\n"
	res := processLogs([]byte(raw), r.Text)
	joined := strings.Join(res.Lines, "\n")
	if strings.Contains(joined, "PLANTED") || res.Redacted != 2 {
		t.Fatalf("redaction: %d %q", res.Redacted, joined)
	}
	if !strings.Contains(joined, "starting") || res.Lines[len(res.Lines)-1] != "2026-12-03T10:00:04Z done" {
		t.Fatalf("lines lost: %q", joined)
	}
	if !res.Truncated || !strings.Contains(joined, "…[line cut]") {
		t.Fatal("long line not cut")
	}

	// More than fits: the newest lines are kept, under the cap.
	var big strings.Builder
	for i := range 20000 {
		fmt.Fprintf(&big, "line %06d %s\n", i, strings.Repeat("y", 40))
	}
	res = processLogs([]byte(big.String()), r.Text)
	size := 0
	for _, l := range res.Lines {
		size += len(l) + 1
	}
	if !res.Truncated || size > MaxOutputBytes || !strings.HasPrefix(res.Lines[len(res.Lines)-1], "line 019999") {
		t.Fatalf("cap: %d bytes, truncated=%v, last %q", size, res.Truncated, res.Lines[len(res.Lines)-1])
	}

	// An answer over the fetch limit drops the partial last line.
	over := strings.Repeat("z", 100) + "\n"
	over = strings.Repeat(over, fetchLimitBytes/len(over)+2)
	res = processLogs([]byte(over), r.Text)
	if !res.Truncated || res.Lines[len(res.Lines)-1] != strings.Repeat("z", 100) {
		t.Fatalf("fetch limit: last line %q", res.Lines[len(res.Lines)-1])
	}
	if got := processLogs(nil, r.Text); got.Lines == nil || len(got.Lines) != 0 {
		t.Fatalf("empty logs: %+v", got)
	}
}
