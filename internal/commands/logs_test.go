package commands

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/oper8-live/oper8-protocol/protocol"
	"github.com/oper8-live/oper8-protocol/redact"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

var logReader = protocol.Actor{User: "alice@corp.com", Groups: []string{"oncall"}}

func TestLogsTierIsSeparateFromWrite(t *testing.T) {
	e, priv, _, _ := newExecutor(t, Policy{EnableWrite: true}, logPod())
	e.Redactor, _ = redact.New(nil)
	res := e.Handle(context.Background(), sign(t, priv, payload("read_logs", "default", "web-1")))
	require.False(t, res.OK, "logs with only write enabled")
	require.Contains(t, res.Error, "ENABLE_LOGS=false", "logs with only write enabled")
	e, priv, _, _ = newExecutor(t, Policy{EnableLogs: true}, logPod())
	e.Redactor, _ = redact.New(nil)
	res = e.Handle(context.Background(), sign(t, priv, payload("delete_pod", "default", "web-1")))
	require.False(t, res.OK, "write with only logs enabled")
	require.Contains(t, res.Error, "ENABLE_WRITE=false", "write with only logs enabled")
	require.Equal(t, []string{"read-meta", "read-logs"}, (Policy{EnableLogs: true}).Tiers())
	require.Equal(t, []string{"read-meta", "read-logs", "write"}, (Policy{EnableLogs: true, EnableWrite: true}).Tiers())
}

func TestLogNamespaces(t *testing.T) {
	e, priv, _, _ := newExecutor(t, Policy{EnableLogs: true, LogNamespaces: []string{"staging"}, WriteNamespaces: []string{"kube-system"}}, logPod())
	e.Redactor, _ = redact.New(nil)
	res := e.Handle(context.Background(), sign(t, priv, payload("read_logs", "kube-system", "coredns-1")))
	require.False(t, res.OK)
	require.Contains(t, res.Error, "LOG_NAMESPACES")
}

func TestReadLogs(t *testing.T) {
	e, priv, _, actors := newExecutor(t, Policy{EnableLogs: true, ImpersonateActors: true}, logPod())
	var agentLog bytes.Buffer
	e.Log = slog.New(slog.NewTextHandler(&agentLog, nil))

	p := payload("read_logs", "default", "web-1")
	p.Actor = &logReader
	res := e.Handle(context.Background(), sign(t, priv, p))
	require.False(t, res.OK, "ran without a redactor")
	require.Contains(t, res.Error, "no redactor", "ran without a redactor")

	e.Redactor, _ = redact.New(nil)
	p.Nonce, p.Params = "logs-nonce-00000002", map[string]string{"tailLines": "50", "previous": "false"}
	res = e.Handle(context.Background(), sign(t, priv, p))
	require.True(t, res.OK, "read_logs failed: %+v", res)
	var out LogResult
	require.NoError(t, json.Unmarshal([]byte(res.Output), &out))
	// The fake API server answers "fake logs"; the default container comes
	// from the pod's annotation.
	require.Equal(t, "api", out.Container)
	require.Equal(t, []string{"fake logs"}, out.Lines)
	require.NotEmpty(t, *actors)
	require.Equal(t, logReader.User, (*actors)[len(*actors)-1].User, "logs were not read as the requesting user")
	require.NotContains(t, agentLog.String(), "fake logs", "the agent's own log carries log content")
	require.Contains(t, agentLog.String(), "bytes=")

	for i, bad := range []map[string]string{
		{"tailLines": "0"}, {"tailLines": "5001"}, {"sinceSeconds": "-1"}, {"previous": "maybe"},
		{"container": "../etc"}, {"follow": "true"},
	} {
		p.Nonce, p.Params = fmt.Sprintf("logs-nonce-bad-%05d", i), bad
		res := e.Handle(context.Background(), sign(t, priv, p))
		assert.False(t, res.OK, "accepted params %v", bad)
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
	require.NotContains(t, joined, "PLANTED", "redaction")
	require.Equal(t, 2, res.Redacted, "redaction")
	require.Contains(t, joined, "starting", "lines lost")
	require.NotEmpty(t, res.Lines)
	require.Equal(t, "2026-12-03T10:00:04Z done", res.Lines[len(res.Lines)-1], "lines lost")
	require.True(t, res.Truncated, "long line not cut")
	require.Contains(t, joined, "…[line cut]", "long line not cut")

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
	require.True(t, res.Truncated, "cap")
	require.LessOrEqual(t, size, MaxOutputBytes, "cap")
	require.NotEmpty(t, res.Lines)
	require.True(t, strings.HasPrefix(res.Lines[len(res.Lines)-1], "line 019999"), "cap: last %q", res.Lines[len(res.Lines)-1])

	// An answer over the fetch limit drops the partial last line.
	over := strings.Repeat("z", 100) + "\n"
	over = strings.Repeat(over, fetchLimitBytes/len(over)+2)
	res = processLogs([]byte(over), r.Text)
	require.True(t, res.Truncated, "fetch limit")
	require.NotEmpty(t, res.Lines)
	require.Equal(t, strings.Repeat("z", 100), res.Lines[len(res.Lines)-1], "fetch limit")
	got := processLogs(nil, r.Text)
	require.NotNil(t, got.Lines, "empty logs")
	require.Empty(t, got.Lines, "empty logs")
}

func logPod() *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "web-1", Namespace: "default",
			Annotations: map[string]string{"kubectl.kubernetes.io/default-container": "api"}},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "proxy"}, {Name: "api"}}},
	}
}
