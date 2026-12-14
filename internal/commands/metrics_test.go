package commands

import (
	"context"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/oper8-live/oper8-agent/internal/metrics"
)

// Each command lands in exactly one result, labelled by a known action.
func TestCommandMetrics(t *testing.T) {
	count := func(action, result string) float64 {
		return testutil.ToFloat64(metrics.Commands.WithLabelValues(action, result))
	}
	two := int32(2)
	dep := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "default"}, Spec: appsv1.DeploymentSpec{Replicas: &two}}
	e, priv, _, _ := newExecutor(t, Policy{EnableWrite: true, WriteNamespaces: []string{"default"}, MaxReplicas: 10}, dep)
	before := map[string]float64{
		"executed": count("scale_deployment", metrics.Executed),
		"denied":   count("delete_pod", metrics.Denied),
		"rejected": count("unknown", metrics.Rejected), // never trusted: no action label
		"failed":   count("restart_deployment", metrics.Failed),
		"unknown":  count("unknown", metrics.Denied),
	}

	p := payload("scale_deployment", "default", "web")
	p.Params = map[string]string{"replicas": "3"}
	sc := sign(t, priv, p)
	e.Handle(context.Background(), sc)
	e.Handle(context.Background(), sc) // replay
	p = payload("delete_pod", "kube-system", "coredns")
	p.Nonce = "metrics-nonce-000002"
	e.Handle(context.Background(), sign(t, priv, p))
	p = payload("restart_deployment", "default", "missing")
	p.Nonce = "metrics-nonce-000003"
	e.Handle(context.Background(), sign(t, priv, p))
	p = payload("exec_shell", "default", "web")
	p.Nonce = "metrics-nonce-000004"
	e.Handle(context.Background(), sign(t, priv, p))

	for name, got := range map[string]float64{
		"executed": count("scale_deployment", metrics.Executed),
		"denied":   count("delete_pod", metrics.Denied),
		"rejected": count("unknown", metrics.Rejected), // never trusted: no action label
		"failed":   count("restart_deployment", metrics.Failed),
		"unknown":  count("unknown", metrics.Denied),
	} {
		if got-before[name] != 1 {
			t.Errorf("%s: counted %v, want 1", name, got-before[name])
		}
	}
}
