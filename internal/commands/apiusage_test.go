package commands

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	fakediscovery "k8s.io/client-go/discovery/fake"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/oper8-live/oper8-protocol/protocol"
)

func TestParseDeprecated(t *testing.T) {
	got := parseDeprecated([]byte(`# HELP apiserver_requested_deprecated_apis [STABLE] Gauge of deprecated APIs that have been requested
# TYPE apiserver_requested_deprecated_apis gauge
apiserver_requested_deprecated_apis{group="flowcontrol.apiserver.k8s.io",removed_release="1.32",resource="flowschemas",subresource="",version="v1beta3"} 1
apiserver_requested_deprecated_apis{group="",removed_release="",resource="componentstatuses",subresource="",version="v1"} 1
apiserver_requested_deprecated_apis{group="batch",removed_release="1.25",resource="cronjobs",subresource="status",version="v1beta1"} 0
apiserver_requested_deprecated_apis{group="flowcontrol.apiserver.k8s.io",removed_release="1.32",resource="flowschemas",subresource="",version="v1beta3"} 1
apiserver_request_total{code="200"} 5
`))
	if len(got) != 2 || got[0] != (protocol.DeprecatedAPI{Group: "flowcontrol.apiserver.k8s.io", Version: "v1beta3", Resource: "flowschemas", RemovedRelease: "1.32"}) ||
		got[1].Resource != "componentstatuses" || got[1].RemovedRelease != "" {
		t.Fatalf("parsed: %+v", got)
	}
}

func TestAPIUsageCommand(t *testing.T) {
	v, priv := newVerifier(t)
	cs := fake.NewClientset()
	cs.Discovery().(*fakediscovery.FakeDiscovery).Resources = []*metav1.APIResourceList{
		{GroupVersion: "v1"}, {GroupVersion: "apps/v1"}, {GroupVersion: "flowcontrol.apiserver.k8s.io/v1"},
	}
	var asked []*protocol.Actor
	e := &Executor{Verifier: v, Policy: Policy{ImpersonateActors: true, WriteNamespaces: []string{"shop"}},
		Clients: func(a *protocol.Actor) (kubernetes.Interface, error) { asked = append(asked, a); return cs, nil },
		Log:     slog.New(slog.NewTextHandler(io.Discard, nil))}
	p := payload(protocol.ActionAPIUsage, "", "cluster")
	p.Actor = &protocol.Actor{User: "ana@example.com"}
	res := e.Handle(context.Background(), sign(t, priv, p))
	if !res.OK {
		t.Fatalf("api_usage: %+v", res)
	}
	var u protocol.APIUsage
	if err := json.Unmarshal([]byte(res.Output), &u); err != nil || len(u.Served) != 3 || u.Served[0] != "apps/v1" || u.MetricsError == "" {
		t.Fatalf("usage: %+v %v", u, err)
	}
	// Its own identity, even under impersonation; writes off do not matter.
	if len(asked) != 1 || asked[0] != nil {
		t.Fatalf("ran as %v", asked)
	}
	p = payload(protocol.ActionAPIUsage, "", "cluster")
	p.Actor, p.Params = &protocol.Actor{User: "ana@example.com"}, map[string]string{"x": "y"}
	if res := e.Handle(context.Background(), sign(t, priv, p)); res.OK {
		t.Fatal("params accepted")
	}
}
