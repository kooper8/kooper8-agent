package collector

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestEveryProfileHasAFixture(t *testing.T) {
	fx := fixtures()
	for _, p := range catalog() {
		if _, ok := fx[p.Kind]; !ok {
			t.Errorf("profile %s has no fixture: add one to fixtures_test.go before collecting it", p.Kind)
		}
	}
}

// The point of the collector's two layers: a secret planted anywhere in an
// object must appear neither in what the agent caches nor in what it sends.
func TestProfilesStripPlantedSecrets(t *testing.T) {
	fx := fixtures()
	for _, p := range catalog() {
		t.Run(p.Kind, func(t *testing.T) {
			full := fx[p.Kind]
			if !strings.Contains(mustJSON(t, full), planted) {
				t.Fatal("fixture has no planted secret, so this test proves nothing")
			}
			pruned := p.prune(full)
			if s := mustJSON(t, pruned); strings.Contains(s, planted) {
				t.Errorf("secret survives pruning, so the agent caches it: %s", s)
			}
			sum, ok := p.summarize(full)
			if !ok {
				t.Fatal("summarize refused the fixture")
			}
			if s := mustJSON(t, sum); strings.Contains(s, planted) {
				t.Errorf("secret in the wire object: %s", s)
			}
		})
	}
}

// Pruning must keep every field a summary reads: summarizing the pruned
// object must give exactly what summarizing the full object gives.
func TestPruneKeepsSummary(t *testing.T) {
	fx := fixtures()
	for _, p := range catalog() {
		t.Run(p.Kind, func(t *testing.T) {
			want, _ := p.summarize(fx[p.Kind])
			got, ok := p.summarize(p.prune(fx[p.Kind]))
			if !ok {
				t.Fatal("summarize refused the pruned object")
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("pruning changed the summary\n full:   %s\n pruned: %s", mustJSON(t, want), mustJSON(t, got))
			}
		})
	}
}

// client-go requires transforms to be idempotent, and the prune functions
// must not mutate their input, which client-go may still hold.
func TestPruneIsIdempotentAndPure(t *testing.T) {
	fx := fixtures()
	for _, p := range catalog() {
		t.Run(p.Kind, func(t *testing.T) {
			full := fx[p.Kind]
			before := mustJSON(t, full)
			once := p.prune(full)
			if mustJSON(t, full) != before {
				t.Error("prune mutated its input")
			}
			if a, b := mustJSON(t, once), mustJSON(t, p.prune(once)); a != b {
				t.Errorf("prune is not idempotent\n once:  %s\n twice: %s", a, b)
			}
		})
	}
}

// The summaries carry what the console shows; spot-check that the fixtures
// produce meaningful values, so the tests above are not passing on empties.
func TestSummariesCarryTheirFields(t *testing.T) {
	fx := fixtures()
	sum := func(kind string) string {
		for _, p := range catalog() {
			if p.Kind == kind {
				s, _ := p.summarize(fx[kind])
				return mustJSON(t, s)
			}
		}
		t.Fatalf("no profile %s", kind)
		return ""
	}
	for kind, wants := range map[string][]string{
		"Pod":                     {`"state":"waiting"`, `"reason":"CrashLoopBackOff"`, `"lastExitCode":1`, `"nodeName":"node-1"`},
		"Deployment":              {`"selector":"app=api,tier in (backend,web)"`, `"paused":true`, `"deployment.kubernetes.io/revision":"7"`, `"lastWriter":{"manager":"kubectl-edit","operation":"Update","time":"2026-12-01T10:05:00Z"}`},
		"Service":                 {`"80:http/TCP (node 30080)"`, `"9090/TCP"`, `"selector":"app=api"`, `"external":["203.0.113.7","lb.example.com"]`},
		"Ingress":                 {`"backend":"api:http"`, `"backend":"Bucket/assets"`, `"tlsHosts":["api.example.com"]`, `"defaultBackend":"default:80"`},
		"HorizontalPodAutoscaler": {`"target":"Deployment/api"`, `"cpu 80%"`, `"Pods/rps 100"`, `"limited":"TooManyReplicas"`},
		"PodDisruptionBudget":     {`"minAvailable":"50%"`, `"expectedPods":3`},
		"Job":                     {`"failureReasons":["BackoffLimitExceeded"]`, `"suspended":true`},
		"CronJob":                 {`"schedule":"0 3 * * *"`, `"active":["nightly-1"]`, `"timeZone":"Europe/London"`},
		"PersistentVolume":        {`"claim":"prod/data-db-0"`, `"reclaimPolicy":"Retain"`},
		"PersistentVolumeClaim":   {`"requestBytes":10737418240`, `"storageClass":"fast"`},
		"StorageClass":            {`"default":true`, `"bindingMode":"WaitForFirstConsumer"`},
		"NetworkPolicy":           {`"ingressRules":1`, `"egressRules":2`, `"policyTypes":["Ingress","Egress"]`},
		"Secret":                  {`"name":"db-creds"`, `"ownerKind":"ReplicaSet"`, `"type":"Opaque"`, `"keys":["password","url","username"]`},
		"ConfigMap":               {`"keys":["LOG_LEVEL","app.yaml"]`, `"binaryKeys":["cert.der"]`, `"immutable":true`},
	} {
		s := sum(kind)
		for _, w := range wants {
			if !strings.Contains(s, w) {
				t.Errorf("%s summary lacks %s: %s", kind, w, s)
			}
		}
	}
}

func TestDeletionTimestampIsReported(t *testing.T) {
	p := fullPod()
	now := metav1.Now()
	p.DeletionTimestamp = &now
	if got := SanitizePod(prunePod(p)).DeletingAt; got == nil || !got.Equal(now.Time) {
		t.Fatalf("deletingAt = %v, want %v", got, now)
	}
}

func TestPruneEvent(t *testing.T) {
	e := &corev1.Event{
		ObjectMeta: fullMeta("prod", "api.17"),
		Type:       "Warning", Reason: "BackOff", Message: strings.Repeat("x", 5000), Count: 3,
		InvolvedObject: corev1.ObjectReference{Kind: "Pod", Name: "api-0", FieldPath: planted},
		Source:         corev1.EventSource{Host: planted},
		LastTimestamp:  t1,
	}
	pruned := pruneEvent(e)
	if s := mustJSON(t, pruned); strings.Contains(s, planted) {
		t.Errorf("secret survives event pruning: %s", s)
	}
	if !reflect.DeepEqual(SanitizeEvent(pruned), SanitizeEvent(e)) {
		t.Error("pruning changed the event summary")
	}
}

func TestLastWriter(t *testing.T) {
	at := func(min int) *metav1.Time {
		v := metav1.NewTime(time.Date(2026, 12, 1, 10, min, 0, 0, time.UTC))
		return &v
	}
	entries := []metav1.ManagedFieldsEntry{
		{Manager: "helm", Operation: metav1.ManagedFieldsOperationUpdate, Time: at(0)},
		{Manager: "kubectl", Operation: metav1.ManagedFieldsOperationUpdate, Time: at(5), Subresource: "scale"},
		{Manager: "kube-controller-manager", Operation: metav1.ManagedFieldsOperationUpdate, Time: at(9), Subresource: "status"},
		{Manager: "no-time", Operation: metav1.ManagedFieldsOperationUpdate},
	}
	if got := lastWriter(entries); got == nil || got.Manager != "kubectl" {
		t.Fatalf("last writer = %+v, want kubectl (scale counts, status does not)", got)
	}
	if got := lastWriter(entries[2:]); got != nil {
		t.Fatalf("last writer of status-only entries = %+v", got)
	}
}
