package commands

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	k8stesting "k8s.io/client-go/testing"

	"github.com/kooper8/kooper8-protocol/protocol"
)

const plantedEnv = "planted-env-s3cr3t"

func deployment(name, rv, revision, image string) *appsv1.Deployment {
	one := int32(1)
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: "default", UID: types.UID("uid-" + name), ResourceVersion: rv,
			Annotations: map[string]string{revisionAnnotation: revision},
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: &one,
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": name}},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": name}},
				Spec: corev1.PodSpec{Containers: []corev1.Container{{
					Name: "app", Image: image, Env: []corev1.EnvVar{{Name: "DB_PASSWORD", Value: plantedEnv}},
				}}},
			},
		},
	}
}

func replicaSet(d *appsv1.Deployment, revision, image string) *appsv1.ReplicaSet {
	ctrl := true
	hash := "h" + revision
	tmpl := *d.Spec.Template.DeepCopy()
	tmpl.Labels = map[string]string{"app": d.Name, appsv1.DefaultDeploymentUniqueLabelKey: hash}
	tmpl.Spec.Containers[0].Image = image
	return &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Name: d.Name + "-" + hash, Namespace: d.Namespace, Labels: tmpl.Labels,
			Annotations:     map[string]string{revisionAnnotation: revision},
			OwnerReferences: []metav1.OwnerReference{{Kind: "Deployment", Name: d.Name, UID: d.UID, Controller: &ctrl}},
		},
		Spec: appsv1.ReplicaSetSpec{Template: tmpl},
	}
}

// contract builds a Change Contract payload with a fresh nonce.
var nonces = struct {
	sync.Mutex
	n int
}{}

func contract(action, ns, name string, params map[string]string, mod func(*protocol.CommandPayload)) protocol.CommandPayload {
	nonces.Lock()
	nonces.n++
	n := nonces.n
	nonces.Unlock()
	p := payload(action, ns, name)
	p.Nonce = strings.Repeat("0", 16) + string(rune('a'+n%26)) + strings.Repeat("x", n)
	p.Params = params
	p.Plan = "plan-1:abc"
	if mod != nil {
		mod(&p)
	}
	return p
}

func decodeMutation(t *testing.T, res protocol.CommandResult) protocol.MutationResult {
	t.Helper()
	if !res.OK {
		t.Fatalf("command failed: %+v", res)
	}
	var m protocol.MutationResult
	if err := json.Unmarshal([]byte(res.Output), &m); err != nil {
		t.Fatalf("output is not a MutationResult: %v: %s", err, res.Output)
	}
	return m
}

func field(t *testing.T, raw json.RawMessage, key string) any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("object %s: %v", raw, err)
	}
	return m[key]
}

// recordOptions records the options of every patch and delete.
func recordOptions(cs interface {
	PrependReactor(verb, resource string, r k8stesting.ReactionFunc)
}) *[]k8stesting.Action {
	var mu sync.Mutex
	var seen []k8stesting.Action
	rec := func(a k8stesting.Action) (bool, runtime.Object, error) {
		mu.Lock()
		seen = append(seen, a)
		mu.Unlock()
		return false, nil, nil
	}
	cs.PrependReactor("patch", "*", rec)
	cs.PrependReactor("delete", "*", rec)
	return &seen
}

func TestContractDryRunScale(t *testing.T) {
	e, priv, cs, _ := newExecutor(t, Policy{EnableWrite: true, MaxReplicas: 10}, deployment("web", "7", "1", "web:1"))
	seen := recordOptions(cs)

	res := e.Handle(context.Background(), sign(t, priv, contract("scale_deployment", "default", "web", map[string]string{"replicas": "3"}, func(p *protocol.CommandPayload) {
		p.DryRun, p.ResourceVersion = true, "7"
	})))
	m := decodeMutation(t, res)
	if !m.DryRun || m.Kind != "Deployment" || !strings.HasPrefix(m.Message, "would set replicas to 3") {
		t.Fatalf("result = %+v", m)
	}
	if field(t, m.Before, "replicas") != float64(1) || field(t, m.After, "replicas") != float64(3) {
		t.Fatalf("before %s after %s", m.Before, m.After)
	}
	// The objects are the collected summary: no env values, no template.
	if strings.Contains(res.Output, plantedEnv) || strings.Contains(res.Output, "DB_PASSWORD") {
		t.Fatalf("dry run leaked the pod template: %s", res.Output)
	}
	if len(*seen) != 1 {
		t.Fatalf("API calls = %d", len(*seen))
	}
	pa := (*seen)[0].(k8stesting.PatchActionImpl)
	if o := pa.GetPatchOptions(); len(o.DryRun) != 1 || o.DryRun[0] != metav1.DryRunAll || o.FieldManager != "kooper8" {
		t.Fatalf("patch options = %+v", o)
	}
	// The precondition travels in the patch, so the API server enforces it
	// atomically.
	if !strings.Contains(string(pa.GetPatch()), `"resourceVersion":"7"`) {
		t.Fatalf("patch = %s", pa.GetPatch())
	}
}

func TestContractPreconditionFailsOnChangedObject(t *testing.T) {
	e, priv, cs, _ := newExecutor(t, Policy{EnableWrite: true, MaxReplicas: 10}, deployment("web", "8", "1", "web:1"))
	seen := recordOptions(cs)
	res := e.Handle(context.Background(), sign(t, priv, contract("scale_deployment", "default", "web", map[string]string{"replicas": "3"}, func(p *protocol.CommandPayload) {
		p.ResourceVersion = "7"
	})))
	if res.OK || !strings.HasPrefix(res.Error, protocol.PreconditionFailed) || !strings.Contains(res.Error, "found 8") {
		t.Fatalf("want a precondition failure, got %+v", res)
	}
	if len(*seen) != 0 {
		t.Fatal("a stale plan reached the API server")
	}
}

func TestContractFieldsOnlyOnWriteActions(t *testing.T) {
	e, priv, _, _ := newExecutor(t, Policy{EnableWrite: true, EnableLogs: true})
	res := e.Handle(context.Background(), sign(t, priv, contract(protocol.ActionReadLogs, "default", "web-1", nil, func(p *protocol.CommandPayload) { p.DryRun = true })))
	if res.OK || !strings.Contains(res.Error, "does not take dryRun") {
		t.Fatalf("got %+v", res)
	}
}

func TestPlainCommandKeepsItsTextOutput(t *testing.T) {
	e, priv, _, _ := newExecutor(t, Policy{EnableWrite: true, MaxReplicas: 10}, deployment("web", "1", "1", "web:1"))
	p := payload("scale_deployment", "default", "web")
	p.Params = map[string]string{"replicas": "2"}
	if res := e.Handle(context.Background(), sign(t, priv, p)); !res.OK || res.Output != "replicas set to 2" {
		t.Fatalf("got %+v", res)
	}
}

func TestContractDeletePod(t *testing.T) {
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "web-1", Namespace: "default", ResourceVersion: "3"}}
	e, priv, cs, _ := newExecutor(t, Policy{EnableWrite: true}, pod)
	seen := recordOptions(cs)
	m := decodeMutation(t, e.Handle(context.Background(), sign(t, priv, contract("delete_pod", "default", "web-1", nil, func(p *protocol.CommandPayload) {
		p.DryRun, p.ResourceVersion = true, "3"
	}))))
	if string(m.After) != "null" || field(t, m.Before, "name") != "web-1" {
		t.Fatalf("result = %+v", m)
	}
	da := (*seen)[0].(k8stesting.DeleteActionImpl)
	o := da.GetDeleteOptions()
	if len(o.DryRun) != 1 || o.Preconditions == nil || *o.Preconditions.ResourceVersion != "3" {
		t.Fatalf("delete options = %+v", o)
	}
}

func TestScaleStatefulSetAndSuspendCronJob(t *testing.T) {
	one := int32(1)
	sts := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: "db", Namespace: "default", ResourceVersion: "4"}, Spec: appsv1.StatefulSetSpec{Replicas: &one}}
	cj := &batchv1.CronJob{ObjectMeta: metav1.ObjectMeta{Name: "nightly", Namespace: "default", ResourceVersion: "9"}, Spec: batchv1.CronJobSpec{Schedule: "0 3 * * *"}}
	e, priv, cs, _ := newExecutor(t, Policy{EnableWrite: true, MaxReplicas: 5}, sts, cj)
	ctx := context.Background()

	m := decodeMutation(t, e.Handle(ctx, sign(t, priv, contract("scale_statefulset", "default", "db", map[string]string{"replicas": "3"}, nil))))
	if m.Kind != "StatefulSet" || field(t, m.Before, "replicas") != float64(1) || field(t, m.After, "replicas") != float64(3) {
		t.Fatalf("scale statefulset = %+v", m)
	}
	got, _ := cs.AppsV1().StatefulSets("default").Get(ctx, "db", metav1.GetOptions{})
	if *got.Spec.Replicas != 3 {
		t.Fatalf("replicas = %d", *got.Spec.Replicas)
	}
	if res := e.Handle(ctx, sign(t, priv, contract("scale_statefulset", "default", "db", map[string]string{"replicas": "6"}, nil))); res.OK || !strings.Contains(res.Error, "MAX_REPLICAS") {
		t.Fatalf("over the cap: %+v", res)
	}

	if res := e.Handle(ctx, sign(t, priv, contract("suspend_cronjob", "default", "nightly", map[string]string{"suspend": "maybe"}, nil))); res.OK {
		t.Fatalf("bad suspend param accepted: %+v", res)
	}
	m = decodeMutation(t, e.Handle(ctx, sign(t, priv, contract("suspend_cronjob", "default", "nightly", map[string]string{"suspend": "true"}, nil))))
	if field(t, m.Before, "suspended") != nil || field(t, m.After, "suspended") != true {
		t.Fatalf("suspend = before %s after %s", m.Before, m.After)
	}
	gotCJ, _ := cs.BatchV1().CronJobs("default").Get(ctx, "nightly", metav1.GetOptions{})
	if gotCJ.Spec.Suspend == nil || !*gotCJ.Spec.Suspend {
		t.Fatal("cronjob not suspended")
	}
}

func TestRolloutUndo(t *testing.T) {
	d := deployment("web", "20", "3", "web:3")
	other := deployment("api", "1", "1", "api:1")
	rs2, rs3 := replicaSet(d, "2", "web:2"), replicaSet(d, "3", "web:3")
	rs1 := replicaSet(d, "1", "web:1")
	stray := replicaSet(other, "2", "web:stray") // same labels would not match, but not owned either
	stray.Labels = map[string]string{"app": "web"}
	e, priv, cs, _ := newExecutor(t, Policy{EnableWrite: true}, d, other, rs1, rs2, rs3, stray)
	ctx := context.Background()

	m := decodeMutation(t, e.Handle(ctx, sign(t, priv, contract("rollout_undo", "default", "web", nil, func(p *protocol.CommandPayload) {
		p.ResourceVersion = "20"
	}))))
	if !strings.Contains(m.Message, "revision 2") {
		t.Fatalf("message = %q", m.Message)
	}
	if imgs := field(t, m.After, "images"); len(imgs.([]any)) != 1 || imgs.([]any)[0] != "web:2" {
		t.Fatalf("after images = %v", imgs)
	}
	got, _ := cs.AppsV1().Deployments("default").Get(ctx, "web", metav1.GetOptions{})
	if got.Spec.Template.Spec.Containers[0].Image != "web:2" {
		t.Fatalf("template image = %s", got.Spec.Template.Spec.Containers[0].Image)
	}
	if _, ok := got.Spec.Template.Labels[appsv1.DefaultDeploymentUniqueLabelKey]; ok {
		t.Fatal("pod-template-hash copied into the deployment template")
	}

	// An explicit revision, a missing one, the current one.
	m = decodeMutation(t, e.Handle(ctx, sign(t, priv, contract("rollout_undo", "default", "web", map[string]string{"toRevision": "1"}, nil))))
	if !strings.Contains(m.Message, "revision 1") {
		t.Fatalf("message = %q", m.Message)
	}
	for params, want := range map[string]string{"9": "revision 9", "3": "is the current revision", "x": "positive integer"} {
		res := e.Handle(ctx, sign(t, priv, contract("rollout_undo", "default", "web", map[string]string{"toRevision": params}, nil)))
		if res.OK || !strings.Contains(res.Error, want) {
			t.Fatalf("toRevision=%s: %+v", params, res)
		}
	}
	// Nothing to go back to.
	if res := e.Handle(ctx, sign(t, priv, contract("rollout_undo", "default", "api", nil, nil))); res.OK || !strings.Contains(res.Error, "no earlier revision") {
		t.Fatalf("api: %+v", res)
	}
}

func TestEveryWriteActionHasAKindAndProfile(t *testing.T) {
	for name, m := range mutations {
		if protocol.ActionKinds[name] != m.kind {
			t.Errorf("%s: protocol kind %q, agent kind %q", name, protocol.ActionKinds[name], m.kind)
		}
		if _, err := summarize(m.kind, nil); err != nil {
			t.Error(err)
		}
	}
	// Debug sessions are their own tier, with their own handlers.
	for _, a := range []string{protocol.ActionDebugPod, protocol.ActionEndDebug} {
		if h, ok := actions[a]; !ok || h.tier != protocol.TierDebug || !h.contract || protocol.ActionKinds[a] != "Pod" {
			t.Errorf("%s: %+v", a, h)
		}
	}
	// So are the Helm actions.
	for _, a := range []string{protocol.ActionHelmInstall, protocol.ActionHelmUninstall, protocol.ActionHelmUpgrade, protocol.ActionHelmRollback} {
		if h, ok := actions[a]; !ok || h.tier != protocol.TierHelm || !h.contract || protocol.ActionKinds[a] != protocol.HelmReleaseKind {
			t.Errorf("%s: %+v", a, h)
		}
	}
	if len(protocol.ActionKinds) != len(mutations)+6 {
		t.Errorf("protocol lists %d write actions, the agent %d (+2 debug, +4 helm)", len(protocol.ActionKinds), len(mutations))
	}
}
