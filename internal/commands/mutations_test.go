package commands

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"

	"github.com/oper8-live/oper8-protocol/protocol"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	k8stesting "k8s.io/client-go/testing"
)

const plantedEnv = "planted-env-s3cr3t"

func TestContractDryRunScale(t *testing.T) {
	e, priv, cs, _ := newExecutor(t, Policy{EnableWrite: true, MaxReplicas: 10}, deployment("web", "7", "1", "web:1"))
	seen := recordOptions(cs)

	res := e.Handle(context.Background(), sign(t, priv, contract("scale_deployment", "default", "web", map[string]string{"replicas": "3"}, func(p *protocol.CommandPayload) {
		p.DryRun, p.ResourceVersion = true, "7"
	})))
	m := decodeMutation(t, res)
	require.True(t, m.DryRun, "result = %+v", m)
	require.Equal(t, "Deployment", m.Kind)
	require.True(t, strings.HasPrefix(m.Message, "would set replicas to 3"), "message = %q", m.Message)
	require.InDelta(t, 1, field(t, m.Before, "replicas"), 0, "before %s", m.Before)
	require.InDelta(t, 3, field(t, m.After, "replicas"), 0, "after %s", m.After)
	// The objects are the collected summary: no env values, no template.
	require.NotContains(t, res.Output, plantedEnv, "dry run leaked the pod template")
	require.NotContains(t, res.Output, "DB_PASSWORD", "dry run leaked the pod template")
	require.Len(t, *seen, 1, "API calls")
	pa := (*seen)[0].(k8stesting.PatchActionImpl)
	o := pa.GetPatchOptions()
	require.Equal(t, []string{metav1.DryRunAll}, o.DryRun)
	require.Equal(t, "oper8", o.FieldManager)
	// The precondition travels in the patch, so the API server enforces it
	// atomically.
	require.Contains(t, string(pa.GetPatch()), `"resourceVersion":"7"`)
}

func TestContractPreconditionFailsOnChangedObject(t *testing.T) {
	e, priv, cs, _ := newExecutor(t, Policy{EnableWrite: true, MaxReplicas: 10}, deployment("web", "8", "1", "web:1"))
	seen := recordOptions(cs)
	res := e.Handle(context.Background(), sign(t, priv, contract("scale_deployment", "default", "web", map[string]string{"replicas": "3"}, func(p *protocol.CommandPayload) {
		p.ResourceVersion = "7"
	})))
	require.False(t, res.OK, "want a precondition failure")
	require.True(t, strings.HasPrefix(res.Error, protocol.PreconditionFailed), "want a precondition failure, got %+v", res)
	require.Contains(t, res.Error, "found 8")
	require.Empty(t, *seen, "a stale plan reached the API server")
}

func TestContractFieldsOnlyOnWriteActions(t *testing.T) {
	e, priv, _, _ := newExecutor(t, Policy{EnableWrite: true, EnableLogs: true})
	res := e.Handle(context.Background(), sign(t, priv, contract(protocol.ActionReadLogs, "default", "web-1", nil, func(p *protocol.CommandPayload) { p.DryRun = true })))
	require.False(t, res.OK)
	require.Contains(t, res.Error, "does not take dryRun")
}

func TestPlainCommandKeepsItsTextOutput(t *testing.T) {
	e, priv, _, _ := newExecutor(t, Policy{EnableWrite: true, MaxReplicas: 10}, deployment("web", "1", "1", "web:1"))
	p := payload("scale_deployment", "default", "web")
	p.Params = map[string]string{"replicas": "2"}
	res := e.Handle(context.Background(), sign(t, priv, p))
	require.True(t, res.OK, "got %+v", res)
	require.Equal(t, "replicas set to 2", res.Output)
}

func TestContractDeletePod(t *testing.T) {
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "web-1", Namespace: "default", ResourceVersion: "3"}}
	e, priv, cs, _ := newExecutor(t, Policy{EnableWrite: true}, pod)
	seen := recordOptions(cs)
	m := decodeMutation(t, e.Handle(context.Background(), sign(t, priv, contract("delete_pod", "default", "web-1", nil, func(p *protocol.CommandPayload) {
		p.DryRun, p.ResourceVersion = true, "3"
	}))))
	require.Equal(t, "null", string(m.After))
	require.Equal(t, "web-1", field(t, m.Before, "name"))
	da := (*seen)[0].(k8stesting.DeleteActionImpl)
	o := da.GetDeleteOptions()
	require.Len(t, o.DryRun, 1)
	require.NotNil(t, o.Preconditions)
	require.Equal(t, "3", *o.Preconditions.ResourceVersion)
}

func TestScaleStatefulSetAndSuspendCronJob(t *testing.T) {
	one := int32(1)
	sts := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: "db", Namespace: "default", ResourceVersion: "4"}, Spec: appsv1.StatefulSetSpec{Replicas: &one}}
	cj := &batchv1.CronJob{ObjectMeta: metav1.ObjectMeta{Name: "nightly", Namespace: "default", ResourceVersion: "9"}, Spec: batchv1.CronJobSpec{Schedule: "0 3 * * *"}}
	e, priv, cs, _ := newExecutor(t, Policy{EnableWrite: true, MaxReplicas: 5}, sts, cj)
	ctx := context.Background()

	m := decodeMutation(t, e.Handle(ctx, sign(t, priv, contract("scale_statefulset", "default", "db", map[string]string{"replicas": "3"}, nil))))
	require.Equal(t, "StatefulSet", m.Kind)
	require.InDelta(t, 1, field(t, m.Before, "replicas"), 0)
	require.InDelta(t, 3, field(t, m.After, "replicas"), 0)
	got, _ := cs.AppsV1().StatefulSets("default").Get(ctx, "db", metav1.GetOptions{})
	require.Equal(t, int32(3), *got.Spec.Replicas)
	res := e.Handle(ctx, sign(t, priv, contract("scale_statefulset", "default", "db", map[string]string{"replicas": "6"}, nil)))
	require.False(t, res.OK, "over the cap")
	require.Contains(t, res.Error, "MAX_REPLICAS", "over the cap")

	res = e.Handle(ctx, sign(t, priv, contract("suspend_cronjob", "default", "nightly", map[string]string{"suspend": "maybe"}, nil)))
	require.False(t, res.OK, "bad suspend param accepted")
	m = decodeMutation(t, e.Handle(ctx, sign(t, priv, contract("suspend_cronjob", "default", "nightly", map[string]string{"suspend": "true"}, nil))))
	require.Nil(t, field(t, m.Before, "suspended"), "suspend before %s", m.Before)
	require.Equal(t, true, field(t, m.After, "suspended"), "suspend after %s", m.After)
	gotCJ, _ := cs.BatchV1().CronJobs("default").Get(ctx, "nightly", metav1.GetOptions{})
	require.NotNil(t, gotCJ.Spec.Suspend, "cronjob not suspended")
	require.True(t, *gotCJ.Spec.Suspend, "cronjob not suspended")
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
	require.Contains(t, m.Message, "revision 2")
	require.Equal(t, []any{"web:2"}, field(t, m.After, "images"), "after images")
	got, _ := cs.AppsV1().Deployments("default").Get(ctx, "web", metav1.GetOptions{})
	require.Equal(t, "web:2", got.Spec.Template.Spec.Containers[0].Image, "template image")
	require.NotContains(t, got.Spec.Template.Labels, appsv1.DefaultDeploymentUniqueLabelKey, "pod-template-hash copied into the deployment template")

	// An explicit revision, a missing one, the current one.
	m = decodeMutation(t, e.Handle(ctx, sign(t, priv, contract("rollout_undo", "default", "web", map[string]string{"toRevision": "1"}, nil))))
	require.Contains(t, m.Message, "revision 1")
	for params, want := range map[string]string{"9": "revision 9", "3": "is the current revision", "x": "positive integer"} {
		res := e.Handle(ctx, sign(t, priv, contract("rollout_undo", "default", "web", map[string]string{"toRevision": params}, nil)))
		require.False(t, res.OK, "toRevision=%s", params)
		require.Contains(t, res.Error, want, "toRevision=%s", params)
	}
	// Nothing to go back to.
	res := e.Handle(ctx, sign(t, priv, contract("rollout_undo", "default", "api", nil, nil)))
	require.False(t, res.OK, "api")
	require.Contains(t, res.Error, "no earlier revision", "api")
}

func TestEveryWriteActionHasAKindAndProfile(t *testing.T) {
	for name, m := range mutations {
		assert.Equal(t, protocol.ActionKinds[name], m.kind, "%s: protocol kind vs agent kind", name)
		_, err := summarize(m.kind, nil)
		require.NoError(t, err)
	}
	// Debug sessions are their own tier, with their own handlers.
	for _, a := range []string{protocol.ActionDebugPod, protocol.ActionEndDebug} {
		h, ok := actions[a]
		assert.True(t, ok, a)
		assert.Equal(t, protocol.TierDebug, h.tier, a)
		assert.True(t, h.contract, a)
		assert.Equal(t, "Pod", protocol.ActionKinds[a], a)
	}
	// So are the Helm actions.
	for _, a := range []string{protocol.ActionHelmInstall, protocol.ActionHelmUninstall, protocol.ActionHelmUpgrade, protocol.ActionHelmRollback} {
		h, ok := actions[a]
		assert.True(t, ok, a)
		assert.Equal(t, protocol.TierHelm, h.tier, a)
		assert.True(t, h.contract, a)
		assert.Equal(t, protocol.HelmReleaseKind, protocol.ActionKinds[a], a)
	}
	assert.Len(t, protocol.ActionKinds, len(mutations)+6, "protocol lists %d write actions, the agent %d (+2 debug, +4 helm)", len(protocol.ActionKinds), len(mutations))
}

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
	require.True(t, res.OK, "command failed: %+v", res)
	var m protocol.MutationResult
	require.NoError(t, json.Unmarshal([]byte(res.Output), &m), "output is not a MutationResult: %s", res.Output)
	return m
}

func field(t *testing.T, raw json.RawMessage, key string) any {
	t.Helper()
	var m map[string]any
	require.NoError(t, json.Unmarshal(raw, &m), "object %s", raw)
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
