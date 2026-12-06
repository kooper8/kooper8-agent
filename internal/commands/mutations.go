package commands

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"

	"github.com/oper8-live/oper8-agent/internal/collector"
	"github.com/oper8-live/oper8-protocol/protocol"
)

// The revision annotation the Deployment controller keeps on a Deployment
// and its ReplicaSets.
const revisionAnnotation = "deployment.kubernetes.io/revision"

// mutation is a write action: one change to one object of kind.
//
// A plain command just applies it. A Change Contract command (one that sets
// dryRun, resourceVersion or plan) reads the target first, checks the
// resourceVersion precondition, applies the change (or has the API server
// evaluate it, for a dry run) and answers with the target before and after,
// summarized as the agent collects it.
type mutation struct {
	kind          string
	clusterScoped bool
	get           func(ctx context.Context, c kubernetes.Interface, p *protocol.CommandPayload) (metav1.Object, error)
	// apply returns the target after the change (nil when it is deleted)
	// and a message for people.
	apply func(ctx context.Context, c kubernetes.Interface, p *protocol.CommandPayload, e *Executor, o mutateOpts) (metav1.Object, string, error)
}

// mutateOpts carry a contract command's dry run and precondition into the
// API call, so the API server enforces them, not just the agent's read.
type mutateOpts struct {
	dryRun []string
	rv     string
	// result, for a contract command, takes what an action reports beyond
	// the target before and after (drain_node's report).
	result *protocol.MutationResult
}

func (o mutateOpts) patch() metav1.PatchOptions {
	return metav1.PatchOptions{FieldManager: fieldManager, DryRun: o.dryRun}
}

func (o mutateOpts) would(done, planned string) string {
	if len(o.dryRun) > 0 {
		return planned
	}
	return done
}

// mergePatch is a strategic merge patch of body. With a precondition it
// carries metadata.resourceVersion, which makes the API server refuse the
// patch (409 Conflict) if the object changed since.
func (o mutateOpts) mergePatch(body map[string]any) []byte {
	if o.rv != "" {
		body["metadata"] = map[string]any{"resourceVersion": o.rv}
	}
	b, _ := json.Marshal(body)
	return b
}

var mutations = map[string]mutation{
	protocol.ActionRestartDeployment: {kind: "Deployment", get: getDeployment, apply: restartDeployment},
	protocol.ActionScaleDeployment:   {kind: "Deployment", get: getDeployment, apply: scaleDeployment},
	protocol.ActionRolloutUndo:       {kind: "Deployment", get: getDeployment, apply: rolloutUndo},
	protocol.ActionScaleStatefulSet:  {kind: "StatefulSet", get: getStatefulSet, apply: scaleStatefulSet},
	protocol.ActionSuspendCronJob:    {kind: "CronJob", get: getCronJob, apply: suspendCronJob},
	protocol.ActionDeletePod:         {kind: "Pod", get: getPod, apply: deletePod},
	protocol.ActionCordonNode:        {kind: "Node", clusterScoped: true, get: getNode, apply: setUnschedulable(true)},
	protocol.ActionUncordonNode:      {kind: "Node", clusterScoped: true, get: getNode, apply: setUnschedulable(false)},
	protocol.ActionDrainNode:         {kind: "Node", clusterScoped: true, get: getNode, apply: drainNode},
}

func contractCommand(p *protocol.CommandPayload) bool {
	return p.DryRun || p.ResourceVersion != "" || p.Plan != ""
}

func (m mutation) run(ctx context.Context, c kubernetes.Interface, p *protocol.CommandPayload, e *Executor) (string, error) {
	if !contractCommand(p) {
		_, msg, err := m.apply(ctx, c, p, e, mutateOpts{})
		return msg, err
	}
	before, err := m.get(ctx, c, p)
	if err != nil {
		return "", err
	}
	if p.ResourceVersion != "" && before.GetResourceVersion() != p.ResourceVersion {
		return "", m.stale(p, before.GetResourceVersion())
	}
	res := protocol.MutationResult{Kind: m.kind, DryRun: p.DryRun}
	o := mutateOpts{rv: p.ResourceVersion, result: &res}
	if p.DryRun {
		o.dryRun = []string{metav1.DryRunAll}
	}
	after, msg, err := m.apply(ctx, c, p, e, o)
	if err != nil {
		// The API server's own check: the object changed between the read
		// above and the write.
		if p.ResourceVersion != "" && (apierrors.IsConflict(err) || isFailedTest(err)) {
			return "", m.stale(p, "")
		}
		return "", err
	}
	res.Message = msg
	if res.Before, err = summarize(m.kind, before); err != nil {
		return "", err
	}
	if res.After, err = summarize(m.kind, after); err != nil {
		return "", err
	}
	out, err := json.Marshal(res)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func (m mutation) stale(p *protocol.CommandPayload, now string) error {
	msg := fmt.Sprintf("%s: %s %q changed since the plan was checked (expected resourceVersion %s", protocol.PreconditionFailed, m.kind, p.Name, p.ResourceVersion)
	if now != "" {
		msg += ", found " + now
	}
	return errors.New(msg + ")")
}

// isFailedTest: a JSON patch whose "test" operation (rollout_undo's
// precondition) failed. The API server reports it as an invalid request.
func isFailedTest(err error) bool {
	return (apierrors.IsInvalid(err) || apierrors.IsBadRequest(err)) &&
		strings.Contains(err.Error(), "test")
}

// summarize is obj as the agent collects it; JSON null for no object.
func summarize(kind string, obj metav1.Object) (json.RawMessage, error) {
	if obj == nil || reflect.ValueOf(obj).IsNil() {
		return json.RawMessage("null"), nil
	}
	s, ok := collector.Summarize(kind, obj)
	if !ok {
		return nil, fmt.Errorf("no collection profile for %s", kind)
	}
	return json.Marshal(s)
}

// ---- targets ----

func getDeployment(ctx context.Context, c kubernetes.Interface, p *protocol.CommandPayload) (metav1.Object, error) {
	return c.AppsV1().Deployments(p.Namespace).Get(ctx, p.Name, metav1.GetOptions{})
}

func getStatefulSet(ctx context.Context, c kubernetes.Interface, p *protocol.CommandPayload) (metav1.Object, error) {
	return c.AppsV1().StatefulSets(p.Namespace).Get(ctx, p.Name, metav1.GetOptions{})
}

func getCronJob(ctx context.Context, c kubernetes.Interface, p *protocol.CommandPayload) (metav1.Object, error) {
	return c.BatchV1().CronJobs(p.Namespace).Get(ctx, p.Name, metav1.GetOptions{})
}

func getPod(ctx context.Context, c kubernetes.Interface, p *protocol.CommandPayload) (metav1.Object, error) {
	return c.CoreV1().Pods(p.Namespace).Get(ctx, p.Name, metav1.GetOptions{})
}

func getNode(ctx context.Context, c kubernetes.Interface, p *protocol.CommandPayload) (metav1.Object, error) {
	return c.CoreV1().Nodes().Get(ctx, p.Name, metav1.GetOptions{})
}

// ---- actions ----

func restartDeployment(ctx context.Context, c kubernetes.Interface, p *protocol.CommandPayload, _ *Executor, o mutateOpts) (metav1.Object, string, error) {
	if len(p.Params) > 0 {
		return nil, "", errors.New("restart_deployment takes no params")
	}
	// Same mechanism as `kubectl rollout restart`.
	ts := time.Now().UTC().Format(time.RFC3339)
	patch := o.mergePatch(map[string]any{"spec": map[string]any{"template": map[string]any{"metadata": map[string]any{
		"annotations": map[string]any{"kubectl.kubernetes.io/restartedAt": ts},
	}}}})
	d, err := c.AppsV1().Deployments(p.Namespace).Patch(ctx, p.Name, types.StrategicMergePatchType, patch, o.patch())
	if err != nil {
		return nil, "", err
	}
	return d, o.would("restart triggered at "+ts, "would restart the deployment's pods"), nil
}

func parseReplicas(p *protocol.CommandPayload, e *Executor) (int32, error) {
	if len(p.Params) != 1 {
		return 0, errors.New("params must be exactly {replicas}")
	}
	n, err := strconv.ParseInt(p.Params["replicas"], 10, 32)
	if err != nil || n < 0 {
		return 0, errors.New("params.replicas must be a non-negative integer")
	}
	if int32(n) > e.Policy.MaxReplicas {
		return 0, fmt.Errorf("replicas %d exceeds MAX_REPLICAS=%d", n, e.Policy.MaxReplicas)
	}
	return int32(n), nil
}

func scaleDeployment(ctx context.Context, c kubernetes.Interface, p *protocol.CommandPayload, e *Executor, o mutateOpts) (metav1.Object, string, error) {
	n, err := parseReplicas(p, e)
	if err != nil {
		return nil, "", err
	}
	// A patch needs only the `patch deployments` verb restart already uses.
	// Note: if an HPA manages this deployment it will override the value.
	patch := o.mergePatch(map[string]any{"spec": map[string]any{"replicas": n}})
	d, err := c.AppsV1().Deployments(p.Namespace).Patch(ctx, p.Name, types.StrategicMergePatchType, patch, o.patch())
	if err != nil {
		return nil, "", err
	}
	return d, o.would(fmt.Sprintf("replicas set to %d", *d.Spec.Replicas), fmt.Sprintf("would set replicas to %d", n)), nil
}

func scaleStatefulSet(ctx context.Context, c kubernetes.Interface, p *protocol.CommandPayload, e *Executor, o mutateOpts) (metav1.Object, string, error) {
	n, err := parseReplicas(p, e)
	if err != nil {
		return nil, "", err
	}
	patch := o.mergePatch(map[string]any{"spec": map[string]any{"replicas": n}})
	s, err := c.AppsV1().StatefulSets(p.Namespace).Patch(ctx, p.Name, types.StrategicMergePatchType, patch, o.patch())
	if err != nil {
		return nil, "", err
	}
	return s, o.would(fmt.Sprintf("replicas set to %d", *s.Spec.Replicas), fmt.Sprintf("would set replicas to %d", n)), nil
}

func suspendCronJob(ctx context.Context, c kubernetes.Interface, p *protocol.CommandPayload, _ *Executor, o mutateOpts) (metav1.Object, string, error) {
	v, err := strconv.ParseBool(p.Params["suspend"])
	if err != nil || len(p.Params) != 1 {
		return nil, "", errors.New("params must be exactly {suspend: true|false}")
	}
	patch := o.mergePatch(map[string]any{"spec": map[string]any{"suspend": v}})
	cj, err := c.BatchV1().CronJobs(p.Namespace).Patch(ctx, p.Name, types.StrategicMergePatchType, patch, o.patch())
	if err != nil {
		return nil, "", err
	}
	verb := map[bool]string{true: "suspend", false: "resume"}[v]
	return cj, o.would(fmt.Sprintf("suspend=%t", v), "would "+verb+" the schedule"), nil
}

func deletePod(ctx context.Context, c kubernetes.Interface, p *protocol.CommandPayload, _ *Executor, o mutateOpts) (metav1.Object, string, error) {
	if len(p.Params) > 0 {
		return nil, "", errors.New("delete_pod takes no params")
	}
	opts := metav1.DeleteOptions{DryRun: o.dryRun}
	if o.rv != "" {
		opts.Preconditions = &metav1.Preconditions{ResourceVersion: &o.rv}
	}
	if err := c.CoreV1().Pods(p.Namespace).Delete(ctx, p.Name, opts); err != nil {
		return nil, "", err
	}
	return nil, o.would("pod deleted", "would delete the pod"), nil
}

func setUnschedulable(v bool) func(context.Context, kubernetes.Interface, *protocol.CommandPayload, *Executor, mutateOpts) (metav1.Object, string, error) {
	return func(ctx context.Context, c kubernetes.Interface, p *protocol.CommandPayload, _ *Executor, o mutateOpts) (metav1.Object, string, error) {
		if len(p.Params) > 0 {
			return nil, "", errors.New("cordon_node and uncordon_node take no params")
		}
		patch := o.mergePatch(map[string]any{"spec": map[string]any{"unschedulable": v}})
		n, err := c.CoreV1().Nodes().Patch(ctx, p.Name, types.StrategicMergePatchType, patch, o.patch())
		if err != nil {
			return nil, "", err
		}
		return n, o.would(fmt.Sprintf("unschedulable=%t", v), fmt.Sprintf("would set unschedulable=%t", v)), nil
	}
}

// rolloutUndo is `kubectl rollout undo`: the Deployment's pod template goes
// back to the one of an earlier revision (params.toRevision, default the one
// before the current), which the Deployment controller rolls out as a new
// revision.
func rolloutUndo(ctx context.Context, c kubernetes.Interface, p *protocol.CommandPayload, _ *Executor, o mutateOpts) (metav1.Object, string, error) {
	var to int64
	for k, v := range p.Params {
		n, err := strconv.ParseInt(v, 10, 64)
		if k != "toRevision" || err != nil || n < 1 {
			return nil, "", errors.New("params may only hold toRevision, a positive integer")
		}
		to = n
	}
	d, err := c.AppsV1().Deployments(p.Namespace).Get(ctx, p.Name, metav1.GetOptions{})
	if err != nil {
		return nil, "", err
	}
	if d.Spec.Paused {
		return nil, "", errors.New("the deployment is paused; resume it before rolling back")
	}
	sel, err := metav1.LabelSelectorAsSelector(d.Spec.Selector)
	if err != nil {
		return nil, "", err
	}
	rss, err := c.AppsV1().ReplicaSets(p.Namespace).List(ctx, metav1.ListOptions{LabelSelector: sel.String()})
	if err != nil {
		return nil, "", err
	}
	current, _ := strconv.ParseInt(d.Annotations[revisionAnnotation], 10, 64)
	var target *appsv1.ReplicaSet
	var targetRev int64
	for i := range rss.Items {
		rs := &rss.Items[i]
		if ref := metav1.GetControllerOf(rs); ref == nil || ref.UID != d.UID {
			continue
		}
		rev, err := strconv.ParseInt(rs.Annotations[revisionAnnotation], 10, 64)
		if err != nil {
			continue
		}
		switch {
		case to > 0 && rev == to:
			target, targetRev = rs, rev
		case to == 0 && rev < current && rev > targetRev:
			target, targetRev = rs, rev
		}
	}
	switch {
	case target == nil && to > 0:
		return nil, "", fmt.Errorf("revision %d of deployment %q not found", to, p.Name)
	case target == nil:
		return nil, "", fmt.Errorf("deployment %q has no earlier revision to roll back to", p.Name)
	case to > 0 && to == current:
		return nil, "", fmt.Errorf("revision %d is the current revision", to)
	}
	tmpl := target.Spec.Template.DeepCopy()
	delete(tmpl.Labels, appsv1.DefaultDeploymentUniqueLabelKey)
	ops := []map[string]any{{"op": "replace", "path": "/spec/template", "value": tmpl}}
	if o.rv != "" {
		ops = append([]map[string]any{{"op": "test", "path": "/metadata/resourceVersion", "value": o.rv}}, ops...)
	}
	patch, err := json.Marshal(ops)
	if err != nil {
		return nil, "", err
	}
	after, err := c.AppsV1().Deployments(p.Namespace).Patch(ctx, p.Name, types.JSONPatchType, patch, o.patch())
	if err != nil {
		return nil, "", err
	}
	return after, o.would(fmt.Sprintf("rolled back to revision %d", targetRev), fmt.Sprintf("would roll back to revision %d", targetRev)), nil
}
