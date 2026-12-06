package commands

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"

	"github.com/oper8-live/oper8-protocol/protocol"
)

// drain_node is `kubectl drain` with the decisions made visible: it cordons
// the node, then evicts its pods through the Eviction API, so the API
// server enforces every PodDisruptionBudget. It never deletes a pod
// directly, so it cannot bypass a budget.
//
// The dry run is a simulation: the pods it would evict (and the digest of
// that set), the pods it leaves (DaemonSet, static, finished, terminating),
// the budgets over the evicted pods and whether they would block or slow
// it, and a dry-run eviction of each pod (which checks RBAC and budgets at
// the API server). Like kubectl, it refuses outright when a pod has no
// controller (it would not come back) or uses emptyDir (its data would be
// lost) unless deleteEmptyDirData=true.
//
// Execution checks the pods still match the digest the plan approved,
// cordons, and evicts exactly those pods (by UID), retrying the ones a
// budget holds up for a while; what is left is reported as pending and the
// plan's post-condition decides.

const (
	mirrorAnnotation = "kubernetes.io/config.mirror"
	drainRetry       = 2 * time.Second
	drainBudget      = 20 * time.Second
	maxRefusalsShown = 10
)

// for tests: how long execution keeps retrying held-up evictions.
var drainWindow = drainBudget

type drainCandidate struct {
	pod     corev1.Pod
	ref     protocol.DrainPod
	pending string // why it is still on the node
}

func podRef(p *corev1.Pod) protocol.DrainPod {
	r := protocol.DrainPod{Namespace: p.Namespace, Name: p.Name}
	if o := metav1.GetControllerOf(p); o != nil {
		r.OwnerKind, r.OwnerName = o.Kind, o.Name
	}
	return r
}

func drainDigest(pods []drainCandidate) string {
	keys := make([]string, len(pods))
	for i, c := range pods {
		keys[i] = c.pod.Namespace + "/" + c.pod.Name + "/" + string(c.pod.UID)
	}
	sort.Strings(keys)
	sum := sha256.Sum256([]byte(strings.Join(keys, "\n")))
	return hex.EncodeToString(sum[:])
}

// planDrain decides what a drain of node does with each of its pods.
func planDrain(ctx context.Context, c kubernetes.Interface, node string, deleteEmptyDir bool) (*protocol.DrainReport, []drainCandidate, error) {
	list, err := c.CoreV1().Pods("").List(ctx, metav1.ListOptions{
		FieldSelector: fields.OneTermEqualSelector("spec.nodeName", node).String(),
	})
	if err != nil {
		return nil, nil, fmt.Errorf("listing the node's pods: %w", err)
	}
	rep := &protocol.DrainReport{Evict: []protocol.DrainPod{}}
	var evict []drainCandidate
	var refused []string
	for i := range list.Items {
		p := &list.Items[i]
		if p.Spec.NodeName != node {
			continue // the field selector already says so; be sure
		}
		ref := podRef(p)
		skip := func(reason string) {
			ref.Reason = reason
			rep.Skip = append(rep.Skip, ref)
		}
		switch {
		case p.DeletionTimestamp != nil:
			skip("already terminating")
		case p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed:
			skip("finished")
		case p.Annotations[mirrorAnnotation] != "":
			skip("static pod: the kubelet runs it from a file")
		case ref.OwnerKind == "DaemonSet":
			skip("DaemonSet pod: it runs on every node")
		case ref.OwnerKind == "":
			refused = append(refused, p.Namespace+"/"+p.Name+" is not managed by a controller, so it would not come back")
		case usesEmptyDir(p) && !deleteEmptyDir:
			refused = append(refused, p.Namespace+"/"+p.Name+" uses emptyDir, whose data would be lost (deleteEmptyDirData=true allows it)")
		default:
			rep.Evict = append(rep.Evict, ref)
			evict = append(evict, drainCandidate{pod: *p, ref: ref})
		}
	}
	if len(refused) > 0 {
		sort.Strings(refused)
		more := ""
		if len(refused) > maxRefusalsShown {
			more = fmt.Sprintf("; and %d more", len(refused)-maxRefusalsShown)
			refused = refused[:maxRefusalsShown]
		}
		return nil, nil, fmt.Errorf("drain refused: %s%s", strings.Join(refused, "; "), more)
	}
	if rep.PDBs, err = budgetsOver(ctx, c, evict); err != nil {
		return nil, nil, err
	}
	rep.Digest = drainDigest(evict)
	return rep, evict, nil
}

func usesEmptyDir(p *corev1.Pod) bool {
	for _, v := range p.Spec.Volumes {
		if v.EmptyDir != nil {
			return true
		}
	}
	return false
}

// budgetsOver finds the disruption budgets that cover the pods to evict.
func budgetsOver(ctx context.Context, c kubernetes.Interface, evict []drainCandidate) ([]protocol.DrainPDB, error) {
	byNS := map[string][]drainCandidate{}
	for _, e := range evict {
		byNS[e.pod.Namespace] = append(byNS[e.pod.Namespace], e)
	}
	var out []protocol.DrainPDB
	for ns, pods := range byNS {
		pdbs, err := c.PolicyV1().PodDisruptionBudgets(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, fmt.Errorf("listing disruption budgets in %s: %w", ns, err)
		}
		for _, pdb := range pdbs.Items {
			sel, err := metav1.LabelSelectorAsSelector(pdb.Spec.Selector)
			if err != nil || sel.Empty() {
				continue
			}
			d := protocol.DrainPDB{Namespace: ns, Name: pdb.Name, DisruptionsAllowed: pdb.Status.DisruptionsAllowed, Pods: []string{}}
			for _, e := range pods {
				if sel.Matches(labels.Set(e.pod.Labels)) {
					d.Pods = append(d.Pods, ns+"/"+e.pod.Name)
				}
			}
			if len(d.Pods) == 0 {
				continue
			}
			sort.Strings(d.Pods)
			d.Blocks = d.DisruptionsAllowed <= 0
			d.Waits = !d.Blocks && int32(len(d.Pods)) > d.DisruptionsAllowed
			out = append(out, d)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Namespace+"/"+out[i].Name < out[j].Namespace+"/"+out[j].Name })
	return out, nil
}

// evict asks the API server to evict one pod (the instance with its UID).
func evict(ctx context.Context, c kubernetes.Interface, p *corev1.Pod, dryRun []string) error {
	uid := p.UID
	return c.PolicyV1().Evictions(p.Namespace).Evict(ctx, &policyv1.Eviction{
		ObjectMeta:    metav1.ObjectMeta{Name: p.Name, Namespace: p.Namespace},
		DeleteOptions: &metav1.DeleteOptions{DryRun: dryRun, Preconditions: &metav1.Preconditions{UID: &uid}},
	})
}

// gone: the pod (that instance) no longer exists, which is what an
// eviction is for.
func gone(err error) bool {
	return apierrors.IsNotFound(err) || apierrors.IsConflict(err)
}

func drainNode(ctx context.Context, c kubernetes.Interface, p *protocol.CommandPayload, _ *Executor, o mutateOpts) (metav1.Object, string, error) {
	deleteEmptyDir := false
	for k, v := range p.Params {
		switch k {
		case protocol.DrainDeleteEmptyDir:
			b, err := strconv.ParseBool(v)
			if err != nil {
				return nil, "", errors.New("params.deleteEmptyDirData must be true or false")
			}
			deleteEmptyDir = b
		case protocol.DrainExpectPods:
			if len(v) != 64 {
				return nil, "", errors.New("params.expectPods must be a pod-set digest")
			}
		default:
			return nil, "", fmt.Errorf("drain_node takes only %s and %s", protocol.DrainDeleteEmptyDir, protocol.DrainExpectPods)
		}
	}
	rep, pods, err := planDrain(ctx, c, p.Name, deleteEmptyDir)
	if err != nil {
		return nil, "", err
	}
	if want := p.Params[protocol.DrainExpectPods]; want != "" && want != rep.Digest {
		return nil, "", fmt.Errorf("%s: the pods on node %q changed since the plan was checked", protocol.PreconditionFailed, p.Name)
	}
	if o.result != nil {
		o.result.Drain = rep
	}

	patch := o.mergePatch(map[string]any{"spec": map[string]any{"unschedulable": true}})
	node, err := c.CoreV1().Nodes().Patch(ctx, p.Name, types.StrategicMergePatchType, patch, o.patch())
	if err != nil {
		return nil, "", err
	}

	if len(o.dryRun) > 0 {
		// The API server's view: RBAC on pods/eviction and every budget.
		held := 0
		for i := range pods {
			err := evict(ctx, c, &pods[i].pod, o.dryRun)
			switch {
			case err == nil, gone(err):
			case apierrors.IsTooManyRequests(err):
				held++
				rep.Evict[i].Reason = "held up by a disruption budget"
			default:
				return nil, "", fmt.Errorf("dry-run eviction of %s/%s: %w", pods[i].pod.Namespace, pods[i].pod.Name, err)
			}
		}
		msg := fmt.Sprintf("would cordon the node and evict %d pod(s), leaving %d", len(pods), len(rep.Skip))
		if held > 0 {
			msg += fmt.Sprintf("; %d held up by disruption budgets now", held)
		}
		return node, msg, nil
	}

	// Evict the approved pods, retrying the ones a budget holds up.
	deadline := time.Now().Add(drainWindow)
	if d, ok := ctx.Deadline(); ok && time.Until(d)-5*time.Second < drainWindow {
		deadline = d.Add(-5 * time.Second)
	}
	left := pods
	for {
		var next []drainCandidate
		for _, cand := range left {
			err := evict(ctx, c, &cand.pod, nil)
			switch {
			case err == nil, gone(err):
				rep.Evicted = append(rep.Evicted, cand.ref)
			case apierrors.IsTooManyRequests(err):
				cand.pending = "held up by a disruption budget"
				next = append(next, cand)
			default:
				cand.pending = err.Error()
				next = append(next, cand)
			}
		}
		left = next
		if len(left) == 0 || time.Now().Add(drainRetry).After(deadline) || ctx.Err() != nil {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(drainRetry):
		}
	}
	for _, cand := range left {
		r := cand.ref
		r.Reason = cand.pending
		rep.Pending = append(rep.Pending, r)
	}
	msg := fmt.Sprintf("cordoned; evicted %d of %d pod(s)", len(rep.Evicted), len(pods))
	if len(rep.Pending) > 0 {
		msg += fmt.Sprintf("; %d still on the node", len(rep.Pending))
	}
	return node, msg, nil
}
