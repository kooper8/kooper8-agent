package commands

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"

	"github.com/oper8-live/oper8-agent/internal/collector"
	"github.com/oper8-live/oper8-protocol/protocol"
	"github.com/oper8-live/oper8-protocol/redact"
)

// apply_manifest: server-side apply of one object of a bounded set of
// kinds (protocol.ApplyKinds), checked by protocol.CheckManifest here as
// well as in the control plane. Its report covers only the fields the
// manifest sets: their values before and after, redacted, and the manifest
// that puts them back.

// typedClient is what apply needs of a kind's typed client.
type typedClient[T runtime.Object] interface {
	Get(ctx context.Context, name string, o metav1.GetOptions) (T, error)
	Patch(ctx context.Context, name string, pt types.PatchType, data []byte, o metav1.PatchOptions, sub ...string) (T, error)
	Delete(ctx context.Context, name string, o metav1.DeleteOptions) error
}

type applyClient struct {
	get   func(ctx context.Context, name string) (runtime.Object, error)
	apply func(ctx context.Context, name string, body []byte, o metav1.PatchOptions) (runtime.Object, error)
	del   func(ctx context.Context, name string, o metav1.DeleteOptions) error
}

func wrap[T runtime.Object](c typedClient[T]) applyClient {
	return applyClient{
		get: func(ctx context.Context, name string) (runtime.Object, error) {
			return c.Get(ctx, name, metav1.GetOptions{})
		},
		apply: func(ctx context.Context, name string, body []byte, o metav1.PatchOptions) (runtime.Object, error) {
			return c.Patch(ctx, name, types.ApplyPatchType, body, o)
		},
		del: c.Delete,
	}
}

var applyClients = map[string]func(c kubernetes.Interface, ns string) applyClient{
	"Deployment": func(c kubernetes.Interface, ns string) applyClient {
		return wrap[*appsv1.Deployment](c.AppsV1().Deployments(ns))
	},
	"StatefulSet": func(c kubernetes.Interface, ns string) applyClient {
		return wrap[*appsv1.StatefulSet](c.AppsV1().StatefulSets(ns))
	},
	"DaemonSet": func(c kubernetes.Interface, ns string) applyClient {
		return wrap[*appsv1.DaemonSet](c.AppsV1().DaemonSets(ns))
	},
	"Job": func(c kubernetes.Interface, ns string) applyClient { return wrap[*batchv1.Job](c.BatchV1().Jobs(ns)) },
	"CronJob": func(c kubernetes.Interface, ns string) applyClient {
		return wrap[*batchv1.CronJob](c.BatchV1().CronJobs(ns))
	},
	"Service": func(c kubernetes.Interface, ns string) applyClient {
		return wrap[*corev1.Service](c.CoreV1().Services(ns))
	},
	"ConfigMap": func(c kubernetes.Interface, ns string) applyClient {
		return wrap[*corev1.ConfigMap](c.CoreV1().ConfigMaps(ns))
	},
	"HorizontalPodAutoscaler": func(c kubernetes.Interface, ns string) applyClient {
		return wrap[*autoscalingv2.HorizontalPodAutoscaler](c.AutoscalingV2().HorizontalPodAutoscalers(ns))
	},
	"PodDisruptionBudget": func(c kubernetes.Interface, ns string) applyClient {
		return wrap[*policyv1.PodDisruptionBudget](c.PolicyV1().PodDisruptionBudgets(ns))
	},
}

func applyManifest(ctx context.Context, c kubernetes.Interface, p *protocol.CommandPayload, e *Executor) (string, error) {
	m, err := protocol.ParseManifest(p.Manifest, p.Namespace, p.Name)
	if err != nil {
		return "", err
	}
	for k := range p.Params {
		if k != protocol.ApplyDelete && k != protocol.ApplyExpectAbsent {
			return "", fmt.Errorf("apply_manifest takes no param %q", k)
		}
	}
	del := p.Params[protocol.ApplyDelete] == "true"
	expectAbsent := p.Params[protocol.ApplyExpectAbsent] == "true"
	kc := applyClients[m.Kind](c, m.Namespace)

	before, err := kc.get(ctx, m.Name)
	switch {
	case apierrors.IsNotFound(err):
		before = nil
	case err != nil:
		return "", err
	}
	stale := func(found string) error {
		msg := fmt.Sprintf("%s: %s %q changed since the plan was checked", protocol.PreconditionFailed, m.Kind, m.Name)
		if found != "" {
			msg += " (" + found + ")"
		}
		return errors.New(msg)
	}
	var beforeRV string
	if before != nil {
		beforeRV = before.(metav1.Object).GetResourceVersion()
	}
	switch {
	case expectAbsent && before != nil:
		return "", stale("it exists now")
	case p.ResourceVersion != "" && before == nil:
		return "", stale("it no longer exists")
	case p.ResourceVersion != "" && beforeRV != p.ResourceVersion:
		return "", stale("expected resourceVersion " + p.ResourceVersion + ", found " + beforeRV)
	}

	var beforeMap map[string]any
	if before != nil {
		if beforeMap, err = runtime.DefaultUnstructuredConverter.ToUnstructured(before); err != nil {
			return "", err
		}
	}
	// A pod acts as any service account of its namespace: a manifest may
	// keep its workload's account or use the default, not pick another.
	if m.ServiceAccount != "" && m.ServiceAccount != "default" && m.ServiceAccount != serviceAccountOf(m.Kind, beforeMap) {
		return "", fmt.Errorf("the manifest runs its pods as service account %q; apply_manifest keeps a workload's service account or uses default", m.ServiceAccount)
	}

	res := protocol.MutationResult{Kind: m.Kind, DryRun: p.DryRun}
	report := &protocol.ApplyReport{Changes: []protocol.FieldChange{}}
	res.Apply = report
	var dryRun []string
	if p.DryRun {
		dryRun = []string{metav1.DryRunAll}
	}

	var after runtime.Object
	if del {
		if before == nil {
			return "", fmt.Errorf("%s %q does not exist", m.Kind, m.Name)
		}
		o := metav1.DeleteOptions{DryRun: dryRun}
		if p.ResourceVersion != "" {
			o.Preconditions = &metav1.Preconditions{ResourceVersion: &p.ResourceVersion}
		}
		if err := kc.del(ctx, m.Name, o); err != nil {
			if apierrors.IsConflict(err) {
				return "", stale("")
			}
			return "", err
		}
		report.Deleted = true
		res.Message = fmt.Sprintf("%s %s/%s %s", m.Kind, m.Namespace, m.Name, wouldVerb(p.DryRun, "deleted", "would be deleted"))
	} else {
		obj := m.Object
		if p.ResourceVersion != "" {
			// Server-side apply refuses (409) a body whose resourceVersion is
			// not the object's: the API server's own precondition.
			obj["metadata"].(map[string]any)["resourceVersion"] = p.ResourceVersion
		}
		body, err := json.Marshal(obj)
		if err != nil {
			return "", err
		}
		force := true // take the fields the manifest sets from other managers
		after, err = kc.apply(ctx, m.Name, body, metav1.PatchOptions{FieldManager: fieldManager, Force: &force, DryRun: dryRun})
		delete(obj["metadata"].(map[string]any), "resourceVersion")
		if err != nil {
			if p.ResourceVersion != "" && apierrors.IsConflict(err) {
				return "", stale("")
			}
			return "", err
		}
		report.Created = before == nil
		verb := wouldVerb(p.DryRun, "applied", "would be applied")
		if report.Created {
			verb = wouldVerb(p.DryRun, "created", "would be created")
		}
		res.Message = fmt.Sprintf("%s %s/%s %s", m.Kind, m.Namespace, m.Name, verb)
	}

	var afterMap map[string]any
	if after != nil {
		if afterMap, err = runtime.DefaultUnstructuredConverter.ToUnstructured(after); err != nil {
			return "", err
		}
	}
	shape := m.Object
	pb, _ := project(beforeMap, shape).(map[string]any)
	pa, _ := project(afterMap, shape).(map[string]any)
	if report.Deleted {
		pa = nil
	}
	diffFields(e.Redactor, report, pb, pa)

	switch {
	case report.Deleted:
		report.InverseNote = "a deleted object is not put back"
	case report.Created:
		report.InverseNote = "created: its inverse deletes it"
	default:
		inv, n := inverseManifest(m, pb, e.Redactor)
		if n > 0 {
			report.InverseNote = "a value it changes looks like a credential, so it cannot be restored automatically"
		} else {
			report.Inverse = inv
		}
	}

	if res.Before, err = summarizeApplied(m.Kind, before); err != nil {
		return "", err
	}
	if res.After, err = summarizeApplied(m.Kind, after); err != nil {
		return "", err
	}
	out, err := json.Marshal(res)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func wouldVerb(dry bool, done, planned string) string {
	if dry {
		return planned
	}
	return done
}

func serviceAccountOf(kind string, obj map[string]any) string {
	if obj == nil {
		return ""
	}
	spec, _ := obj["spec"].(map[string]any)
	var ps map[string]any
	get := func(m map[string]any, keys ...string) map[string]any {
		for _, k := range keys {
			if m == nil {
				return nil
			}
			m, _ = m[k].(map[string]any)
		}
		return m
	}
	switch kind {
	case "CronJob":
		ps = get(spec, "jobTemplate", "spec", "template", "spec")
	default:
		ps = get(spec, "template", "spec")
	}
	if sa, _ := ps["serviceAccountName"].(string); sa != "" {
		return sa
	}
	return "default"
}

// summarizeApplied is obj as the agent collects it. ConfigMaps are
// collected as metadata only, and so summarized.
func summarizeApplied(kind string, obj runtime.Object) (json.RawMessage, error) {
	if obj == nil {
		return json.RawMessage("null"), nil
	}
	if kind == "ConfigMap" {
		cm := obj.(*corev1.ConfigMap)
		return json.Marshal(collector.SanitizeMetadata(&metav1.PartialObjectMetadata{TypeMeta: cm.TypeMeta, ObjectMeta: cm.ObjectMeta}))
	}
	return summarize(kind, obj.(metav1.Object))
}

// ---- fields the manifest sets ----

// project is src cut down to the fields shape (a manifest) sets: maps by
// key, lists whose items have a merge key by that key, other lists whole.
// Absent fields stay absent.
func project(src, shape any) any {
	switch sh := shape.(type) {
	case map[string]any:
		sm, ok := src.(map[string]any)
		if !ok {
			return nil
		}
		out := map[string]any{}
		for k, v := range sh {
			sv, ok := sm[k]
			if !ok {
				continue
			}
			if pv := project(sv, v); pv != nil {
				out[k] = pv
			}
		}
		return out
	case []any:
		sl, ok := src.([]any)
		if !ok {
			return nil
		}
		if !keyedList(sh) {
			return sl
		}
		out := []any{}
		for _, item := range sh {
			k := itemKey(item)
			for _, s := range sl {
				if itemKey(s) == k {
					out = append(out, project(s, item))
					break
				}
			}
		}
		return out
	default:
		return src
	}
}

// itemKey is a list item's merge key, as server-side apply matches items.
func itemKey(v any) string {
	m, ok := v.(map[string]any)
	if !ok {
		return ""
	}
	str := func(k string) string {
		switch x := m[k].(type) {
		case string:
			return x
		case float64:
			return fmt.Sprint(int64(x))
		case int64:
			return fmt.Sprint(x)
		}
		return ""
	}
	proto := str("protocol")
	if proto == "" {
		proto = "TCP"
	}
	switch {
	case str("containerPort") != "":
		return "containerPort=" + str("containerPort") + "/" + proto
	case str("port") != "" && str("name") == "":
		return "port=" + str("port") + "/" + proto
	case str("name") != "":
		return "name=" + str("name")
	case str("mountPath") != "":
		return "mountPath=" + str("mountPath")
	case str("devicePath") != "":
		return "devicePath=" + str("devicePath")
	}
	return ""
}

func keyedList(l []any) bool {
	if len(l) == 0 {
		return false
	}
	for _, v := range l {
		if itemKey(v) == "" {
			return false
		}
	}
	return true
}

// leaves flattens v to path → JSON value; keyed lists by their items' keys,
// other lists as one value.
func leaves(prefix string, v any, out map[string]any) {
	switch x := v.(type) {
	case map[string]any:
		if len(x) == 0 && prefix != "" {
			out[prefix] = x
			return
		}
		for k, c := range x {
			p := k
			if prefix != "" {
				p = prefix + "." + k
			}
			leaves(p, c, out)
		}
	case []any:
		if !keyedList(x) {
			out[prefix] = x
			return
		}
		for _, c := range x {
			leaves(prefix+"["+itemKey(c)+"]", c, out)
		}
	default:
		out[prefix] = v
	}
}

// diffFields fills report.Changes from the projections before and after,
// with string values redacted.
func diffFields(r *redact.Redactor, report *protocol.ApplyReport, before, after map[string]any) {
	b, a := map[string]any{}, map[string]any{}
	if before != nil {
		leaves("", before, b)
	}
	if after != nil {
		leaves("", after, a)
	}
	paths := map[string]bool{}
	for k := range b {
		paths[k] = true
	}
	for k := range a {
		paths[k] = true
	}
	keys := make([]string, 0, len(paths))
	for k := range paths {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		bv, bok := b[k]
		av, aok := a[k]
		bj, _ := json.Marshal(bv)
		aj, _ := json.Marshal(av)
		if bok == aok && bytes.Equal(bj, aj) {
			continue
		}
		if len(report.Changes) >= protocol.MaxApplyChanges {
			report.Truncated = true
			return
		}
		fc := protocol.FieldChange{Path: k}
		if bok {
			fc.Before = redactJSON(r, k, bv, &report.Redacted)
		}
		if aok {
			fc.After = redactJSON(r, k, av, &report.Redacted)
		}
		report.Changes = append(report.Changes, fc)
	}
}

// sensitiveName: a field whose name says it holds a credential. The
// redactor finds credentials by their shape; an env var or ConfigMap key
// named DB_PASSWORD can hold any string.
var sensitiveName = regexp.MustCompile(`(?i)pass|secret|token|key|credential|auth|private|cert|dsn|conn`)

// fieldName is the name a path's value goes by: an env var's name for
// its value, a ConfigMap key, or the last field.
func fieldName(path string) string {
	segs := strings.Split(path, ".")
	last := segs[len(segs)-1]
	if (last == "value" || last == "valueFrom") && len(segs) > 1 {
		prev := segs[len(segs)-2]
		if i := strings.Index(prev, "[name="); i >= 0 {
			return strings.TrimSuffix(prev[i+len("[name="):], "]")
		}
	}
	if i := strings.Index(last, "[name="); i >= 0 {
		return strings.TrimSuffix(last[i+len("[name="):], "]")
	}
	return last
}

func dataPath(path string) bool {
	return strings.HasPrefix(path, "data.") || strings.HasPrefix(path, "binaryData.")
}

// redactJSON is v (the value at path) as JSON, redacted.
func redactJSON(r *redact.Redactor, path string, v any, n *int) json.RawMessage {
	b, _ := json.Marshal(redactValue(r, path, v, n))
	return b
}

// redactValue passes strings through the redactor, and replaces whole the
// values of env vars and ConfigMap keys with credential-like names.
func redactValue(r *redact.Redactor, path string, v any, n *int) any {
	switch x := v.(type) {
	case string:
		name := fieldName(path)
		if (dataPath(path) || strings.Contains(path, ".env[") || strings.HasSuffix(path, ".value")) && sensitiveName.MatchString(name) {
			*n++
			return "[REDACTED:credential-name]"
		}
		s, k := r.Text(x)
		*n += k
		return s
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, c := range x {
			out[k] = redactValue(r, path+"."+k, c, n)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, c := range x {
			seg := fmt.Sprintf("[%d]", i)
			if k := itemKey(c); k != "" {
				seg = "[" + k + "]"
			}
			out[i] = redactValue(r, path+seg, c, n)
		}
		return out
	}
	return v
}

// inverseManifest is the manifest putting back the fields the manifest
// sets (pb: their values before), and how many of those values the
// redactor would change: if any, the inverse would leak or corrupt them.
func inverseManifest(m *protocol.Manifest, pb map[string]any, r *redact.Redactor) (json.RawMessage, int) {
	inv := map[string]any{}
	for k, v := range pb {
		inv[k] = v
	}
	md, _ := inv["metadata"].(map[string]any)
	if md == nil {
		md = map[string]any{}
	}
	md["name"], md["namespace"] = m.Name, m.Namespace
	inv["metadata"] = md
	inv["apiVersion"], inv["kind"] = m.APIVersion, m.Kind
	n := 0
	for k, v := range inv {
		if k != "metadata" && k != "apiVersion" && k != "kind" {
			redactValue(r, k, v, &n)
		}
	}
	redactValue(r, "metadata", md, &n)
	if n > 0 {
		return nil, n
	}
	b, err := json.Marshal(inv)
	if err != nil || len(b) > protocol.MaxManifestBytes {
		return nil, 1
	}
	return b, 0
}
