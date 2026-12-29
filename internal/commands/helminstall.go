package commands

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"helm.sh/helm/v3/pkg/action"
	"helm.sh/helm/v3/pkg/chart"
	"helm.sh/helm/v3/pkg/chart/loader"
	"helm.sh/helm/v3/pkg/chartutil"
	kubefake "helm.sh/helm/v3/pkg/kube/fake"
	"helm.sh/helm/v3/pkg/release"
	"helm.sh/helm/v3/pkg/releaseutil"
	"helm.sh/helm/v3/pkg/storage"
	"helm.sh/helm/v3/pkg/storage/driver"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"sigs.k8s.io/yaml"

	"github.com/kooper8/kooper8-protocol/protocol"
	"github.com/kooper8/kooper8-protocol/redact"
)

// helmSlot allows one Helm operation at a time: charts are held in memory.
var helmSlot = make(chan struct{}, 1)

func acquireHelm() (func(), error) {
	select {
	case helmSlot <- struct{}{}:
		return func() { <-helmSlot }, nil
	default:
		return nil, errors.New("another Helm operation is running on this cluster; try again shortly")
	}
}

// crdDefined marks a kind only the chart's CRDs define, which cannot be dry-run yet.
const crdDefined = "its kind comes with the chart's CRDs; the API server checks it at install"

type releaseObject struct {
	protocol.HelmPlannedObject
	obj *unstructured.Unstructured
	gvr schema.GroupVersionResource
	// fatal: the cluster has no such kind and the chart does not define it.
	fatal bool
}

func helmInstall(ctx context.Context, _ kubernetes.Interface, p *protocol.CommandPayload, e *Executor) (string, error) {
	if err := protocol.CheckHelmParams(p.Action, p.Namespace, p.Name, p.Params, false); err != nil {
		return "", err
	}
	if _, err := protocol.ParseHelmValues(p.Manifest); err != nil {
		return "", err
	}
	if e.Helm == nil || e.Charts == nil {
		return "", errors.New("helm installs are not configured on this agent")
	}
	done, err := acquireHelm()
	if err != nil {
		return "", err
	}
	defer done()
	env, err := e.Helm(e.actorFor(p), p.Namespace)
	if err != nil {
		return "", err
	}

	hist, err := env.cfg.Releases.History(p.Name)
	switch {
	case err != nil && !errors.Is(err, driver.ErrReleaseNotFound):
		return "", fmt.Errorf("reading release %s/%s: %w", p.Namespace, p.Name, err)
	case len(hist) > 0 && p.Params[protocol.HelmExpectAbsent] == "true":
		return "", fmt.Errorf("%s: release %s/%s exists now", protocol.PreconditionFailed, p.Namespace, p.Name)
	case len(hist) > 0:
		return "", fmt.Errorf("release %s/%s exists already; uninstall it first (upgrades are not supported yet)", p.Namespace, p.Name)
	}

	data, err := e.Charts.Fetch(ctx, p.Params)
	if err != nil {
		return "", err
	}
	ch, err := loadChart(data, p.Params)
	if err != nil {
		return "", err
	}
	rel, err := renderChart(ctx, env, ch, p)
	if err != nil {
		return "", err
	}
	crds, crdKinds := chartCRDs(ch)
	objs, err := releaseObjects(env, rel, crdKinds, p.Namespace)
	if err != nil {
		return "", err
	}
	skipCRDs := p.Params[protocol.HelmSkipCRDs] == "true"
	if skipCRDs {
		crds = nil
	}
	if err := checkHelmScope(objs, crds, e.Policy, p.Namespace); err != nil {
		return "", err
	}
	report := &protocol.HelmReport{
		Release: p.Name, Namespace: p.Namespace, Chart: ch.Metadata.Name, Version: ch.Metadata.Version,
		AppVersion: ch.Metadata.AppVersion, ChartDigest: p.Params[protocol.HelmChartDigest],
		CRDs: crds, ObjectsDigest: objectsDigest(objs), Notes: notes(e, rel),
	}
	summary := func(r *release.Release) json.RawMessage {
		return releaseSummary(p.Namespace, p.Name, ch, p.Params[protocol.HelmChartDigest], r)
	}

	if p.DryRun {
		dryRunObjects(ctx, env, objs, e.redactor())
		report.Objects, report.Truncated = planned(objs)
		if err := refused(objs, actorName(e.actorFor(p))); err != nil {
			return "", err
		}
		res := protocol.MutationResult{
			Kind: protocol.HelmReleaseKind, DryRun: true, Before: json.RawMessage("null"), After: summary(nil),
			Message: fmt.Sprintf("would install chart %s %s as %s/%s: %d object(s)", ch.Metadata.Name, ch.Metadata.Version, p.Namespace, p.Name, len(objs)),
			Helm:    report,
		}
		return marshal(res)
	}

	if want := p.Params[protocol.HelmExpectObjects]; want != "" && want != report.ObjectsDigest {
		return "", fmt.Errorf("%s: the chart renders different objects than were approved; preflight again", protocol.PreconditionFailed)
	}
	report.Objects, report.Truncated = planned(objs)
	// Rendering mutates the chart, so install from a fresh copy.
	ch, err = loadChart(data, p.Params)
	if err != nil {
		return "", err
	}
	vals, _ := protocol.ParseHelmValues(p.Manifest)
	in := action.NewInstall(env.cfg)
	in.ReleaseName, in.Namespace = p.Name, p.Namespace
	in.SkipCRDs, in.DisableHooks = skipCRDs, p.Params[protocol.HelmDisableHooks] == "true"
	in.Wait, in.Timeout = false, helmTimeout(ctx)
	in.PostRenderer = scopeCheck{env: env, policy: e.Policy, namespace: p.Namespace, crdKinds: crdKinds}
	in.Description = "Install by kooper8"
	if id := planID(p.Plan); id != "" {
		in.Labels = map[string]string{"kooper8.dev/plan": id}
		in.Description = "Install by kooper8 plan " + id
	}
	out, err := in.RunWithContext(ctx, ch, vals)
	if err != nil {
		return "", fmt.Errorf("helm install: %s", scrub(e.redactor(), err.Error()))
	}
	report.Revision, report.Status = out.Version, out.Info.Status.String()
	res := protocol.MutationResult{
		Kind: protocol.HelmReleaseKind, Before: json.RawMessage("null"), After: summary(out),
		Message: fmt.Sprintf("installed chart %s %s as %s/%s (revision %d, %s)", ch.Metadata.Name, ch.Metadata.Version, p.Namespace, p.Name, out.Version, out.Info.Status),
		Helm:    report,
	}
	return marshal(res)
}

func helmUninstall(ctx context.Context, _ kubernetes.Interface, p *protocol.CommandPayload, e *Executor) (string, error) {
	if err := protocol.CheckHelmParams(p.Action, p.Namespace, p.Name, p.Params, false); err != nil {
		return "", err
	}
	if e.Helm == nil {
		return "", errors.New("helm is not configured on this agent")
	}
	done, err := acquireHelm()
	if err != nil {
		return "", err
	}
	defer done()
	env, err := e.Helm(e.actorFor(p), p.Namespace)
	if err != nil {
		return "", err
	}
	last, err := env.cfg.Releases.Last(p.Name)
	if errors.Is(err, driver.ErrReleaseNotFound) {
		return "", fmt.Errorf("release %s/%s not found", p.Namespace, p.Name)
	} else if err != nil {
		return "", fmt.Errorf("reading release %s/%s: %w", p.Namespace, p.Name, err)
	}
	if want := p.Params[protocol.HelmExpectRevision]; want != "" && want != strconv.Itoa(last.Version) {
		return "", fmt.Errorf("%s: release %s/%s is at revision %d now, not %s", protocol.PreconditionFailed, p.Namespace, p.Name, last.Version, want)
	}
	var ch *chart.Chart
	if last.Chart != nil {
		ch = last.Chart
	}
	objs, err := releaseObjects(env, &release.Release{Manifest: last.Manifest}, nil, p.Namespace)
	if err != nil {
		return "", err
	}
	report := &protocol.HelmReport{Release: p.Name, Namespace: p.Namespace, Revision: last.Version, Status: last.Info.Status.String()}
	if ch != nil && ch.Metadata != nil {
		report.Chart, report.Version, report.AppVersion = ch.Metadata.Name, ch.Metadata.Version, ch.Metadata.AppVersion
	}
	for _, o := range objs {
		if o.obj.GetAnnotations()["helm.sh/resource-policy"] == "keep" {
			report.Kept = append(report.Kept, o.HelmObject)
		}
	}
	before := releaseSummary(p.Namespace, p.Name, ch, "", last)

	if p.DryRun {
		dryRunDeletes(ctx, env, objs, e.redactor())
		report.Objects, report.Truncated = planned(objs)
		if err := refused(objs, actorName(e.actorFor(p))); err != nil {
			return "", err
		}
		return marshal(protocol.MutationResult{
			Kind: protocol.HelmReleaseKind, DryRun: true, Before: before, After: json.RawMessage("null"),
			Message: fmt.Sprintf("would uninstall release %s/%s (revision %d): %d object(s)", p.Namespace, p.Name, last.Version, len(objs)),
			Helm:    report,
		})
	}
	report.Objects, report.Truncated = planned(objs)
	un := action.NewUninstall(env.cfg)
	un.Wait, un.Timeout = false, helmTimeout(ctx)
	un.Description = "Uninstall by kooper8"
	if id := planID(p.Plan); id != "" {
		un.Description = "Uninstall by kooper8 plan " + id
	}
	res, err := un.Run(p.Name)
	if err != nil {
		return "", fmt.Errorf("helm uninstall: %s", scrub(e.redactor(), err.Error()))
	}
	msg := fmt.Sprintf("uninstalled release %s/%s", p.Namespace, p.Name)
	if res != nil && res.Info != "" {
		msg += ": " + scrub(e.redactor(), res.Info)
	}
	report.Status = "uninstalled"
	return marshal(protocol.MutationResult{
		Kind: protocol.HelmReleaseKind, Before: before, After: json.RawMessage("null"), Message: msg, Helm: report,
	})
}

func marshal(v any) (string, error) {
	b, err := json.Marshal(v)
	return string(b), err
}

// planID returns the id from a plan's "id:hash".
func planID(plan string) string {
	id, _, _ := strings.Cut(plan, ":")
	return id
}

// helmTimeout leaves 5s of the command's deadline to send the answer.
func helmTimeout(ctx context.Context) time.Duration {
	d := 60 * time.Second
	if dl, ok := ctx.Deadline(); ok {
		d = time.Until(dl) - 5*time.Second
	}
	return max(d, 5*time.Second)
}

func loadChart(data []byte, params map[string]string) (*chart.Chart, error) {
	ch, err := loader.LoadArchive(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("loading the chart: %w", err)
	}
	switch md := ch.Metadata; {
	case md.Name != params[protocol.HelmChart]:
		return nil, fmt.Errorf("the archive is chart %q, not %q", md.Name, params[protocol.HelmChart])
	case strings.TrimPrefix(md.Version, "v") != strings.TrimPrefix(params[protocol.HelmVersion], "v"):
		return nil, fmt.Errorf("the archive is version %s, not %s", md.Version, params[protocol.HelmVersion])
	case md.Type == "library":
		return nil, errors.New("a library chart cannot be installed")
	}
	return ch, nil
}

// renderChart renders like `helm template`, so kinds from the chart's own CRDs
// render before they are installed; `lookup` finds nothing.
func renderChart(ctx context.Context, env *helmEnv, ch *chart.Chart, p *protocol.CommandPayload) (*release.Release, error) {
	kv, vs, err := env.caps()
	if err != nil {
		return nil, err
	}
	vals, err := protocol.ParseHelmValues(p.Manifest)
	if err != nil {
		return nil, err
	}
	mem := driver.NewMemory()
	mem.SetNamespace(p.Namespace)
	rc := &action.Configuration{
		Releases:     storage.Init(mem),
		KubeClient:   &kubefake.PrintingKubeClient{Out: io.Discard},
		Capabilities: chartutil.DefaultCapabilities,
		Log:          func(string, ...any) {},
	}
	in := action.NewInstall(rc)
	in.ClientOnly, in.DryRun = true, true
	in.ReleaseName, in.Namespace = p.Name, p.Namespace
	in.KubeVersion, in.APIVersions = kv, vs
	in.SkipCRDs, in.DisableHooks = p.Params[protocol.HelmSkipCRDs] == "true", p.Params[protocol.HelmDisableHooks] == "true"
	rel, err := in.RunWithContext(ctx, ch, vals)
	if err != nil {
		return nil, fmt.Errorf("rendering the chart: %w", err)
	}
	return rel, nil
}

// chartCRDs returns the CRD names a chart installs and, per kind, whether it is cluster-scoped.
func chartCRDs(ch *chart.Chart) ([]string, map[schema.GroupKind]bool) {
	var names []string
	kinds := map[schema.GroupKind]bool{}
	for _, c := range ch.CRDObjects() {
		for _, doc := range releaseutil.SplitManifests(string(c.File.Data)) {
			var crd struct {
				Metadata struct {
					Name string `json:"name"`
				} `json:"metadata"`
				Spec struct {
					Group string `json:"group"`
					Scope string `json:"scope"`
					Names struct {
						Kind string `json:"kind"`
					} `json:"names"`
				} `json:"spec"`
			}
			if yaml.Unmarshal([]byte(doc), &crd) != nil || crd.Metadata.Name == "" {
				continue
			}
			names = append(names, crd.Metadata.Name)
			kinds[schema.GroupKind{Group: crd.Spec.Group, Kind: crd.Spec.Names.Kind}] = crd.Spec.Scope == "Cluster"
		}
	}
	sort.Strings(names)
	return names, kinds
}

// releaseObjects decodes a release's objects, hooks included, with their resource and scope.
func releaseObjects(env *helmEnv, rel *release.Release, crdKinds map[schema.GroupKind]bool, namespace string) ([]releaseObject, error) {
	var out []releaseObject
	add := func(manifest, hook string) error {
		for _, doc := range sortedDocs(manifest) {
			u := &unstructured.Unstructured{}
			if err := yaml.Unmarshal([]byte(doc), &u.Object); err != nil {
				return fmt.Errorf("decoding a rendered object: %w", err)
			}
			if len(u.Object) == 0 || u.GetKind() == "" {
				continue
			}
			o := releaseObject{obj: u}
			o.APIVersion, o.Kind, o.Name, o.Hook = u.GetAPIVersion(), u.GetKind(), u.GetName(), hook
			gvk := u.GroupVersionKind()
			m, err := env.mapper.RESTMapping(gvk.GroupKind(), gvk.Version)
			switch {
			case err == nil:
				o.gvr = m.Resource
				o.ClusterScoped = m.Scope.Name() == meta.RESTScopeNameRoot
			case meta.IsNoMatchError(err):
				cluster, defined := crdKinds[gvk.GroupKind()]
				if defined {
					o.ClusterScoped, o.Error = cluster, crdDefined
				} else {
					o.Error, o.fatal = fmt.Sprintf("the cluster has no %s (%s)", o.Kind, o.APIVersion), true
				}
			default:
				return fmt.Errorf("resolving %s: %w", o.Kind, err)
			}
			if o.ClusterScoped {
				u.SetNamespace("")
			} else if u.GetNamespace() == "" {
				u.SetNamespace(namespace)
			}
			o.Namespace = u.GetNamespace()
			out = append(out, o)
		}
		return nil
	}
	if err := add(rel.Manifest, ""); err != nil {
		return nil, err
	}
	for _, h := range rel.Hooks {
		events := make([]string, 0, len(h.Events))
		for _, ev := range h.Events {
			events = append(events, string(ev))
		}
		if err := add(h.Manifest, strings.Join(events, ",")); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func sortedDocs(manifest string) []string {
	m := releaseutil.SplitManifests(manifest)
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	num := func(k string) int { n, _ := strconv.Atoi(strings.TrimPrefix(k, "manifest-")); return n }
	sort.Slice(keys, func(i, j int) bool { return num(keys[i]) < num(keys[j]) })
	out := make([]string, len(keys))
	for i, k := range keys {
		out[i] = m[k]
	}
	return out
}

// checkHelmScope keeps every object in the release's namespace, and refuses
// cluster-scoped objects unless allowed. The person's RBAC applies on top.
func checkHelmScope(objs []releaseObject, crds []string, pol Policy, namespace string) error {
	for _, o := range objs {
		if o.fatal {
			return errors.New(o.Error)
		}
		switch {
		case o.ClusterScoped && !pol.HelmAllowClusterScoped:
			return fmt.Errorf("the chart creates cluster-scoped %s %q; this cluster allows only namespaced objects (HELM_ALLOW_CLUSTER_SCOPED=false)", o.Kind, o.Name)
		case !o.ClusterScoped && o.Namespace != namespace:
			return fmt.Errorf("the chart puts %s %q in namespace %q; an install may only create objects in its own namespace, %q", o.Kind, o.Name, o.Namespace, namespace)
		}
	}
	if len(crds) > 0 && !pol.HelmAllowClusterScoped {
		return fmt.Errorf("the chart installs %d CustomResourceDefinition(s); this cluster allows only namespaced objects (install them first and skip CRDs, or allow cluster-scoped objects)", len(crds))
	}
	return nil
}

// testOnly reports whether an object is only a `helm test` hook. Installs,
// upgrades and rollbacks never create those, and charts often give them random
// names, so the digests of what was approved leave them out.
func (o *releaseObject) testOnly() bool { return o.Hook == string(release.HookTest) }

func objectsDigest(objs []releaseObject) string {
	lines := make([]string, 0, len(objs))
	for _, o := range objs {
		if o.testOnly() {
			continue
		}
		lines = append(lines, strings.Join([]string{o.APIVersion, o.Kind, o.Namespace, o.Name, o.Hook}, "|"))
	}
	sort.Strings(lines)
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func planned(objs []releaseObject) ([]protocol.HelmPlannedObject, bool) {
	out := make([]protocol.HelmPlannedObject, 0, min(len(objs), protocol.MaxHelmObjects))
	for i, o := range objs {
		if i == protocol.MaxHelmObjects {
			return out, true
		}
		out = append(out, o.HelmPlannedObject)
	}
	return out, false
}

func (o *releaseObject) client(dyn dynamic.Interface) dynamic.ResourceInterface {
	if o.ClusterScoped {
		return dyn.Resource(o.gvr)
	}
	return dyn.Resource(o.gvr).Namespace(o.Namespace)
}

// dryRunObjects dry-runs each create as the person: RBAC, admission and validation answer.
func dryRunObjects(ctx context.Context, env *helmEnv, objs []releaseObject, r *redact.Redactor) {
	each(objs, func(o *releaseObject) {
		if o.gvr.Resource == "" {
			return
		}
		_, err := o.client(env.dyn).Create(ctx, o.obj.DeepCopy(), metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}, FieldManager: "helm"})
		switch {
		case err == nil:
			o.Verified = true
		case apierrors.IsAlreadyExists(err):
			o.Exists, o.Error = true, "exists already, outside this release"
		default:
			o.Error = scrub(r, err.Error())
		}
	})
}

func dryRunDeletes(ctx context.Context, env *helmEnv, objs []releaseObject, r *redact.Redactor) {
	each(objs, func(o *releaseObject) {
		if o.gvr.Resource == "" {
			o.Error, o.fatal = "", false
			return
		}
		err := o.client(env.dyn).Delete(ctx, o.Name, metav1.DeleteOptions{DryRun: []string{metav1.DryRunAll}})
		switch {
		case err == nil:
			o.Verified = true
		case apierrors.IsNotFound(err):
		default:
			o.Error = scrub(r, err.Error())
		}
	})
}

func each(objs []releaseObject, f func(*releaseObject)) {
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for i := range objs {
		wg.Add(1)
		sem <- struct{}{}
		go func(o *releaseObject) {
			defer func() { <-sem; wg.Done() }()
			f(o)
		}(&objs[i])
	}
	wg.Wait()
}

func refused(objs []releaseObject, actor string) error {
	var bad []string
	for _, o := range objs {
		if o.Exists || (o.Error != "" && o.Error != crdDefined) {
			bad = append(bad, fmt.Sprintf("%s %s: %s", o.Kind, o.Name, o.Error))
		}
	}
	if len(bad) == 0 {
		return nil
	}
	who := "the dry run"
	if actor != "" {
		who = "the dry run as " + actor
	}
	more := ""
	if len(bad) > 5 {
		more = fmt.Sprintf(" (and %d more)", len(bad)-5)
		bad = bad[:5]
	}
	return fmt.Errorf("%s refused %d object(s): %s%s", who, len(bad), strings.Join(bad, "; "), more)
}

func notes(e *Executor, rel *release.Release) string {
	if rel.Info == nil || rel.Info.Notes == "" {
		return ""
	}
	n := scrub(e.redactor(), rel.Info.Notes)
	if len(n) > protocol.MaxHelmNotesBytes {
		n = n[:protocol.MaxHelmNotesBytes] + "\n…"
	}
	return n
}

// releaseSummary describes a release for plans; nil rel means about to be installed.
func releaseSummary(namespace, name string, ch *chart.Chart, digest string, rel *release.Release) json.RawMessage {
	s := map[string]any{"namespace": namespace, "name": name, "release": name}
	if ch != nil && ch.Metadata != nil {
		s["chart"], s["version"], s["appVersion"] = ch.Metadata.Name, ch.Metadata.Version, ch.Metadata.AppVersion
	}
	if digest != "" {
		s["chartDigest"] = digest
	}
	if rel == nil {
		s["status"], s["revision"] = release.StatusPendingInstall.String(), 1
	} else {
		s["revision"] = rel.Version
		if rel.Info != nil {
			s["status"] = rel.Info.Status.String()
		}
	}
	b, _ := json.Marshal(s)
	return b
}

func scrub(r *redact.Redactor, s string) string {
	out, _ := r.Text(s)
	return out
}

var (
	defaultRedactorOnce sync.Once
	defaultRedactor     *redact.Redactor
)

func (e *Executor) redactor() *redact.Redactor {
	if e.Redactor != nil {
		return e.Redactor
	}
	defaultRedactorOnce.Do(func() { defaultRedactor, _ = redact.New(nil) })
	return defaultRedactor
}
