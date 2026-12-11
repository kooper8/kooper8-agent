package commands

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"sort"
	"strconv"
	"strings"

	"helm.sh/helm/v3/pkg/action"
	"helm.sh/helm/v3/pkg/chart"
	"helm.sh/helm/v3/pkg/chartutil"
	kubefake "helm.sh/helm/v3/pkg/kube/fake"
	"helm.sh/helm/v3/pkg/release"
	"helm.sh/helm/v3/pkg/storage"
	"helm.sh/helm/v3/pkg/storage/driver"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"

	"github.com/oper8-live/oper8-protocol/protocol"
	"github.com/oper8-live/oper8-protocol/redact"
)

// maxValuesChanged bounds HelmReport.ValuesChanged.
const maxValuesChanged = 100

func helmUpgrade(ctx context.Context, _ kubernetes.Interface, p *protocol.CommandPayload, e *Executor) (string, error) {
	if err := protocol.CheckHelmParams(p.Action, p.Namespace, p.Name, p.Params, false); err != nil {
		return "", err
	}
	vals, err := protocol.ParseHelmValues(p.Manifest)
	if err != nil {
		return "", err
	}
	newChart := p.Params[protocol.HelmChart] != ""
	if e.Helm == nil || (newChart && e.Charts == nil) {
		return "", errors.New("helm upgrades are not configured on this agent")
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
		return "", fmt.Errorf("release %s/%s not found; install it instead", p.Namespace, p.Name)
	} else if err != nil {
		return "", fmt.Errorf("reading release %s/%s: %w", p.Namespace, p.Name, err)
	}
	if want := p.Params[protocol.HelmExpectRevision]; want != "" && want != strconv.Itoa(last.Version) {
		return "", fmt.Errorf("%s: release %s/%s is at revision %d now, not %s", protocol.PreconditionFailed, p.Namespace, p.Name, last.Version, want)
	}
	if last.Info != nil && last.Info.Status.IsPending() {
		return "", fmt.Errorf("release %s/%s is %s: another Helm operation is in progress", p.Namespace, p.Name, last.Info.Status)
	}
	// The release an upgrade starts from, as Helm picks it: the deployed
	// one, else a failed or superseded last one.
	current := last
	if last.Info == nil || last.Info.Status != release.StatusDeployed {
		if d, err := env.cfg.Releases.Deployed(p.Name); err == nil {
			current = d
		}
	}

	// The chart: a new one, fetched and checked, or the release's own. Each
	// use gets a fresh copy: rendering changes a chart in place.
	var data []byte
	if newChart {
		if data, err = e.Charts.Fetch(ctx, p.Params); err != nil {
			return "", err
		}
	}
	loadUpgradeChart := func() (*chart.Chart, error) {
		if newChart {
			return loadChart(data, p.Params)
		}
		r, err := env.cfg.Releases.Get(p.Name, current.Version)
		if err != nil {
			return nil, fmt.Errorf("reading release %s/%s: %w", p.Namespace, p.Name, err)
		}
		if r.Chart == nil || r.Chart.Metadata == nil {
			return nil, errors.New("the release does not hold its chart; upgrade it with a chart from a repository")
		}
		return r.Chart, nil
	}
	ch, err := loadUpgradeChart()
	if err != nil {
		return "", err
	}
	reuse := p.Params[protocol.HelmReuseValues] == "true"
	disableHooks := p.Params[protocol.HelmDisableHooks] == "true"

	rel, err := renderUpgrade(ctx, env, last, current, ch, vals, p.Namespace, reuse, disableHooks)
	if err != nil {
		return "", err
	}
	objs, err := upgradeObjects(env, current, rel, p.Namespace)
	if err != nil {
		return "", err
	}
	if err := checkHelmScope(objs, nil, e.Policy, p.Namespace); err != nil {
		return "", err
	}
	report := &protocol.HelmReport{
		Release: p.Name, Namespace: p.Namespace, Chart: ch.Metadata.Name, Version: ch.Metadata.Version,
		AppVersion: ch.Metadata.AppVersion, ChartDigest: p.Params[protocol.HelmChartDigest],
		ObjectsDigest: upgradeDigest(objs), Notes: notes(e, rel),
		Revision: last.Version + 1, PreviousRevision: last.Version,
		ValuesChanged: valuesChanged(current.Config, rel.Config),
	}
	if c := current.Chart; c != nil && c.Metadata != nil {
		report.PreviousChart, report.PreviousVersion = c.Metadata.Name, c.Metadata.Version
	}
	before := releaseSummary(p.Namespace, p.Name, current.Chart, "", last)

	if p.DryRun {
		dryRunUpgrade(ctx, env, objs, p.Name, p.Namespace, e.redactor())
		report.Objects, report.Truncated = planned(objs)
		if err := refused(objs, actorName(e.actorFor(p))); err != nil {
			return "", err
		}
		return marshal(protocol.MutationResult{
			Kind: protocol.HelmReleaseKind, DryRun: true, Before: before,
			After:   releaseSummary(p.Namespace, p.Name, ch, p.Params[protocol.HelmChartDigest], rel),
			Message: upgradeMessage("would upgrade", p, current, ch, objs),
			Helm:    report,
		})
	}

	// What runs is what was approved: the same changes to the same objects.
	if want := p.Params[protocol.HelmExpectObjects]; want != "" && want != report.ObjectsDigest {
		return "", fmt.Errorf("%s: the upgrade renders different objects than were approved; preflight again", protocol.PreconditionFailed)
	}
	report.Objects, report.Truncated = planned(objs)
	if ch, err = loadUpgradeChart(); err != nil {
		return "", err
	}
	up := action.NewUpgrade(env.cfg)
	up.Namespace, up.DisableHooks = p.Namespace, disableHooks
	setValuesMode(up, reuse)
	up.Wait, up.Timeout = false, helmTimeout(ctx)
	up.Description = "Upgrade by oper8"
	if id := planID(p.Plan); id != "" {
		up.Labels = map[string]string{"oper8.dev/plan": id}
		up.Description = "Upgrade by oper8 plan " + id
	}
	out, err := up.RunWithContext(ctx, p.Name, ch, vals)
	if err != nil {
		return "", fmt.Errorf("helm upgrade: %s", scrub(e.redactor(), err.Error()))
	}
	report.Revision, report.Status = out.Version, out.Info.Status.String()
	msg := upgradeMessage("upgraded", p, current, ch, objs) + fmt.Sprintf(" (revision %d, %s)", out.Version, out.Info.Status)
	return marshal(protocol.MutationResult{
		Kind: protocol.HelmReleaseKind, Before: before,
		After: releaseSummary(p.Namespace, p.Name, ch, p.Params[protocol.HelmChartDigest], out), Message: msg, Helm: report,
	})
}

// setValuesMode: reuse merges the new values over the release's current
// ones, on the new chart's defaults; otherwise the new values replace them.
func setValuesMode(up *action.Upgrade, reuse bool) {
	up.ResetThenReuseValues, up.ResetValues = reuse, !reuse
}

func upgradeMessage(verb string, p *protocol.CommandPayload, current *release.Release, ch *chart.Chart, objs []releaseObject) string {
	n := map[string]int{}
	for _, o := range objs {
		n[o.Change]++
	}
	from := ""
	if c := current.Chart; c != nil && c.Metadata != nil && c.Metadata.Version != ch.Metadata.Version {
		from = fmt.Sprintf(" from chart %s %s", c.Metadata.Name, c.Metadata.Version)
	}
	return fmt.Sprintf("%s release %s/%s%s to chart %s %s: %d to create, %d to update, %d to delete",
		verb, p.Namespace, p.Name, from, ch.Metadata.Name, ch.Metadata.Version,
		n[protocol.HelmChangeCreate], n[protocol.HelmChangeUpdate], n[protocol.HelmChangeDelete])
}

// renderUpgrade renders the upgrade without the API server: Helm's own
// upgrade, as a client-side dry run, over an in-memory copy of the
// release, for the cluster's version and APIs. Its `lookup` calls find
// nothing.
func renderUpgrade(ctx context.Context, env *helmEnv, last, current *release.Release, ch *chart.Chart, vals map[string]any,
	namespace string, reuse, disableHooks bool) (*release.Release, error) {
	kv, vs, err := env.caps()
	if err != nil {
		return nil, err
	}
	mem := driver.NewMemory()
	mem.SetNamespace(namespace)
	store := storage.Init(mem)
	for _, r := range []*release.Release{current, last} {
		if err := store.Create(r); err != nil && !errors.Is(err, driver.ErrReleaseExists) {
			return nil, fmt.Errorf("staging the release: %w", err)
		}
	}
	caps := *chartutil.DefaultCapabilities
	caps.KubeVersion, caps.APIVersions = *kv, vs
	rc := &action.Configuration{
		Releases:     store,
		KubeClient:   &kubefake.PrintingKubeClient{Out: io.Discard},
		Capabilities: &caps,
		Log:          func(string, ...any) {},
	}
	up := action.NewUpgrade(rc)
	up.Namespace, up.DryRun, up.DryRunOption, up.DisableHooks = namespace, true, "client", disableHooks
	setValuesMode(up, reuse)
	rel, err := up.RunWithContext(ctx, current.Name, ch, vals)
	if err != nil {
		return nil, fmt.Errorf("rendering the upgrade: %w", err)
	}
	return rel, nil
}

// upgradeObjects are the upgrade's changes: each object it renders (to
// create, or to update when the release has it already), and each object
// the release has that it no longer renders (to delete, unless Helm keeps
// it). Hooks run on their own terms and are listed without a change.
func upgradeObjects(env *helmEnv, current, rel *release.Release, namespace string) ([]releaseObject, error) {
	next, err := releaseObjects(env, rel, nil, namespace)
	if err != nil {
		return nil, err
	}
	prev, err := releaseObjects(env, &release.Release{Manifest: current.Manifest}, nil, namespace)
	if err != nil {
		return nil, err
	}
	had := map[string]bool{}
	for _, o := range prev {
		had[objectKey(&o)] = true
	}
	kept := map[string]bool{}
	for i := range next {
		o := &next[i]
		switch {
		case o.Hook != "":
		case had[objectKey(o)]:
			o.Change = protocol.HelmChangeUpdate
		default:
			o.Change = protocol.HelmChangeCreate
		}
		if o.Hook == "" {
			kept[objectKey(o)] = true
		}
	}
	for _, o := range prev {
		if kept[objectKey(&o)] || o.obj.GetAnnotations()["helm.sh/resource-policy"] == "keep" {
			continue
		}
		o.Change, o.Error, o.fatal = protocol.HelmChangeDelete, "", false // a kind that is gone has nothing to delete
		next = append(next, o)
	}
	return next, nil
}

func objectKey(o *releaseObject) string {
	return strings.Join([]string{o.obj.GroupVersionKind().Group, o.Kind, o.Namespace, o.Name}, "|")
}

// upgradeDigest identifies an upgrade's changes (objectsDigest, with what
// happens to each).
func upgradeDigest(objs []releaseObject) string {
	lines := make([]string, 0, len(objs))
	for _, o := range objs {
		lines = append(lines, strings.Join([]string{o.APIVersion, o.Kind, o.Namespace, o.Name, o.Hook, o.Change}, "|"))
	}
	sort.Strings(lines)
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// dryRunUpgrade dry-runs each change server-side, as the person: a create,
// a merge patch of the rendered object (Helm patches what it keeps), or a
// delete. An object to create that exists already is adopted when it
// carries this release's ownership annotations, as Helm does; otherwise
// the upgrade would fail on it.
func dryRunUpgrade(ctx context.Context, env *helmEnv, objs []releaseObject, name, namespace string, r *redact.Redactor) {
	dry := []string{metav1.DryRunAll}
	patch := func(o *releaseObject) error {
		body, err := json.Marshal(o.obj.Object)
		if err != nil {
			return err
		}
		_, err = o.client(env.dyn).Patch(ctx, o.Name, types.MergePatchType, body, metav1.PatchOptions{DryRun: dry, FieldManager: "helm"})
		return err
	}
	create := func(o *releaseObject) error {
		_, err := o.client(env.dyn).Create(ctx, o.obj.DeepCopy(), metav1.CreateOptions{DryRun: dry, FieldManager: "helm"})
		return err
	}
	each(objs, func(o *releaseObject) {
		if o.gvr.Resource == "" || o.Hook != "" {
			return // a kind that is gone (delete), or a hook
		}
		var err error
		switch o.Change {
		case protocol.HelmChangeDelete:
			err = o.client(env.dyn).Delete(ctx, o.Name, metav1.DeleteOptions{DryRun: dry})
			if apierrors.IsNotFound(err) {
				err = nil // gone already: Helm skips it
			}
		case protocol.HelmChangeUpdate:
			if err = patch(o); apierrors.IsNotFound(err) {
				err = create(o) // deleted by hand: Helm creates it again
			}
		default:
			err = create(o)
			if apierrors.IsAlreadyExists(err) {
				live, gerr := o.client(env.dyn).Get(ctx, o.Name, metav1.GetOptions{})
				a := map[string]string{}
				if gerr == nil {
					a = live.GetAnnotations()
				}
				if a["meta.helm.sh/release-name"] != name || a["meta.helm.sh/release-namespace"] != namespace {
					o.Exists, o.Error = true, "exists already, outside this release"
					return
				}
				err = patch(o)
			}
		}
		if err != nil {
			o.Error = scrub(r, err.Error())
			return
		}
		o.Verified = true
	})
}

// valuesChanged are the dotted paths of the user-supplied values that
// differ between two releases' configs, sorted and bounded.
func valuesChanged(before, after map[string]any) []string {
	a, b := map[string]any{}, map[string]any{}
	flatten("", before, a)
	flatten("", after, b)
	var out []string
	for k, v := range a {
		if w, ok := b[k]; !ok || !reflect.DeepEqual(norm(v), norm(w)) {
			out = append(out, k)
		}
	}
	for k := range b {
		if _, ok := a[k]; !ok {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	if len(out) > maxValuesChanged {
		out = append(out[:maxValuesChanged], fmt.Sprintf("… and %d more", len(out)-maxValuesChanged))
	}
	return out
}

func flatten(prefix string, m map[string]any, out map[string]any) {
	for k, v := range m {
		path := k
		if prefix != "" {
			path = prefix + "." + k
		}
		if sub, ok := v.(map[string]any); ok && len(sub) > 0 {
			flatten(path, sub, out)
			continue
		}
		out[path] = v
	}
}

// norm makes values from JSON (json.Number) and from a release (float64,
// int) compare by what they say.
func norm(v any) any {
	b, err := json.Marshal(v)
	if err != nil {
		return v
	}
	return string(b)
}
