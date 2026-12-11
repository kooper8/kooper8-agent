package commands

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"helm.sh/helm/v3/pkg/action"
	"helm.sh/helm/v3/pkg/release"
	"helm.sh/helm/v3/pkg/storage/driver"
	"k8s.io/client-go/kubernetes"

	"github.com/oper8-live/oper8-protocol/protocol"
)

// helmRollback rolls a release back to an earlier revision. Helm does not
// render anything for it: it re-applies that revision's stored chart,
// values and manifest as a new revision, so the dry run compares the two
// manifests and dry-runs each change as the person, as an upgrade's does.
func helmRollback(ctx context.Context, _ kubernetes.Interface, p *protocol.CommandPayload, e *Executor) (string, error) {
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
	if last.Info != nil && last.Info.Status.IsPending() {
		return "", fmt.Errorf("release %s/%s is %s: another Helm operation is in progress", p.Namespace, p.Name, last.Info.Status)
	}
	to := last.Version - 1
	if v := p.Params[protocol.HelmToRevision]; v != "" {
		to, _ = strconv.Atoi(v)
	}
	switch {
	case to < 1:
		return "", fmt.Errorf("release %s/%s has no revision before %d to roll back to", p.Namespace, p.Name, last.Version)
	case to == last.Version:
		return "", fmt.Errorf("release %s/%s is at revision %d already", p.Namespace, p.Name, to)
	}
	target, err := env.cfg.Releases.Get(p.Name, to)
	if errors.Is(err, driver.ErrReleaseNotFound) {
		return "", fmt.Errorf("release %s/%s has no revision %d (Helm keeps a limited history)", p.Namespace, p.Name, to)
	} else if err != nil {
		return "", fmt.Errorf("reading revision %d of %s/%s: %w", to, p.Namespace, p.Name, err)
	}

	objs, err := upgradeObjects(env, last, target, p.Namespace)
	if err != nil {
		return "", err
	}
	if err := checkHelmScope(objs, nil, e.Policy, p.Namespace); err != nil {
		return "", err
	}
	report := &protocol.HelmReport{
		Release: p.Name, Namespace: p.Namespace, ObjectsDigest: upgradeDigest(objs),
		Revision: last.Version + 1, PreviousRevision: last.Version, RollbackTo: to,
		ValuesChanged: valuesChanged(last.Config, target.Config),
	}
	if c := target.Chart; c != nil && c.Metadata != nil {
		report.Chart, report.Version, report.AppVersion = c.Metadata.Name, c.Metadata.Version, c.Metadata.AppVersion
	}
	if c := last.Chart; c != nil && c.Metadata != nil {
		report.PreviousChart, report.PreviousVersion = c.Metadata.Name, c.Metadata.Version
	}
	before := releaseSummary(p.Namespace, p.Name, last.Chart, "", last)
	msg := func(verb string) string {
		n := map[string]int{}
		for _, o := range objs {
			n[o.Change]++
		}
		return fmt.Sprintf("%s release %s/%s from revision %d to revision %d: %d to create, %d to update, %d to delete",
			verb, p.Namespace, p.Name, last.Version, to,
			n[protocol.HelmChangeCreate], n[protocol.HelmChangeUpdate], n[protocol.HelmChangeDelete])
	}

	if p.DryRun {
		dryRunUpgrade(ctx, env, objs, p.Name, p.Namespace, e.redactor())
		report.Objects, report.Truncated = planned(objs)
		if err := refused(objs, actorName(e.actorFor(p))); err != nil {
			return "", err
		}
		next := &release.Release{Version: last.Version + 1, Info: &release.Info{Status: release.StatusPendingRollback}}
		return marshal(protocol.MutationResult{
			Kind: protocol.HelmReleaseKind, DryRun: true, Before: before,
			After: releaseSummary(p.Namespace, p.Name, target.Chart, "", next), Message: msg("would roll back"), Helm: report,
		})
	}

	// What runs is what was approved: the same changes to the same objects.
	if want := p.Params[protocol.HelmExpectObjects]; want != "" && want != report.ObjectsDigest {
		return "", fmt.Errorf("%s: the rollback makes different changes than were approved; preflight again", protocol.PreconditionFailed)
	}
	report.Objects, report.Truncated = planned(objs)
	rb := action.NewRollback(env.cfg)
	rb.Version, rb.DisableHooks = to, p.Params[protocol.HelmDisableHooks] == "true"
	rb.Wait, rb.Timeout = false, helmTimeout(ctx)
	if err := rb.Run(p.Name); err != nil {
		return "", fmt.Errorf("helm rollback: %s", scrub(e.redactor(), err.Error()))
	}
	out, err := env.cfg.Releases.Last(p.Name)
	if err != nil {
		return "", fmt.Errorf("reading release %s/%s after the rollback: %w", p.Namespace, p.Name, err)
	}
	report.Revision, report.Status = out.Version, out.Info.Status.String()
	return marshal(protocol.MutationResult{
		Kind: protocol.HelmReleaseKind, Before: before, After: releaseSummary(p.Namespace, p.Name, out.Chart, "", out),
		Message: msg("rolled back") + fmt.Sprintf(" (revision %d, %s)", out.Version, out.Info.Status), Helm: report,
	})
}
