package commands

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/kooper8/kooper8-agent/internal/metrics"
	"github.com/kooper8/kooper8-protocol/protocol"
	"github.com/kooper8/kooper8-protocol/redact"
)

const fieldManager = "kooper8"

const (
	TierReadMeta = "read-meta"
	TierReadLogs = "read-logs"
	TierWrite    = "write"
)

const defaultCommandTimeout = 30 * time.Second

// handler runs one allowlisted action. There is deliberately no exec and no
// arbitrary-API relay: that would make the agent a remote root shell.
type handler struct {
	tier          string
	clusterScoped bool
	// contract actions take dryRun, a resourceVersion precondition and a plan.
	contract bool
	// asAgent actions run as the agent's ServiceAccount even under impersonation.
	asAgent bool
	timeout time.Duration
	run     func(ctx context.Context, c kubernetes.Interface, p *protocol.CommandPayload, e *Executor) (string, error)
}

var actions = func() map[string]handler {
	m := map[string]handler{
		protocol.ActionReadLogs:      {tier: TierReadLogs, run: readLogs},
		protocol.ActionAPIUsage:      {tier: TierReadMeta, clusterScoped: true, asAgent: true, run: apiUsage},
		protocol.ActionVulnReports:   {tier: TierReadMeta, clusterScoped: true, asAgent: true, run: vulnReports},
		protocol.ActionHelmHistory:   {tier: TierReadMeta, asAgent: true, run: helmHistory},
		protocol.ActionApplyManifest: {tier: protocol.TierApply, contract: true, run: applyManifest},
		protocol.ActionDebugPod:      {tier: protocol.TierDebug, contract: true, run: debugPod},
		protocol.ActionEndDebug:      {tier: protocol.TierDebug, contract: true, run: endDebug},
		protocol.ActionHelmInstall:   {tier: protocol.TierHelm, contract: true, timeout: 120 * time.Second, run: helmInstall},
		protocol.ActionHelmUninstall: {tier: protocol.TierHelm, contract: true, timeout: 60 * time.Second, run: helmUninstall},
		protocol.ActionHelmUpgrade:   {tier: protocol.TierHelm, contract: true, timeout: 120 * time.Second, run: helmUpgrade},
		protocol.ActionHelmRollback:  {tier: protocol.TierHelm, contract: true, timeout: 120 * time.Second, run: helmRollback},
	}
	for name, mu := range mutations {
		m[name] = handler{tier: TierWrite, clusterScoped: mu.clusterScoped, contract: true, run: mu.run}
	}
	return m
}()

func ActionNames() []string {
	names := make([]string, 0, len(actions))
	for n := range actions {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}

// Policy is what the installer enabled. An empty namespace list means any namespace.
type Policy struct {
	EnableWrite            bool
	EnableApply            bool
	EnableDebug            bool
	DebugImages            []string
	DebugMaxMinutes        int
	DebugNamespaces        []string
	EnableLogs             bool
	EnableHelmHistory      bool
	EnableHelm             bool
	HelmNamespaces         []string
	HelmAllowClusterScoped bool
	ImpersonateActors      bool
	WriteNamespaces        []string
	LogNamespaces          []string
	MaxReplicas            int32
}

func (p Policy) Tiers() []string {
	t := []string{TierReadMeta}
	if p.EnableLogs {
		t = append(t, TierReadLogs)
	}
	if p.EnableWrite {
		t = append(t, TierWrite)
		if p.EnableApply {
			t = append(t, protocol.TierApply)
		}
		if p.EnableDebug && !p.ImpersonateActors {
			t = append(t, protocol.TierDebug)
		}
		if p.EnableHelm && p.ImpersonateActors {
			t = append(t, protocol.TierHelm)
		}
	}
	return t
}

// ClientFactory returns the client a command runs with: under impersonation,
// one acting as the requesting person, so the cluster's own RBAC decides.
type ClientFactory func(actor *protocol.Actor) (kubernetes.Interface, error)

type Executor struct {
	Verifier *Verifier
	Policy   Policy
	Clients  ClientFactory
	Redactor *redact.Redactor
	Log      *slog.Logger
	Helm     HelmFactory
	Charts   ChartFetcher
	// Leader, when set, must report true for a command to run: with several
	// replicas only the lease holder executes.
	Leader func() bool
	// Journal, when set, records each command before it runs (and refuses it
	// if that fails), so a new leader neither replays nor loses it.
	Journal Journal
}

// unverifiedID is the command ID a refused command claims, for routing
// its refusal only: empty when the payload does not decode or the ID is
// not a short token.
func unverifiedID(sc protocol.SignedCommand) string {
	raw, err := base64.StdEncoding.DecodeString(sc.Payload)
	if err != nil || len(raw) > 1<<20 {
		return ""
	}
	var p struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(raw, &p) != nil || len(p.ID) > 128 {
		return ""
	}
	for _, r := range p.ID {
		if !(r == '-' || r == '_' || r == ':' || r == '.' || '0' <= r && r <= '9' || 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z') {
			return ""
		}
	}
	return p.ID
}

// Handle always returns a result: a panicking handler must not take down the agent.
func (e *Executor) Handle(ctx context.Context, sc protocol.SignedCommand) (res protocol.CommandResult) {
	action := "unknown"
	defer func() { metrics.Commands.WithLabelValues(action, outcome(res)).Inc() }()
	defer func() {
		if r := recover(); r != nil {
			e.Log.Error("command handler panicked", "panic", fmt.Sprint(r))
			res.OK, res.Output, res.Error = false, "", "internal agent error"
		}
	}()
	p, err := e.Verifier.Verify(sc)
	if err != nil {
		id := unverifiedID(sc)
		e.Log.Warn("rejected command", "reason", err.Error(), "claimedId", id)
		// The ID routes the refusal to the waiting caller; without it the
		// control plane only sees a timeout. It is never trusted otherwise.
		return protocol.CommandResult{ID: id, Error: "rejected: " + err.Error()}
	}
	res.ID = p.ID
	if _, known := actions[p.Action]; known {
		action = p.Action
	}
	audit := e.Log.With("cmd", p.ID, "action", p.Action, "ns", p.Namespace, "name", p.Name, "actor", actorName(p.Actor))
	if p.Plan != "" || p.DryRun {
		audit = audit.With("plan", p.Plan, "dryRun", p.DryRun)
	}

	h, err := e.authorize(p)
	if err != nil {
		audit.Warn("denied command", "reason", err.Error())
		res.Error = "denied: " + err.Error()
		return res
	}
	if e.Leader != nil && !e.Leader() {
		audit.Warn("refused command: not the leader")
		res.Error = "rejected: this agent replica is not the leader"
		return res
	}
	mutating := h.contract && !p.DryRun
	if e.Journal != nil {
		if err := e.Journal.Begin(ctx, p, mutating); err != nil {
			audit.Warn("refused command: journal", "err", err)
			res.Error = "rejected: " + err.Error()
			return res
		}
		if mutating {
			defer func() {
				// A fresh context: the command's own may have timed out.
				jctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
				defer cancel()
				if err := e.Journal.End(jctx, p.ID, res.OK); err != nil {
					audit.Error("could not record command outcome in journal", "err", err)
				}
			}()
		}
	}
	actor := e.actorFor(p)
	if h.asAgent {
		actor = nil
	}
	client, err := e.Clients(actor)
	if err != nil {
		res.Error = "client: " + err.Error()
		return res
	}

	timeout := h.timeout
	if timeout == 0 {
		timeout = defaultCommandTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := h.run(ctx, client, p, e)
	if err != nil {
		err = explainForbidden(err, actor)
		audit.Warn("command failed", "err", err)
		res.Error = err.Error()
		return res
	}
	// Outputs carry cluster data (logs, objects, vulnerability reports): log the size only.
	audit.Info("command executed", "bytes", len(out))
	res.OK, res.Output = true, out
	return res
}

// outcome is the metrics result of a command, from what Handle returned.
func outcome(res protocol.CommandResult) string {
	switch {
	case res.OK:
		return metrics.Executed
	case strings.HasPrefix(res.Error, "rejected:"):
		return metrics.Rejected
	case strings.HasPrefix(res.Error, "denied:"):
		return metrics.Denied
	}
	return metrics.Failed
}

func (e *Executor) authorize(p *protocol.CommandPayload) (handler, error) {
	h, ok := actions[p.Action]
	if !ok {
		return h, fmt.Errorf("unknown action %q", p.Action)
	}
	if !h.contract && (p.DryRun || p.ResourceVersion != "" || p.Plan != "") {
		return h, fmt.Errorf("action %q does not take dryRun, resourceVersion or plan", p.Action)
	}
	if len(p.Manifest) > 0 && p.Action != protocol.ActionApplyManifest && p.Action != protocol.ActionHelmInstall && p.Action != protocol.ActionHelmUpgrade {
		return h, fmt.Errorf("action %q does not take a manifest", p.Action)
	}
	namespaces := e.Policy.WriteNamespaces
	switch h.tier {
	case TierReadMeta:
		namespaces = nil // always on
	case protocol.TierApply:
		if !e.Policy.EnableWrite || !e.Policy.EnableApply {
			return h, errors.New("apply_manifest is disabled on this cluster (ENABLE_APPLY=false)")
		}
	case protocol.TierDebug:
		switch {
		case !e.Policy.EnableWrite || !e.Policy.EnableDebug:
			return h, errors.New("debug sessions are disabled on this cluster (ENABLE_DEBUG=false)")
		case e.Policy.ImpersonateActors:
			return h, errors.New("debug sessions need write.mode=direct")
		}
		namespaces = e.Policy.DebugNamespaces
	case protocol.TierHelm:
		switch {
		case !e.Policy.EnableWrite || !e.Policy.EnableHelm:
			return h, errors.New("Helm installs are disabled on this cluster (ENABLE_HELM=false)")
		case !e.Policy.ImpersonateActors:
			return h, errors.New("Helm installs need write.mode=impersonate")
		}
		namespaces = e.Policy.HelmNamespaces
	case TierWrite:
		if !e.Policy.EnableWrite {
			return h, errors.New("write actions are disabled on this cluster (ENABLE_WRITE=false)")
		}
	case TierReadLogs:
		if !e.Policy.EnableLogs {
			return h, errors.New("reading logs is disabled on this cluster (ENABLE_LOGS=false)")
		}
		namespaces = e.Policy.LogNamespaces
	default:
		return h, fmt.Errorf("action %q has no tier", p.Action)
	}
	if errs := validation.IsDNS1123Subdomain(p.Name); len(errs) > 0 {
		return h, fmt.Errorf("invalid name: %s", strings.Join(errs, "; "))
	}
	if h.clusterScoped {
		if p.Namespace != "" {
			return h, errors.New("cluster-scoped action must not set namespace")
		}
		if len(namespaces) > 0 {
			return h, errors.New("cluster-scoped actions are disabled when WRITE_NAMESPACES is set")
		}
	} else {
		if errs := validation.IsDNS1123Label(p.Namespace); len(errs) > 0 {
			return h, fmt.Errorf("invalid namespace: %s", strings.Join(errs, "; "))
		}
		if len(namespaces) > 0 && !slices.Contains(namespaces, p.Namespace) {
			list := "WRITE_NAMESPACES"
			if h.tier == TierReadLogs {
				list = "LOG_NAMESPACES"
			}
			if h.tier == protocol.TierDebug {
				list = "DEBUG_NAMESPACES"
			}
			if h.tier == protocol.TierHelm {
				list = "HELM_NAMESPACES"
			}
			return h, fmt.Errorf("namespace %q is not in %s", p.Namespace, list)
		}
	}
	if e.Policy.ImpersonateActors {
		if err := validateActor(p.Actor); err != nil {
			return h, err
		}
	}
	return h, nil
}

// validateActor refuses system users and groups, so a compromised backend
// cannot impersonate system:masters.
func validateActor(a *protocol.Actor) error {
	if a == nil || a.User == "" {
		return errors.New("impersonation is enabled but the command has no actor")
	}
	if strings.HasPrefix(a.User, "system:") {
		return fmt.Errorf("refusing to impersonate system user %q", a.User)
	}
	for _, g := range a.Groups {
		if strings.HasPrefix(g, "system:") {
			return fmt.Errorf("refusing to impersonate system group %q", g)
		}
	}
	return nil
}

func (e *Executor) actorFor(p *protocol.CommandPayload) *protocol.Actor {
	if e.Policy.ImpersonateActors {
		return p.Actor
	}
	return nil
}

func actorName(a *protocol.Actor) string {
	if a == nil {
		return ""
	}
	return a.User
}

func NewClientFactory(base *rest.Config, defaultClient kubernetes.Interface) ClientFactory {
	return func(actor *protocol.Actor) (kubernetes.Interface, error) {
		if actor == nil {
			return defaultClient, nil
		}
		cfg := rest.CopyConfig(base)
		cfg.Impersonate = rest.ImpersonationConfig{UserName: actor.User, Groups: actor.Groups}
		return kubernetes.NewForConfig(cfg)
	}
}

// explainForbidden makes impersonation 403s actionable. Kubernetes 1.35+
// reports a missing impersonate grant as "cannot impersonate-on:user-info:get".
// GKE Warden (Autopilot) denies writes to managed namespaces regardless of RBAC.
func explainForbidden(err error, actor *protocol.Actor) error {
	if actor == nil || !apierrors.IsForbidden(err) {
		return err
	}
	who := fmt.Sprintf("%q", actor.User)
	if len(actor.Groups) > 0 {
		who += fmt.Sprintf(" (groups %q)", actor.Groups)
	}
	if strings.Contains(err.Error(), "cannot impersonate") {
		fix := "add the user to write.impersonate.users"
		if len(actor.Groups) > 0 {
			fix += " and each group to write.impersonate.groups"
		}
		return fmt.Errorf("the agent is not allowed to impersonate %s: %s in the Helm values "+
			"(or the kooper8-impersonate ClusterRole) and retry: %w", who, fix, err)
	}
	if strings.Contains(err.Error(), "managed-namespaces-limitation") {
		return fmt.Errorf("GKE blocks this change to a namespace it manages, whoever asks: "+
			"no Kubernetes RBAC can grant it, so use a workload in one of your own namespaces: %w", err)
	}
	return fmt.Errorf("%s is not allowed to do this: with write.mode=impersonate the agent acts "+
		"as the person asking, so their own Kubernetes RBAC must grant it: %w", who, err)
}
