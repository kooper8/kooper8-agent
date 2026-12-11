package commands

import (
	"context"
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

	"github.com/oper8-live/oper8-protocol/protocol"
	"github.com/oper8-live/oper8-protocol/redact"
)

const fieldManager = "oper8"

// Capability tiers, set at install. The hello lists the enabled ones.
const (
	TierReadMeta = "read-meta" // always: the collected state
	TierReadLogs = "read-logs" // on-demand, redacted pod logs
	TierWrite    = "write"     // the mutating actions
)

// handler runs one allowlisted action. There is deliberately no "exec into
// pod" action and no unbounded "apply this YAML": a relay for arbitrary API
// calls would turn this agent into a remote root shell. apply_manifest is
// bounded: its own opt-in tier, a fixed set of namespaced kinds, and pod
// specs that cannot reach the node (protocol.CheckManifest).
type handler struct {
	tier          string
	clusterScoped bool
	// sensitive: the output is data from the cluster (logs), so the agent's
	// own log records its size, never its content.
	sensitive bool
	// contract: the action takes the Change Contract fields (dry run,
	// resourceVersion precondition, plan).
	contract bool
	// asAgent: it runs as the agent's ServiceAccount even under
	// impersonation (cluster-wide reads that are nobody's own).
	asAgent bool
	// timeout bounds the action (default 30s; the control plane waits as
	// long, plus a margin).
	timeout time.Duration
	run     func(ctx context.Context, c kubernetes.Interface, p *protocol.CommandPayload, e *Executor) (string, error)
}

var actions = func() map[string]handler {
	m := map[string]handler{
		protocol.ActionReadLogs:    {tier: TierReadLogs, sensitive: true, run: readLogs},
		protocol.ActionAPIUsage:    {tier: TierReadMeta, clusterScoped: true, asAgent: true, run: apiUsage},
		protocol.ActionVulnReports: {tier: TierReadMeta, clusterScoped: true, asAgent: true, run: vulnReports},
		// Reads release Secrets' data: refused unless EnableHelmHistory.
		protocol.ActionHelmHistory:   {tier: TierReadMeta, sensitive: true, asAgent: true, run: helmHistory},
		protocol.ActionApplyManifest: {tier: protocol.TierApply, contract: true, run: applyManifest},
		protocol.ActionDebugPod:      {tier: protocol.TierDebug, contract: true, run: debugPod},
		protocol.ActionEndDebug:      {tier: protocol.TierDebug, contract: true, run: endDebug},
		// Chart installs run as the person (impersonation is required),
		// and take longer: a chart download, CRDs, and hooks.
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

type Policy struct {
	EnableWrite bool
	// EnableApply turns on apply_manifest (with EnableWrite).
	EnableApply bool
	// EnableDebug turns on debug sessions (with EnableWrite, without
	// impersonation): debug_pod with an image from DebugImages, for at
	// most DebugMaxMinutes, in DebugNamespaces (all when empty).
	EnableDebug     bool
	DebugImages     []string
	DebugMaxMinutes int
	DebugNamespaces []string
	EnableLogs      bool
	// EnableHelmHistory turns on helm_history, which decodes Helm's
	// release Secrets (values and ConfigMap/Secret data stay in the cluster).
	EnableHelmHistory bool
	// EnableHelm turns on helm_install and helm_uninstall (with
	// EnableWrite and ImpersonateActors), in HelmNamespaces (nil: any).
	// Charts may create cluster-scoped objects and CRDs only with
	// HelmAllowClusterScoped.
	EnableHelm             bool
	HelmNamespaces         []string
	HelmAllowClusterScoped bool
	ImpersonateActors      bool
	WriteNamespaces        []string // empty = any namespace
	LogNamespaces          []string // empty = any namespace
	MaxReplicas            int32
}

// Tiers lists the enabled capability tiers.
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

// ClientFactory returns the client a command runs with. With impersonation
// on, it is a client acting as the requesting human, so the CUSTOMER's RBAC
// decides what is allowed and their audit log shows the real user.
type ClientFactory func(actor *protocol.Actor) (kubernetes.Interface, error)

type Executor struct {
	Verifier *Verifier
	Policy   Policy
	Clients  ClientFactory
	Redactor *redact.Redactor // read_logs refuses to run without one
	Log      *slog.Logger
	// Helm and Charts run helm_install and helm_uninstall; they refuse to
	// run without them.
	Helm   HelmFactory
	Charts ChartFetcher
}

// Handle never panics into the transport and always returns a result.
func (e *Executor) Handle(ctx context.Context, sc protocol.SignedCommand) (res protocol.CommandResult) {
	defer func() {
		// One bad command must never take down the agent (and its data feed).
		if r := recover(); r != nil {
			e.Log.Error("command handler panicked", "panic", fmt.Sprint(r))
			res.OK, res.Output, res.Error = false, "", "internal agent error"
		}
	}()
	p, err := e.Verifier.Verify(sc)
	if err != nil {
		e.Log.Warn("rejected command", "reason", err.Error())
		return protocol.CommandResult{Error: "rejected: " + err.Error()}
	}
	res.ID = p.ID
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
		timeout = 30 * time.Second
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
	if h.sensitive || contractCommand(p) {
		// Logs, or a contract's before/after objects: the size, not the data.
		audit.Info("command executed", "bytes", len(out))
	} else {
		audit.Info("command executed", "result", out)
	}
	res.OK, res.Output = true, out
	return res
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
			// The agent grants access; under impersonation it would need
			// the person to hold it already.
			return h, errors.New("debug sessions need write.mode=direct")
		}
		namespaces = e.Policy.DebugNamespaces
	case protocol.TierHelm:
		switch {
		case !e.Policy.EnableWrite || !e.Policy.EnableHelm:
			return h, errors.New("Helm installs are disabled on this cluster (ENABLE_HELM=false)")
		case !e.Policy.ImpersonateActors:
			// A chart may create anything its person may: never the
			// agent's own account.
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
		// Namespace-restricted installs cannot touch cluster-scoped objects.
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

// validateActor blocks the classic impersonation escalation: if the backend
// is compromised, it must not be able to say "I am system:masters".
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

// NewClientFactory builds impersonating clients on demand from the agent's
// in-cluster config.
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

// explainForbidden turns the API server's 403s under impersonation into
// something the person can act on. The raw message is easy to misread: on
// Kubernetes 1.35+ (constrained impersonation) a missing legacy
// `impersonate` grant is reported as "cannot impersonate-on:user-info:get",
// which says nothing about the allowlist being the problem.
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
			"(or the oper8-impersonate ClusterRole) and retry: %w", who, fix, err)
	}
	return fmt.Errorf("%s is not allowed to do this: with write.mode=impersonate the agent acts "+
		"as the person asking, so their own Kubernetes RBAC must grant it: %w", who, err)
}
