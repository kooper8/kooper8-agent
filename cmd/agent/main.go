package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/oper8-live/oper8-agent/internal/collector"
	"github.com/oper8-live/oper8-agent/internal/commands"
	"github.com/oper8-live/oper8-agent/internal/config"
	"github.com/oper8-live/oper8-agent/internal/enroll"
	"github.com/oper8-live/oper8-agent/internal/ha"
	agentmetrics "github.com/oper8-live/oper8-agent/internal/metrics"
	"github.com/oper8-live/oper8-agent/internal/transport"

	"github.com/oper8-live/oper8-protocol/protocol"
	pb "github.com/oper8-live/oper8-protocol/protocol/kubeagentv2"
	"github.com/oper8-live/oper8-protocol/redact"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/metadata"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	metricsclient "k8s.io/metrics/pkg/client/clientset/versioned"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log); err != nil && !errors.Is(err, context.Canceled) {
		log.Error("agent exited", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	log = log.With("cluster", cfg.ClusterID)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	restCfg, err := kubeConfig()
	if err != nil {
		return err
	}
	restCfg.UserAgent = "oper8/" + cfg.AgentVersion
	restCfg.QPS, restCfg.Burst = 20, 40

	kube, err := kubernetes.NewForConfig(restCfg)
	if err != nil {
		return err
	}
	metrics, err := metricsclient.NewForConfig(restCfg)
	if err != nil {
		return err
	}
	meta, err := metadata.NewForConfig(restCfg)
	if err != nil {
		return err
	}
	extra, err := collector.ParseExtra(cfg.CollectExtra)
	if err != nil {
		return fmt.Errorf("COLLECT_EXTRA: %w", err)
	}
	kubeVersion := ""
	if v, err := kube.Discovery().ServerVersion(); err == nil {
		kubeVersion = v.GitVersion
	}

	keys, err := commands.LoadPublicKeys(cfg.CommandPubKeyFile)
	if err != nil {
		return err
	}
	// Reported in every hello: the control plane rotates the tenant's key
	// only once each cluster says it trusts the new one. Keys are read only
	// at start; the chart restarts the agent when they change.
	trustedKeyIDs := commands.KeyIDs(keys)
	redactor, err := redact.New(cfg.LogRedactPatterns)
	if err != nil {
		return fmt.Errorf("LOG_REDACT_PATTERNS: %w", err)
	}
	policy := commands.Policy{
		EnableWrite:       cfg.EnableWrite,
		EnableApply:       cfg.EnableApply,
		EnableDebug:       cfg.EnableDebug,
		DebugImages:       cfg.DebugImages,
		DebugMaxMinutes:   cfg.DebugMaxMinutes,
		DebugNamespaces:   cfg.DebugNamespaces,
		EnableLogs:        cfg.EnableLogs,
		EnableHelmHistory: cfg.HelmHistory,
		ImpersonateActors: cfg.ImpersonateActors,
		WriteNamespaces:   cfg.WriteNamespaces,
		LogNamespaces:     cfg.LogNamespaces,
		MaxReplicas:       cfg.MaxReplicas,

		EnableHelm:             cfg.EnableHelm,
		HelmNamespaces:         cfg.HelmNamespaces,
		HelmAllowClusterScoped: cfg.HelmAllowClusterScoped,
	}
	exec := &commands.Executor{
		Verifier: commands.NewVerifier(cfg.ClusterID, keys...),
		Redactor: redactor,
		Policy:   policy,
		Clients:  commands.NewClientFactory(restCfg, kube),
		Log:      log.With("component", "commands"),
	}
	if cfg.EnableHelm {
		creds, err := commands.LoadHelmCredentials(cfg.HelmCredentialsFile)
		if err != nil {
			return fmt.Errorf("HELM_CREDENTIALS_FILE: %w", err)
		}
		exec.Helm = commands.NewHelmFactory(restCfg, log.With("component", "helm"))
		exec.Charts = &commands.HTTPChartFetcher{
			AllowedHosts:   cfg.HelmChartHosts,
			MaxBytes:       cfg.HelmMaxChartBytes,
			Credentials:    creds,
			RegistryConfig: cfg.HelmRegistryConfig,
		}
		log.Info("helm installs enabled", "namespaces", cfg.HelmNamespaces, "clusterScoped", cfg.HelmAllowClusterScoped,
			"chartHosts", cfg.HelmChartHosts, "privateRepos", len(creds))
	}

	// Enrollment and renewal run only where the backend connection does (the
	// leader, with several replicas): two renewers would race on one Secret.
	var clientCert func() (*tls.Certificate, error)
	var mgr *enroll.Manager
	if cfg.EnrollURL != "" {
		var store enroll.Store = enroll.DirStore{Dir: cfg.CredDir}
		if cfg.CredSecretName != "" {
			store = &enroll.SecretStore{Client: kube, Namespace: cfg.PodNamespace, Name: cfg.CredSecretName}
		}
		mgr = &enroll.Manager{
			ClusterID: cfg.ClusterID,
			URL:       cfg.EnrollURL,
			JoinToken: cfg.JoinToken,
			CAFile:    cfg.BackendCAFile,
			Store:     store,
			Log:       log.With("component", "enroll"),
		}
		clientCert = mgr.Certificate
	}

	outbox := transport.NewOutbox(10_000)
	agentmetrics.Outbox(outbox.Len, outbox.Dropped)
	if cfg.MetricsAddr != "" {
		go serveMetrics(cfg.MetricsAddr, log)
	}
	col := collector.New(kube, meta, metrics, outbox, cfg.MetricsInterval, collector.Options{
		Exclude:      cfg.CollectExclude,
		ConfigMaps:   cfg.CollectConfigMaps,
		Secrets:      cfg.CollectSecrets,
		HelmReleases: cfg.CollectHelm,
		RBAC:         cfg.CollectRBAC,
		Extra:        extra,
	}, log.With("component", "collector"))

	var ready atomic.Bool
	go serveHealth(cfg.HealthAddr, &ready, log)

	if err := col.Start(ctx); err != nil {
		return err
	}
	ready.Store(true)

	go reportStats(ctx, outbox)
	if slices.Contains(policy.Tiers(), protocol.TierDebug) {
		go commands.ReapDebugGrants(ctx, kube, policy.DebugNamespaces, 30*time.Second, log.With("component", "debug"))
	}

	client := &transport.Client{
		URL:         cfg.BackendURL,
		ClusterID:   cfg.ClusterID,
		CertFile:    cfg.TLSCertFile,
		KeyFile:     cfg.TLSKeyFile,
		CAFile:      cfg.BackendCAFile,
		Certificate: clientCert,
		Outbox:      outbox,
		Hello: func() *pb.Hello {
			return &pb.Hello{
				ClusterId:         cfg.ClusterID,
				AgentVersion:      cfg.AgentVersion,
				WriteEnabled:      cfg.EnableWrite,
				ImpersonateActors: cfg.ImpersonateActors,
				Actions:           commands.ActionNames(),
				KubeVersion:       kubeVersion,
				Kinds:             col.Kinds(),
				Tiers:             policy.Tiers(),
				Features:          []string{protocol.FeatureDryRun, protocol.FeaturePrehash},
				TrustedKeyIds:     trustedKeyIDs,
			}
		},
		OnConnect: col.Snapshot,
		OnCommand: exec.Handle,
		Log:       log.With("component", "transport"),
	}
	connect := func(ctx context.Context) error {
		if mgr != nil {
			if err := mgr.Init(ctx); err != nil {
				return fmt.Errorf("enrollment: %w", err)
			}
			go mgr.Run(ctx)
		}
		return client.Run(ctx)
	}
	log.Info("agent started", "tiers", policy.Tiers(), "impersonate", cfg.ImpersonateActors, "leaderElect", cfg.LeaderElect)
	if !cfg.LeaderElect {
		return connect(ctx)
	}

	// Followers keep their informers synced and wait; only the leader
	// connects, enrolls and runs commands.
	journal := &commands.ConfigMapJournal{Client: kube, Namespace: cfg.PodNamespace, Name: cfg.CommandJournal}
	elector := &ha.Elector{
		Client:    kube,
		Namespace: cfg.PodNamespace,
		LeaseName: cfg.LeaseName,
		Identity:  cfg.PodName,
		Log:       log.With("component", "ha"),
	}
	exec.Leader = elector.IsLeader
	exec.Journal = journal
	return elector.Run(ctx, func(ctx context.Context) error {
		nonces, interrupted, err := journal.Takeover(ctx)
		if err != nil {
			return fmt.Errorf("load command journal: %w", err)
		}
		exec.Verifier.Seed(nonces)
		for _, c := range interrupted {
			log.Warn("command interrupted by a leader change; it will not run again", "cmd", c.ID)
		}
		outbox.Drain()
		// Sent after the hello, so the control plane audits each one as
		// its command's outcome (WS1.2).
		for _, res := range commands.InterruptedResults(interrupted) {
			if !outbox.Offer(protocol.CommandResultFrame(res)) {
				log.Warn("outbox full; interrupted command not reported", "cmd", res.ID)
			}
		}
		return connect(ctx)
	})
}

// kubeConfig uses the in-cluster ServiceAccount, else $KUBECONFIG.
func kubeConfig() (*rest.Config, error) {
	if c, err := rest.InClusterConfig(); err == nil {
		return c, nil
	}
	return clientcmd.NewNonInteractiveDeferredLoadingClientConfig(
		clientcmd.NewDefaultClientConfigLoadingRules(), nil).ClientConfig()
}

func serveHealth(addr string, ready *atomic.Bool, log *slog.Logger) {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		if ready.Load() {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	if err := srv.ListenAndServe(); err != nil {
		log.Error("health server stopped", "err", err)
	}
}

func serveMetrics(addr string, log *slog.Logger) {
	mux := http.NewServeMux()
	mux.Handle("/metrics", agentmetrics.Handler())
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	if err := srv.ListenAndServe(); err != nil {
		log.Error("metrics server stopped", "err", err)
	}
}

func reportStats(ctx context.Context, out *transport.Outbox) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			out.Offer(protocol.StatsFrame(out.Dropped()))
		}
	}
}
