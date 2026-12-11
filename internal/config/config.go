// Package config loads agent settings from environment variables.
// Everything security-relevant defaults to the safe value: writes are off,
// impersonation is off, and the backend must be wss://.
package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/oper8-live/oper8-protocol/protocol"
)

type Config struct {
	ClusterID  string // must match the CN of the agent's client certificate
	BackendURL string // wss://backend.example.com/agent

	TLSCertFile   string // agent client cert (mTLS)
	TLSKeyFile    string
	BackendCAFile string // CA that signed the backend's server cert (pinned trust root)

	CommandPubKeyFile string // Ed25519 public key (PEM) used to verify commands

	// Enrollment mode (ENROLL_URL set): the agent creates its own key and
	// obtains/renews its cert. Otherwise TLSCertFile/TLSKeyFile are used as-is.
	EnrollURL      string // https://agents.example.com:8444
	JoinToken      string // one-time; only needed until the first cert is stored
	CredSecretName string // store creds in this Secret (in-cluster) ...
	PodNamespace   string
	CredDir        string // ... or in this directory (local dev)

	EnableWrite       bool     // allow mutating commands at all
	EnableApply       bool     // also apply_manifest (bounded kinds); needs EnableWrite
	EnableDebug       bool     // debug sessions (debug_pod); needs EnableWrite, not impersonation
	DebugImages       []string // images a debug container may run
	DebugMaxMinutes   int      // longest debug session
	DebugNamespaces   []string // empty = WriteNamespaces
	ImpersonateActors bool     // run commands as the requesting human via K8s impersonation
	WriteNamespaces   []string // empty = all namespaces (when writes are enabled)
	MaxReplicas       int32

	// Helm chart installs, upgrades and uninstalls (helm_install, helm_upgrade, helm_rollback, helm_uninstall): as the requesting
	// person, so they need EnableWrite and ImpersonateActors.
	EnableHelm             bool
	HelmNamespaces         []string // nil = any namespace (HELM_NAMESPACES=*)
	HelmAllowClusterScoped bool     // charts may create CRDs and cluster-scoped objects
	HelmChartHosts         []string // empty = any public host; listed hosts may be private
	HelmMaxChartBytes      int64
	HelmCredentialsFile    string // private HTTP repositories' logins
	HelmRegistryConfig     string // docker config.json for private OCI registries

	// The read-logs tier: on-demand pod logs, redacted in the agent.
	EnableLogs        bool
	LogNamespaces     []string // empty = all namespaces
	LogRedactPatterns []string // extra RE2 patterns, one per line of LOG_REDACT_PATTERNS

	// What to collect beyond the built-in profiles (see package collector).
	CollectExclude    []string // wire kinds, e.g. ReplicaSet
	CollectConfigMaps bool     // ConfigMap metadata and data keys, never values
	CollectSecrets    bool     // Secret metadata, type and data keys, never values
	CollectHelm       bool     // Helm release Secrets (owner=helm), metadata only
	HelmHistory       bool     // helm_history: decode release Secrets on request
	CollectRBAC       bool     // Roles, ClusterRoles and bindings (rules and subjects)
	CollectExtra      []string // group/resource, metadata only

	MetricsInterval time.Duration
	HealthAddr      string
	AgentVersion    string
}

func Load() (*Config, error) {
	c := &Config{
		ClusterID:              os.Getenv("CLUSTER_ID"),
		BackendURL:             os.Getenv("BACKEND_URL"),
		TLSCertFile:            env("TLS_CERT_FILE", "/etc/agent/tls/tls.crt"),
		TLSKeyFile:             env("TLS_KEY_FILE", "/etc/agent/tls/tls.key"),
		BackendCAFile:          env("BACKEND_CA_FILE", "/etc/agent/tls/backend-ca.crt"),
		CommandPubKeyFile:      env("COMMAND_PUBKEY_FILE", "/etc/agent/signing/command-pub.pem"),
		EnableWrite:            envBool("ENABLE_WRITE", false),
		EnableApply:            envBool("ENABLE_APPLY", false),
		EnableDebug:            envBool("ENABLE_DEBUG", false),
		DebugImages:            splitList(env("DEBUG_IMAGES", "busybox:1.37")),
		DebugNamespaces:        splitList(os.Getenv("DEBUG_NAMESPACES")),
		ImpersonateActors:      envBool("IMPERSONATE_ACTORS", false),
		WriteNamespaces:        splitList(os.Getenv("WRITE_NAMESPACES")),
		EnableHelm:             envBool("ENABLE_HELM", false),
		HelmNamespaces:         splitList(os.Getenv("HELM_NAMESPACES")),
		HelmChartHosts:         splitList(strings.ToLower(os.Getenv("HELM_CHART_HOSTS"))),
		HelmAllowClusterScoped: envBool("HELM_ALLOW_CLUSTER_SCOPED", false),
		HelmCredentialsFile:    env("HELM_CREDENTIALS_FILE", "/etc/agent/helm/credentials.yaml"),
		HelmRegistryConfig:     env("HELM_REGISTRY_CONFIG", "/etc/agent/helm/config.json"),
		EnableLogs:             envBool("ENABLE_LOGS", false),
		LogNamespaces:          splitList(os.Getenv("LOG_NAMESPACES")),
		LogRedactPatterns:      lines(os.Getenv("LOG_REDACT_PATTERNS")),
		HealthAddr:             env("HEALTH_ADDR", ":8081"),
		AgentVersion:           env("AGENT_VERSION", "dev"),
		EnrollURL:              os.Getenv("ENROLL_URL"),
		CredSecretName:         os.Getenv("CRED_SECRET_NAME"),
		PodNamespace:           os.Getenv("POD_NAMESPACE"),
		CredDir:                os.Getenv("CRED_DIR"),
		CollectExclude:         splitList(os.Getenv("COLLECT_EXCLUDE")),
		CollectConfigMaps:      envBool("COLLECT_CONFIGMAPS", false),
		CollectSecrets:         envBool("COLLECT_SECRETS", false),
		CollectHelm:            envBool("COLLECT_HELM_RELEASES", false),
		HelmHistory:            envBool("HELM_HISTORY", false),
		CollectRBAC:            envBool("COLLECT_RBAC", false),
		CollectExtra:           splitList(os.Getenv("COLLECT_EXTRA")),
	}

	// Prefer a mounted file so the token never shows up in `kubectl describe`.
	c.JoinToken = os.Getenv("JOIN_TOKEN")
	if f := os.Getenv("JOIN_TOKEN_FILE"); f != "" {
		if b, err := os.ReadFile(f); err == nil {
			c.JoinToken = strings.TrimSpace(string(b))
		} else if !os.IsNotExist(err) {
			return nil, fmt.Errorf("JOIN_TOKEN_FILE: %w", err)
		}
	}
	if c.EnrollURL != "" {
		if !strings.HasPrefix(c.EnrollURL, "https://") {
			return nil, fmt.Errorf("ENROLL_URL must start with https://")
		}
		if (c.CredSecretName == "") == (c.CredDir == "") {
			return nil, fmt.Errorf("enrollment needs exactly one of CRED_SECRET_NAME (with POD_NAMESPACE) or CRED_DIR")
		}
		if c.CredSecretName != "" && c.PodNamespace == "" {
			return nil, fmt.Errorf("CRED_SECRET_NAME requires POD_NAMESPACE")
		}
	}

	maxReplicas, err := strconv.Atoi(env("MAX_REPLICAS", "50"))
	if err != nil || maxReplicas < 0 {
		return nil, fmt.Errorf("MAX_REPLICAS must be a non-negative integer")
	}
	c.MaxReplicas = int32(maxReplicas)

	c.DebugMaxMinutes, err = strconv.Atoi(env("DEBUG_MAX_MINUTES", strconv.Itoa(protocol.MaxDebugMinutes)))
	if err != nil || c.DebugMaxMinutes < 1 || c.DebugMaxMinutes > protocol.MaxDebugMinutes {
		return nil, fmt.Errorf("DEBUG_MAX_MINUTES must be 1-%d", protocol.MaxDebugMinutes)
	}
	if len(c.DebugNamespaces) == 0 {
		c.DebugNamespaces = c.WriteNamespaces
	}
	if c.EnableDebug && c.ImpersonateActors {
		return nil, fmt.Errorf("ENABLE_DEBUG needs direct writes: the agent grants the access, so it cannot impersonate (IMPERSONATE_ACTORS=false)")
	}

	if len(c.HelmNamespaces) == 0 {
		c.HelmNamespaces = c.WriteNamespaces
	}
	if len(c.HelmNamespaces) == 1 && c.HelmNamespaces[0] == "*" {
		c.HelmNamespaces = nil
	} else if c.EnableHelm && len(c.HelmNamespaces) == 0 {
		return nil, fmt.Errorf("ENABLE_HELM needs the namespaces charts may be installed in: HELM_NAMESPACES (or WRITE_NAMESPACES), or HELM_NAMESPACES=* for any")
	}
	if c.EnableHelm && (!c.EnableWrite || !c.ImpersonateActors) {
		return nil, fmt.Errorf("ENABLE_HELM installs charts as the requesting person: it needs ENABLE_WRITE=true and IMPERSONATE_ACTORS=true")
	}
	mib, err := strconv.Atoi(env("HELM_MAX_CHART_MIB", "10"))
	if err != nil || mib < 1 || mib > 100 {
		return nil, fmt.Errorf("HELM_MAX_CHART_MIB must be 1-100")
	}
	c.HelmMaxChartBytes = int64(mib) << 20

	c.MetricsInterval, err = time.ParseDuration(env("METRICS_INTERVAL", "30s"))
	if err != nil || c.MetricsInterval < 5*time.Second {
		return nil, fmt.Errorf("METRICS_INTERVAL must be a duration >= 5s")
	}

	if !protocol.ValidClusterID(c.ClusterID) {
		return nil, fmt.Errorf("CLUSTER_ID is required and must be a DNS-1123 label")
	}
	if !strings.HasPrefix(c.BackendURL, "wss://") {
		return nil, fmt.Errorf("BACKEND_URL must start with wss:// (plaintext is not allowed)")
	}
	return c, nil
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func envBool(k string, def bool) bool {
	v, err := strconv.ParseBool(os.Getenv(k))
	if err != nil {
		return def
	}
	return v
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// lines splits on newlines, dropping blank lines: for values, like
// regexps, that may contain commas.
func lines(v string) []string {
	var out []string
	for _, l := range strings.Split(v, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}
