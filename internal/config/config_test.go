package config

import (
	"strings"
	"testing"
)

func base(t *testing.T) {
	t.Setenv("CLUSTER_ID", "c1")
	t.Setenv("BACKEND_URL", "wss://gw.example.com/agent")
}

func TestDebugConfig(t *testing.T) {
	base(t)
	t.Setenv("WRITE_NAMESPACES", "shop,web")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.EnableDebug || strings.Join(c.DebugImages, ",") != "busybox:1.37" || c.DebugMaxMinutes != 60 || strings.Join(c.DebugNamespaces, ",") != "shop,web" {
		t.Fatalf("defaults: %+v", c)
	}
	t.Setenv("ENABLE_DEBUG", "true")
	t.Setenv("DEBUG_IMAGES", "busybox:1.37, nicolaka/netshoot:v0.13")
	t.Setenv("DEBUG_NAMESPACES", "shop")
	t.Setenv("DEBUG_MAX_MINUTES", "20")
	if c, err = Load(); err != nil || len(c.DebugImages) != 2 || c.DebugMaxMinutes != 20 || strings.Join(c.DebugNamespaces, ",") != "shop" {
		t.Fatalf("set: %+v %v", c, err)
	}
	t.Setenv("DEBUG_MAX_MINUTES", "120")
	if _, err := Load(); err == nil {
		t.Fatal("DEBUG_MAX_MINUTES over the limit")
	}
	t.Setenv("DEBUG_MAX_MINUTES", "20")
	t.Setenv("IMPERSONATE_ACTORS", "true")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "ENABLE_DEBUG") {
		t.Fatalf("debug with impersonation: %v", err)
	}
}

func TestHelmConfig(t *testing.T) {
	base(t)
	c, err := Load()
	if err != nil || c.EnableHelm || c.HelmMaxChartBytes != 10<<20 {
		t.Fatalf("defaults: %+v %v", c, err)
	}
	t.Setenv("ENABLE_HELM", "true")
	t.Setenv("HELM_NAMESPACES", "web")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "IMPERSONATE_ACTORS") {
		t.Fatalf("helm without impersonation: %v", err)
	}
	t.Setenv("ENABLE_WRITE", "true")
	t.Setenv("IMPERSONATE_ACTORS", "true")
	if c, err = Load(); err != nil || strings.Join(c.HelmNamespaces, ",") != "web" {
		t.Fatalf("helm: %+v %v", c, err)
	}
	t.Setenv("HELM_NAMESPACES", "")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "HELM_NAMESPACES") {
		t.Fatalf("helm without namespaces: %v", err)
	}
	t.Setenv("WRITE_NAMESPACES", "shop")
	if c, err = Load(); err != nil || strings.Join(c.HelmNamespaces, ",") != "shop" {
		t.Fatalf("helm namespaces from WRITE_NAMESPACES: %+v %v", c, err)
	}
	t.Setenv("HELM_NAMESPACES", "*")
	if c, err = Load(); err != nil || c.HelmNamespaces != nil {
		t.Fatalf("any namespace: %+v %v", c, err)
	}
	t.Setenv("HELM_CHART_HOSTS", "Charts.Example.com, ghcr.io")
	t.Setenv("HELM_MAX_CHART_MIB", "20")
	if c, err = Load(); err != nil || strings.Join(c.HelmChartHosts, ",") != "charts.example.com,ghcr.io" || c.HelmMaxChartBytes != 20<<20 {
		t.Fatalf("hosts and size: %+v %v", c, err)
	}
	t.Setenv("HELM_MAX_CHART_MIB", "0")
	if _, err := Load(); err == nil {
		t.Fatal("HELM_MAX_CHART_MIB=0")
	}
}

func TestLeaderElectConfig(t *testing.T) {
	base(t)
	if c, err := Load(); err != nil || c.LeaderElect {
		t.Fatalf("leader election must be off by default: %v %+v", err, c)
	}
	t.Setenv("LEADER_ELECT", "true")
	if _, err := Load(); err == nil {
		t.Fatal("leader election without its names must be refused")
	}
	t.Setenv("POD_NAMESPACE", "kooper8")
	t.Setenv("POD_NAME", "kooper8-abc")
	t.Setenv("LEASE_NAME", "kooper8-leader")
	t.Setenv("COMMAND_JOURNAL", "kooper8-commands")
	if c, err := Load(); err != nil || !c.LeaderElect {
		t.Fatalf("got %v %+v", err, c)
	}
	// Replicas share one identity, so it cannot live in a pod's own directory.
	t.Setenv("ENROLL_URL", "https://gw.example.com:8444")
	t.Setenv("CRED_DIR", "/var/lib/kooper8")
	if _, err := Load(); err == nil {
		t.Fatal("leader election with CRED_DIR must be refused")
	}
}
