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
