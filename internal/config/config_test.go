package config

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDebugConfig(t *testing.T) {
	base(t)
	t.Setenv("WRITE_NAMESPACES", "shop,web")
	c, err := Load()
	require.NoError(t, err)
	assert.False(t, c.EnableDebug, "defaults")
	assert.Equal(t, "busybox:1.37", strings.Join(c.DebugImages, ","), "defaults")
	assert.Equal(t, 60, c.DebugMaxMinutes, "defaults")
	assert.Equal(t, "shop,web", strings.Join(c.DebugNamespaces, ","), "defaults")
	t.Setenv("ENABLE_DEBUG", "true")
	t.Setenv("DEBUG_IMAGES", "busybox:1.37, nicolaka/netshoot:v0.13")
	t.Setenv("DEBUG_NAMESPACES", "shop")
	t.Setenv("DEBUG_MAX_MINUTES", "20")
	c, err = Load()
	require.NoError(t, err)
	require.Len(t, c.DebugImages, 2)
	require.Equal(t, 20, c.DebugMaxMinutes)
	require.Equal(t, "shop", strings.Join(c.DebugNamespaces, ","))
	t.Setenv("DEBUG_MAX_MINUTES", "120")
	_, err = Load()
	require.Error(t, err, "DEBUG_MAX_MINUTES over the limit")
	t.Setenv("DEBUG_MAX_MINUTES", "20")
	t.Setenv("IMPERSONATE_ACTORS", "true")
	_, err = Load()
	require.ErrorContains(t, err, "ENABLE_DEBUG", "debug with impersonation")
}

func TestHelmConfig(t *testing.T) {
	base(t)
	c, err := Load()
	require.NoError(t, err)
	require.False(t, c.EnableHelm, "defaults")
	require.Equal(t, int64(10<<20), c.HelmMaxChartBytes, "defaults")
	t.Setenv("ENABLE_HELM", "true")
	t.Setenv("HELM_NAMESPACES", "web")
	_, err = Load()
	require.ErrorContains(t, err, "IMPERSONATE_ACTORS", "helm without impersonation")
	t.Setenv("ENABLE_WRITE", "true")
	t.Setenv("IMPERSONATE_ACTORS", "true")
	c, err = Load()
	require.NoError(t, err)
	require.Equal(t, "web", strings.Join(c.HelmNamespaces, ","))
	t.Setenv("HELM_NAMESPACES", "")
	_, err = Load()
	require.ErrorContains(t, err, "HELM_NAMESPACES", "helm without namespaces")
	t.Setenv("WRITE_NAMESPACES", "shop")
	c, err = Load()
	require.NoError(t, err)
	require.Equal(t, "shop", strings.Join(c.HelmNamespaces, ","), "helm namespaces from WRITE_NAMESPACES")
	t.Setenv("HELM_NAMESPACES", "*")
	c, err = Load()
	require.NoError(t, err)
	require.Nil(t, c.HelmNamespaces, "any namespace")
	t.Setenv("HELM_CHART_HOSTS", "Charts.Example.com, ghcr.io")
	t.Setenv("HELM_MAX_CHART_MIB", "20")
	c, err = Load()
	require.NoError(t, err)
	require.Equal(t, "charts.example.com,ghcr.io", strings.Join(c.HelmChartHosts, ","))
	require.Equal(t, int64(20<<20), c.HelmMaxChartBytes)
	t.Setenv("HELM_MAX_CHART_MIB", "0")
	_, err = Load()
	require.Error(t, err, "HELM_MAX_CHART_MIB=0")
}

func TestLeaderElectConfig(t *testing.T) {
	base(t)
	c, err := Load()
	require.NoError(t, err)
	require.False(t, c.LeaderElect, "leader election must be off by default")
	t.Setenv("LEADER_ELECT", "true")
	_, err = Load()
	require.Error(t, err, "leader election without its names must be refused")
	t.Setenv("POD_NAMESPACE", "oper8")
	t.Setenv("POD_NAME", "oper8-abc")
	t.Setenv("LEASE_NAME", "oper8-leader")
	t.Setenv("COMMAND_JOURNAL", "oper8-commands")
	c, err = Load()
	require.NoError(t, err)
	require.True(t, c.LeaderElect)
	// Replicas share one identity, so it cannot live in a pod's own directory.
	t.Setenv("ENROLL_URL", "https://gw.example.com:8444")
	t.Setenv("CRED_DIR", "/var/lib/oper8")
	_, err = Load()
	require.Error(t, err, "leader election with CRED_DIR must be refused")
}

func base(t *testing.T) {
	t.Helper()
	t.Setenv("CLUSTER_ID", "c1")
	t.Setenv("BACKEND_URL", "wss://gw.example.com/agent")
}
