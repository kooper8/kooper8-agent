package collector

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The chart grants list/watch from its own copy of the built-in profiles.
// If the two drift, the agent either lacks RBAC for a kind it collects (and
// skips it) or the chart grants access to something it never collects.
func TestHelmChartMatchesBuiltinProfiles(t *testing.T) {
	b, err := os.ReadFile("../../deploy/helm/oper8-agent/templates/_helpers.tpl")
	require.NoError(t, err)
	src := string(b)
	start := strings.Index(src, `{{- define "oper8-agent.builtinKinds" -}}`)
	require.GreaterOrEqual(t, start, 0, "oper8-agent.builtinKinds not found in the chart")
	body := src[start:]
	body = body[strings.Index(body, "\n")+1 : strings.Index(body, "{{- end -}}")]

	line := regexp.MustCompile(`^(\w+): \[("?)([a-z0-9.]*)("?), ([a-z]+)\]$`)
	chart := map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(body), "\n") {
		m := line.FindStringSubmatch(l)
		require.NotNil(t, m, "unexpected line in builtinKinds: %q", l)
		chart[m[1]] = m[3] + "/" + m[5]
	}
	profiles := builtinProfiles()
	assert.Len(t, chart, len(profiles), "chart and profiles.go list a different number of kinds")
	for _, p := range profiles {
		assert.Equal(t, p.GVR.Group+"/"+p.GVR.Resource, chart[p.Kind], "chart has a different group/resource for %s than profiles.go", p.Kind)
	}
}
