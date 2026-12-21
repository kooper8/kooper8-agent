package collector

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// The chart grants list/watch from its own copy of the built-in profiles.
// If the two drift, the agent either lacks RBAC for a kind it collects (and
// skips it) or the chart grants access to something it never collects.
func TestHelmChartMatchesBuiltinProfiles(t *testing.T) {
	b, err := os.ReadFile("../../deploy/helm/kooper8-agent/templates/_helpers.tpl")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	start := strings.Index(src, `{{- define "kooper8-agent.builtinKinds" -}}`)
	if start < 0 {
		t.Fatal("kooper8-agent.builtinKinds not found in the chart")
	}
	body := src[start:]
	body = body[strings.Index(body, "\n")+1 : strings.Index(body, "{{- end -}}")]

	line := regexp.MustCompile(`^(\w+): \[("?)([a-z0-9.]*)("?), ([a-z]+)\]$`)
	chart := map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(body), "\n") {
		m := line.FindStringSubmatch(l)
		if m == nil {
			t.Fatalf("unexpected line in builtinKinds: %q", l)
		}
		chart[m[1]] = m[3] + "/" + m[5]
	}
	profiles := builtinProfiles()
	if len(chart) != len(profiles) {
		t.Errorf("chart lists %d kinds, profiles.go has %d", len(chart), len(profiles))
	}
	for _, p := range profiles {
		if got, want := chart[p.Kind], p.GVR.Group+"/"+p.GVR.Resource; got != want {
			t.Errorf("chart has %s = %q, profiles.go has %q", p.Kind, got, want)
		}
	}
}
