package commands

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"k8s.io/client-go/kubernetes"

	"github.com/oper8-live/oper8-protocol/protocol"
)

// deprecatedLine matches one sample of the API server's metric, e.g.
// apiserver_requested_deprecated_apis{group="flowcontrol.apiserver.k8s.io",removed_release="1.32",resource="flowschemas",subresource="",version="v1beta3"} 1
var (
	deprecatedLine = regexp.MustCompile(`^apiserver_requested_deprecated_apis\{([^}]*)\}\s+(\S+)`)
	labelPair      = regexp.MustCompile(`(\w+)="((?:[^"\\]|\\.)*)"`)
)

// maxMetricsBytes bounds what the agent reads from /metrics.
const maxMetricsBytes = 32 << 20

func apiUsage(ctx context.Context, c kubernetes.Interface, p *protocol.CommandPayload, _ *Executor) (string, error) {
	if len(p.Params) > 0 {
		return "", errors.New("api_usage takes no params")
	}
	out := protocol.APIUsage{Served: []string{}, Deprecated: []protocol.DeprecatedAPI{}}
	groups, err := c.Discovery().ServerGroups()
	if err != nil {
		return "", fmt.Errorf("discovery: %w", err)
	}
	for _, g := range groups.Groups {
		for _, v := range g.Versions {
			out.Served = append(out.Served, v.GroupVersion)
		}
	}
	slices.Sort(out.Served)

	var raw []byte
	if rc := c.Discovery().RESTClient(); rc == nil {
		err = errors.New("no REST client")
	} else {
		raw, err = rc.Get().AbsPath("/metrics").DoRaw(ctx)
	}
	if err != nil {
		out.MetricsError = "the agent cannot read the API server's metrics (install it with collect.apiServerMetrics=true): " + err.Error()
	} else {
		if len(raw) > maxMetricsBytes {
			raw = raw[:maxMetricsBytes]
		}
		out.Deprecated = parseDeprecated(raw)
	}
	b, err := json.Marshal(out)
	return string(b), err
}

// parseDeprecated reads the samples set to 1 (requested since start).
func parseDeprecated(metrics []byte) []protocol.DeprecatedAPI {
	out := []protocol.DeprecatedAPI{}
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(metrics))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		m := deprecatedLine.FindStringSubmatch(sc.Text())
		if m == nil || m[2] == "0" {
			continue
		}
		l := map[string]string{}
		for _, kv := range labelPair.FindAllStringSubmatch(m[1], -1) {
			l[kv[1]] = strings.ReplaceAll(kv[2], `\"`, `"`)
		}
		d := protocol.DeprecatedAPI{Group: l["group"], Version: l["version"], Resource: l["resource"],
			Subresource: l["subresource"], RemovedRelease: l["removed_release"]}
		key := d.Group + "/" + d.Version + "/" + d.Resource + "/" + d.Subresource
		if d.Version == "" || d.Resource == "" || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, d)
	}
	return out
}
