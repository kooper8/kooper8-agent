package commands

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/client-go/kubernetes"

	"github.com/oper8-live/oper8-protocol/protocol"
)

const (
	vulnReportsPath = "/apis/aquasecurity.github.io/v1alpha1/vulnerabilityreports"
	// Bounds on one answer: the gateway takes 16 MiB a message.
	maxVulnReports      = 5000
	maxVulnsPerReport   = 1000
	maxVulnOutputBytes  = 10 << 20
	maxVulnTextLen      = 200
	vulnReportsPageSize = 200
)

// trivyReport is the part of a VulnerabilityReport the agent reads.
type trivyReport struct {
	Metadata struct {
		Namespace string            `json:"namespace"`
		Labels    map[string]string `json:"labels"`
	} `json:"metadata"`
	Report struct {
		UpdateTimestamp time.Time `json:"updateTimestamp"`
		Scanner         struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"scanner"`
		Registry struct {
			Server string `json:"server"`
		} `json:"registry"`
		Artifact struct {
			Repository string `json:"repository"`
			Tag        string `json:"tag"`
			Digest     string `json:"digest"`
		} `json:"artifact"`
		OS struct {
			Family string `json:"family"`
			Name   string `json:"name"`
		} `json:"os"`
		Summary struct {
			Critical int `json:"criticalCount"`
			High     int `json:"highCount"`
			Medium   int `json:"mediumCount"`
			Low      int `json:"lowCount"`
			Unknown  int `json:"unknownCount"`
		} `json:"summary"`
		Vulnerabilities []struct {
			ID        string   `json:"vulnerabilityID"`
			Resource  string   `json:"resource"`
			Installed string   `json:"installedVersion"`
			Fixed     string   `json:"fixedVersion"`
			Severity  string   `json:"severity"`
			Title     string   `json:"title"`
			Link      string   `json:"primaryLink"`
			Score     *float64 `json:"score"`
		} `json:"vulnerabilities"`
	} `json:"report"`
}

type trivyList struct {
	Metadata struct {
		Continue string `json:"continue"`
	} `json:"metadata"`
	Items []trivyReport `json:"items"`
}

func vulnReports(ctx context.Context, c kubernetes.Interface, p *protocol.CommandPayload, _ *Executor) (string, error) {
	min := "LOW"
	for k, v := range p.Params {
		if k != "minSeverity" {
			return "", fmt.Errorf("vulnerability_reports takes no param %q", k)
		}
		if !slices.Contains(protocol.Severities, v) {
			return "", fmt.Errorf("minSeverity must be one of %s", strings.Join(protocol.Severities, ", "))
		}
		min = v
	}
	rc := c.Discovery().RESTClient()
	if rc == nil {
		return "", errors.New("no REST client")
	}
	get := func(cont string) ([]byte, error) {
		req := rc.Get().AbsPath(vulnReportsPath).Param("limit", fmt.Sprint(vulnReportsPageSize))
		if cont != "" {
			req = req.Param("continue", cont)
		}
		return req.DoRaw(ctx)
	}
	out, err := readVulnReports(get, min)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(out)
	return string(b), err
}

// readVulnReports pages through the reports and summarizes them.
func readVulnReports(get func(cont string) ([]byte, error), min string) (protocol.VulnReports, error) {
	out := protocol.VulnReports{Reports: []protocol.VulnReport{}}
	cont, size := "", 0
	for {
		raw, err := get(cont)
		switch {
		case apierrors.IsNotFound(err):
			out.Reason = "this cluster does not serve VulnerabilityReports (aquasecurity.github.io): install Trivy Operator to scan its images"
			out.Code = protocol.VulnNoScanner
			return out, nil
		case apierrors.IsForbidden(err):
			// The API server checks RBAC before it looks the resource up, so
			// this also hides a missing Trivy Operator.
			out.Reason = "the agent is not allowed to list VulnerabilityReports: upgrade its Helm release with collect.vulnerabilityReports=true, and install Trivy Operator if it is not installed"
			out.Code = protocol.VulnForbidden
			return out, nil
		case err != nil:
			return out, err
		}
		var page trivyList
		if err := json.Unmarshal(raw, &page); err != nil {
			return out, fmt.Errorf("vulnerability reports: %w", err)
		}
		out.Available = true
		for _, r := range page.Items {
			if len(out.Reports) == maxVulnReports || size > maxVulnOutputBytes {
				out.Truncated = true
				return out, nil
			}
			vr := summarizeVulnReport(r, min)
			b, _ := json.Marshal(vr)
			if size+len(b) > maxVulnOutputBytes {
				// Keep the report and its counts, without the findings.
				vr.Omitted += len(vr.Vulnerabilities)
				vr.Vulnerabilities = []protocol.Vuln{}
				out.Truncated = true
				b, _ = json.Marshal(vr)
			}
			size += len(b)
			out.Reports = append(out.Reports, vr)
		}
		if cont = page.Metadata.Continue; cont == "" {
			return out, nil
		}
	}
}

func cutText(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > maxVulnTextLen {
		s = s[:maxVulnTextLen] + "…"
	}
	return s
}

func summarizeVulnReport(r trivyReport, min string) protocol.VulnReport {
	l := r.Metadata.Labels
	rep := r.Report
	vr := protocol.VulnReport{
		Namespace: r.Metadata.Namespace, OwnerKind: cutText(l["trivy-operator.resource.kind"]), OwnerName: cutText(l["trivy-operator.resource.name"]),
		Container: cutText(l["trivy-operator.container.name"]), Registry: cutText(rep.Registry.Server), Repository: cutText(rep.Artifact.Repository),
		Tag: cutText(rep.Artifact.Tag), Digest: cutText(rep.Artifact.Digest), Scanner: cutText(strings.TrimSpace(rep.Scanner.Name + " " + rep.Scanner.Version)),
		OS: cutText(strings.TrimSpace(rep.OS.Family + " " + rep.OS.Name)), ScannedAt: rep.UpdateTimestamp,
		Counts:          protocol.VulnCount{Critical: rep.Summary.Critical, High: rep.Summary.High, Medium: rep.Summary.Medium, Low: rep.Summary.Low, Unknown: rep.Summary.Unknown},
		Vulnerabilities: []protocol.Vuln{},
	}
	if !strings.HasPrefix(vr.Digest, "sha256:") {
		vr.Digest = ""
	}
	limit := slices.Index(protocol.Severities, min)
	for _, v := range rep.Vulnerabilities {
		sev := strings.ToUpper(v.Severity)
		i := slices.Index(protocol.Severities, sev)
		if i < 0 {
			sev, i = "UNKNOWN", len(protocol.Severities)-1
		}
		if i > limit {
			continue
		}
		if len(vr.Vulnerabilities) == maxVulnsPerReport {
			vr.Omitted++
			continue
		}
		x := protocol.Vuln{ID: cutText(v.ID), Severity: sev, Package: cutText(v.Resource), Installed: cutText(v.Installed), Fixed: cutText(v.Fixed), Title: cutText(v.Title)}
		if v.Score != nil {
			x.Score = *v.Score
		}
		if u, err := url.Parse(v.Link); err == nil && u.Scheme == "https" && u.Host != "" && len(v.Link) <= 300 {
			x.Link = v.Link
		}
		vr.Vulnerabilities = append(vr.Vulnerabilities, x)
	}
	return vr
}
