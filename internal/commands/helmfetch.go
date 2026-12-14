package commands

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"

	"helm.sh/helm/v3/pkg/registry"
	"sigs.k8s.io/yaml"

	"github.com/oper8-live/oper8-protocol/protocol"
)

// ChartFetcher downloads a chart and checks it against the approved digest.
type ChartFetcher interface {
	Fetch(ctx context.Context, params map[string]string) ([]byte, error)
}

// HelmCredential comes from the agent's own file; credentials never travel in commands.
type HelmCredential struct {
	URLPrefix string `json:"urlPrefix"`
	Username  string `json:"username"`
	Password  string `json:"password"`
}

func LoadHelmCredentials(path string) ([]HelmCredential, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) || path == "" {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var f struct {
		Repositories []HelmCredential `json:"repositories"`
	}
	if err := yaml.UnmarshalStrict(b, &f); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for i, c := range f.Repositories {
		u, err := url.Parse(c.URLPrefix)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return nil, fmt.Errorf("%s: repositories[%d].urlPrefix must be an https URL without credentials, query or fragment", path, i)
		}
	}
	return f.Repositories, nil
}

// HTTPChartFetcher fetches from https repositories and OCI registries. It
// refuses non-public addresses, so a command cannot probe the cluster network,
// unless the host is in AllowedHosts, which also restricts sources when set.
type HTTPChartFetcher struct {
	AllowedHosts   []string
	MaxBytes       int64
	Credentials    []HelmCredential
	RegistryConfig string
	Timeout        time.Duration

	tlsConfig *tls.Config
}

func (f *HTTPChartFetcher) Fetch(ctx context.Context, params map[string]string) ([]byte, error) {
	max := f.MaxBytes
	if max <= 0 {
		max = protocol.MaxHelmChartBytes
	}
	timeout := f.Timeout
	if timeout <= 0 {
		timeout = 45 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	want := params[protocol.HelmChartDigest]
	var data []byte
	var err error
	switch params[protocol.HelmSource] {
	case protocol.HelmSourceRepo:
		data, err = f.fetchRepo(ctx, params[protocol.HelmChartURL], max)
	case protocol.HelmSourceOCI:
		data, err = f.fetchOCI(ctx, params[protocol.HelmChartRef], want, max)
	default:
		return nil, errors.New("unknown chart source")
	}
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("the chart is over %d MiB", max>>20)
	}
	sum := sha256.Sum256(data)
	got := "sha256:" + hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		return nil, fmt.Errorf("the chart's digest is %s, not the %s that was approved", got, want)
	}
	return data, nil
}

func (f *HTTPChartFetcher) hostAllowed(host string) error {
	if len(f.AllowedHosts) > 0 && !slices.Contains(f.AllowedHosts, strings.ToLower(host)) {
		return fmt.Errorf("charts from %s are not allowed on this cluster (HELM_CHART_HOSTS)", host)
	}
	return nil
}

// client dials only public addresses or allowed hosts, redirects included.
// A configured proxy is the operator's own and is allowed.
func (f *HTTPChartFetcher) client() *http.Client {
	proxies := proxyHosts()
	allowed := func(host string) bool {
		return slices.Contains(f.AllowedHosts, strings.ToLower(host)) || slices.Contains(proxies, strings.ToLower(host))
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	tr := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		TLSHandshakeTimeout: 10 * time.Second,
		TLSClientConfig:     f.tlsConfig,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, _, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			d := *dialer
			if !allowed(host) {
				d.Control = func(_, address string, _ syscall.RawConn) error {
					return publicAddress(address)
				}
			}
			return d.DialContext(ctx, network, addr)
		},
	}
	return &http.Client{
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("too many redirects")
			}
			if req.URL.Scheme != "https" {
				return errors.New("redirected to a non-https URL")
			}
			if !strings.EqualFold(req.URL.Host, via[0].URL.Host) {
				req.Header.Del("Authorization")
			}
			return f.hostAllowed(req.URL.Hostname())
		},
	}
}

func proxyHosts() []string {
	var out []string
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"} {
		if u, err := url.Parse(os.Getenv(k)); err == nil && u.Hostname() != "" {
			out = append(out, strings.ToLower(u.Hostname()))
		}
	}
	return out
}

// nonPublicRanges are special-purpose ranges the netip predicates miss.
var nonPublicRanges = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // CGNAT
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

// IPv6 ranges that carry an IPv4 address and can be routed to it.
var (
	nat64WellKnown = netip.MustParsePrefix("64:ff9b::/96")
	nat64Local     = netip.MustParsePrefix("64:ff9b:1::/48")
	sixToFour      = netip.MustParsePrefix("2002::/16")
)

// publicAddress refuses anything that is not a public unicast address,
// including cloud metadata (link-local) and IPv4 embedded in NAT64/6to4.
func publicAddress(address string) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	a := ap.Addr().Unmap()
	if !isPublic(a) {
		return fmt.Errorf("refusing to fetch a chart from %s: not a public address (list the host in HELM_CHART_HOSTS to allow it)", a)
	}
	return nil
}

func isPublic(a netip.Addr) bool {
	if a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsUnspecified() || a.IsMulticast() || a.IsInterfaceLocalMulticast() {
		return false
	}
	for _, p := range nonPublicRanges {
		if p.Contains(a) {
			return false
		}
	}
	if v4, ok := embeddedIPv4(a); ok {
		return isPublic(v4)
	}
	return true
}

func embeddedIPv4(a netip.Addr) (netip.Addr, bool) {
	b := a.As16()
	switch {
	case !a.Is6():
		return netip.Addr{}, false
	case nat64WellKnown.Contains(a), nat64Local.Contains(a):
		return netip.AddrFrom4([4]byte(b[12:16])), true
	case sixToFour.Contains(a):
		return netip.AddrFrom4([4]byte(b[2:6])), true
	}
	return netip.Addr{}, false
}

func (f *HTTPChartFetcher) fetchRepo(ctx context.Context, raw string, max int64) ([]byte, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" {
		return nil, errors.New("chartURL must be https")
	}
	if err := f.hostAllowed(u.Hostname()); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, err
	}
	if c := f.credentialFor(raw); c != nil {
		req.SetBasicAuth(c.Username, c.Password)
	}
	res, err := f.client().Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetching the chart: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetching the chart: %s", res.Status)
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, max+1))
	if err != nil {
		return nil, fmt.Errorf("fetching the chart: %w", err)
	}
	return data, nil
}

// credentialFor returns the credential with the longest prefix matching
// raw on scheme, exact host and whole path segments, so a prefix of
// https://charts.example.com never matches https://charts.example.com.evil.net.
func (f *HTTPChartFetcher) credentialFor(raw string) *HelmCredential {
	target, err := url.Parse(raw)
	if err != nil {
		return nil
	}
	var best *HelmCredential
	bestLen := -1
	for i, c := range f.Credentials {
		prefix, err := url.Parse(c.URLPrefix)
		if err != nil || !urlUnder(target, prefix) {
			continue
		}
		if l := len(prefix.Path); l > bestLen {
			best, bestLen = &f.Credentials[i], l
		}
	}
	return best
}

func urlUnder(target, prefix *url.URL) bool {
	if !strings.EqualFold(target.Scheme, prefix.Scheme) || !strings.EqualFold(target.Host, prefix.Host) || target.User != nil {
		return false
	}
	dir := strings.TrimSuffix(prefix.Path, "/")
	return target.Path == dir || strings.HasPrefix(target.Path, dir+"/")
}

func (f *HTTPChartFetcher) fetchOCI(ctx context.Context, ref, layerDigest string, max int64) ([]byte, error) {
	repo, manifestDigest, err := protocol.SplitOCIRef(ref)
	if err != nil {
		return nil, err
	}
	host, _, _ := strings.Cut(repo, "/")
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if err := f.hostAllowed(host); err != nil {
		return nil, err
	}
	opts := []registry.ClientOption{registry.ClientOptWriter(io.Discard), registry.ClientOptHTTPClient(f.client())}
	if f.RegistryConfig != "" {
		if _, err := os.Stat(f.RegistryConfig); err == nil {
			opts = append(opts, registry.ClientOptCredentialsFile(f.RegistryConfig))
		}
	}
	rc, err := registry.NewClient(opts...)
	if err != nil {
		return nil, err
	}
	type result struct {
		r   *registry.PullResult
		err error
	}
	done := make(chan result, 1)
	go func() {
		r, err := rc.Pull(repo+"@"+manifestDigest, registry.PullOptWithChart(true))
		done <- result{r, err}
	}()
	var r result
	select {
	case <-ctx.Done():
		return nil, fmt.Errorf("fetching the chart: %w", ctx.Err())
	case r = <-done:
	}
	if r.err != nil {
		return nil, fmt.Errorf("fetching the chart: %w", r.err)
	}
	switch {
	case r.r.Manifest.Digest != manifestDigest:
		return nil, fmt.Errorf("the registry served manifest %s, not %s", r.r.Manifest.Digest, manifestDigest)
	case r.r.Chart == nil || r.r.Chart.Digest != layerDigest:
		return nil, errors.New("the chart layer is not the one that was approved")
	case int64(len(r.r.Chart.Data)) > max:
		return nil, fmt.Errorf("the chart is over %d MiB", max>>20)
	}
	return bytes.Clone(r.r.Chart.Data), nil
}
