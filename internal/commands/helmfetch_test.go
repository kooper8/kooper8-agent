package commands

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/oper8-live/oper8-protocol/protocol"
)

func digestOf(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func TestHTTPChartFetcher(t *testing.T) {
	chartData := []byte("not really a tgz, but the digest is what matters")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/web-1.0.0.tgz":
			if u, p, ok := r.BasicAuth(); r.URL.Query().Get("private") == "1" && (!ok || u != "u" || p != "p") {
				http.Error(w, "no", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write(chartData)
		case "/redirect-http":
			http.Redirect(w, r, "http://example.com/x.tgz", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	host := strings.Split(strings.TrimPrefix(srv.URL, "https://"), ":")[0]
	params := func(path string, digest string) map[string]string {
		return map[string]string{
			protocol.HelmSource: protocol.HelmSourceRepo, protocol.HelmChart: "web", protocol.HelmVersion: "1.0.0",
			protocol.HelmChartURL: srv.URL + path, protocol.HelmChartDigest: digest,
		}
	}
	tlsConf := srv.Client().Transport.(*http.Transport).TLSClientConfig
	ctx := context.Background()

	// A private address is refused unless its host is allowed.
	f := &HTTPChartFetcher{tlsConfig: tlsConf}
	if _, err := f.Fetch(ctx, params("/web-1.0.0.tgz", digestOf(chartData))); err == nil || !strings.Contains(err.Error(), "not a public address") {
		t.Fatalf("loopback: %v", err)
	}

	f = &HTTPChartFetcher{AllowedHosts: []string{host}, tlsConfig: tlsConf}
	got, err := f.Fetch(ctx, params("/web-1.0.0.tgz", digestOf(chartData)))
	if err != nil || string(got) != string(chartData) {
		t.Fatalf("fetch: %q %v", got, err)
	}
	if _, err := f.Fetch(ctx, params("/web-1.0.0.tgz", digestOf([]byte("other")))); err == nil || !strings.Contains(err.Error(), "not the") {
		t.Fatalf("digest mismatch: %v", err)
	}
	if _, err := f.Fetch(ctx, params("/redirect-http", digestOf(chartData))); err == nil || !strings.Contains(err.Error(), "non-https") {
		t.Fatalf("redirect to http: %v", err)
	}
	small := &HTTPChartFetcher{AllowedHosts: []string{host}, MaxBytes: 10, tlsConfig: tlsConf}
	if _, err := small.Fetch(ctx, params("/web-1.0.0.tgz", digestOf(chartData))); err == nil || !strings.Contains(err.Error(), "over") {
		t.Fatalf("size limit: %v", err)
	}
	other := &HTTPChartFetcher{AllowedHosts: []string{"charts.example.com"}, tlsConfig: tlsConf}
	if _, err := other.Fetch(ctx, params("/web-1.0.0.tgz", digestOf(chartData))); err == nil || !strings.Contains(err.Error(), "HELM_CHART_HOSTS") {
		t.Fatalf("host allowlist: %v", err)
	}

	// Credentials come from the agent's file, by URL prefix.
	priv := &HTTPChartFetcher{AllowedHosts: []string{host}, tlsConfig: tlsConf,
		Credentials: []HelmCredential{{URLPrefix: "https://elsewhere.example.com/", Username: "x", Password: "y"}, {URLPrefix: srv.URL + "/", Username: "u", Password: "p"}}}
	if _, err := priv.Fetch(ctx, params("/web-1.0.0.tgz?private=1", digestOf(chartData))); err != nil {
		t.Fatalf("private repo: %v", err)
	}
	if _, err := f.Fetch(ctx, params("/web-1.0.0.tgz?private=1", digestOf(chartData))); err == nil {
		t.Fatal("private repo without credentials")
	}
}

func TestPublicAddress(t *testing.T) {
	for addr, ok := range map[string]bool{
		"93.184.216.34:443": true, "[2606:2800:220:1::]:443": true,
		"127.0.0.1:443": false, "10.0.0.1:443": false, "192.168.1.1:443": false, "169.254.169.254:80": false,
		"100.64.0.1:443": false, "[::1]:443": false, "[fd00::1]:443": false, "0.0.0.0:443": false, "[::ffff:10.0.0.1]:443": false,
		"0.0.0.1:443": false, "198.18.0.1:443": false, "240.0.0.1:443": false, "192.0.0.8:443": false,
		"[64:ff9b::a00:1]:443": false, "[64:ff9b::a9fe:a9fe]:80": false, "[2002:a00:1::]:443": false,
		"[64:ff9b::5db8:d822]:443": true,
	} {
		if err := publicAddress(addr); (err == nil) != ok {
			t.Errorf("%s: %v", addr, err)
		}
	}
}

func TestCredentialFor(t *testing.T) {
	f := &HTTPChartFetcher{Credentials: []HelmCredential{
		{URLPrefix: "https://charts.example.com", Username: "root"},
		{URLPrefix: "https://charts.example.com/repo/", Username: "repo"},
	}}
	for raw, want := range map[string]string{
		"https://charts.example.com/x.tgz":             "root",
		"https://CHARTS.example.com/x.tgz":             "root",
		"https://charts.example.com/repo/x.tgz":        "repo",
		"https://charts.example.com/repo-other/x.tgz":  "root",
		"https://charts.example.com.evil.net/x.tgz":    "",
		"https://charts.example.com:8443/x.tgz":        "",
		"https://u:p@charts.example.com/x.tgz":         "",
		"http://charts.example.com/x.tgz":              "",
		"https://evil.net/https://charts.example.com/": "",
	} {
		got := ""
		if c := f.credentialFor(raw); c != nil {
			got = c.Username
		}
		if got != want {
			t.Errorf("%s: got %q, want %q", raw, got, want)
		}
	}
}

func TestRedirectDropsAuthorization(t *testing.T) {
	var gotAuth string
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
	}))
	defer target.Close()
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/x.tgz", http.StatusFound)
	}))
	defer origin.Close()
	pool := origin.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	pool.AddCert(target.Certificate())
	f := &HTTPChartFetcher{AllowedHosts: []string{"127.0.0.1"}, tlsConfig: &tls.Config{RootCAs: pool}}
	req, _ := http.NewRequest(http.MethodGet, origin.URL+"/x.tgz", nil)
	req.SetBasicAuth("u", "p")
	res, err := f.client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if gotAuth != "" {
		t.Fatalf("Authorization forwarded across hosts: %q", gotAuth)
	}
}

func TestLoadHelmCredentials(t *testing.T) {
	dir := t.TempDir()
	if c, err := LoadHelmCredentials(dir + "/missing.yaml"); err != nil || c != nil {
		t.Fatalf("missing file: %v %v", c, err)
	}
	path := dir + "/c.yaml"
	write := func(s string) {
		if err := writeFile(path, s); err != nil {
			t.Fatal(err)
		}
	}
	write("repositories:\n- urlPrefix: https://charts.example.com/\n  username: u\n  password: p\n")
	if c, err := LoadHelmCredentials(path); err != nil || len(c) != 1 || c[0].Username != "u" {
		t.Fatalf("load: %+v %v", c, err)
	}
	write("repositories:\n- urlPrefix: http://charts.example.com/\n")
	if _, err := LoadHelmCredentials(path); err == nil {
		t.Fatal("an http prefix")
	}
}

func writeFile(path, s string) error { return os.WriteFile(path, []byte(s), 0o600) }
