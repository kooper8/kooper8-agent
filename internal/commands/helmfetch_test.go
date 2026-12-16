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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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
	_, err := f.Fetch(ctx, params("/web-1.0.0.tgz", digestOf(chartData)))
	require.ErrorContains(t, err, "not a public address", "loopback")

	f = &HTTPChartFetcher{AllowedHosts: []string{host}, tlsConfig: tlsConf}
	got, err := f.Fetch(ctx, params("/web-1.0.0.tgz", digestOf(chartData)))
	require.NoError(t, err)
	require.Equal(t, string(chartData), string(got))
	_, err = f.Fetch(ctx, params("/web-1.0.0.tgz", digestOf([]byte("other"))))
	require.ErrorContains(t, err, "not the", "digest mismatch")
	_, err = f.Fetch(ctx, params("/redirect-http", digestOf(chartData)))
	require.ErrorContains(t, err, "non-https", "redirect to http")
	small := &HTTPChartFetcher{AllowedHosts: []string{host}, MaxBytes: 10, tlsConfig: tlsConf}
	_, err = small.Fetch(ctx, params("/web-1.0.0.tgz", digestOf(chartData)))
	require.ErrorContains(t, err, "over", "size limit")
	other := &HTTPChartFetcher{AllowedHosts: []string{"charts.example.com"}, tlsConfig: tlsConf}
	_, err = other.Fetch(ctx, params("/web-1.0.0.tgz", digestOf(chartData)))
	require.ErrorContains(t, err, "HELM_CHART_HOSTS", "host allowlist")

	// Credentials come from the agent's file, by URL prefix.
	priv := &HTTPChartFetcher{AllowedHosts: []string{host}, tlsConfig: tlsConf,
		Credentials: []HelmCredential{{URLPrefix: "https://elsewhere.example.com/", Username: "x", Password: "y"}, {URLPrefix: srv.URL + "/", Username: "u", Password: "p"}}}
	_, err = priv.Fetch(ctx, params("/web-1.0.0.tgz?private=1", digestOf(chartData)))
	require.NoError(t, err, "private repo")
	_, err = f.Fetch(ctx, params("/web-1.0.0.tgz?private=1", digestOf(chartData)))
	require.Error(t, err, "private repo without credentials")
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
		if ok {
			assert.NoError(t, publicAddress(addr), addr)
		} else {
			assert.Error(t, publicAddress(addr), addr)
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
		assert.Equal(t, want, got, raw)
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
	require.NoError(t, err)
	res.Body.Close()
	require.Empty(t, gotAuth, "Authorization forwarded across hosts")
}

func TestLoadHelmCredentials(t *testing.T) {
	dir := t.TempDir()
	c, err := LoadHelmCredentials(dir + "/missing.yaml")
	require.NoError(t, err, "missing file")
	require.Nil(t, c, "missing file")
	path := dir + "/c.yaml"
	write := func(s string) {
		require.NoError(t, writeFile(path, s))
	}
	write("repositories:\n- urlPrefix: https://charts.example.com/\n  username: u\n  password: p\n")
	c, err = LoadHelmCredentials(path)
	require.NoError(t, err)
	require.Len(t, c, 1)
	require.Equal(t, "u", c[0].Username)
	write("repositories:\n- urlPrefix: http://charts.example.com/\n")
	_, err = LoadHelmCredentials(path)
	require.Error(t, err, "an http prefix")
}

func digestOf(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func writeFile(path, s string) error { return os.WriteFile(path, []byte(s), 0o600) }
