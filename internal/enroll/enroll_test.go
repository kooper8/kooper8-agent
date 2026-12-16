package enroll

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/oper8-live/oper8-protocol/protocol"

	"github.com/stretchr/testify/require"
)

func TestEnrollPersistsAndReloads(t *testing.T) {
	f := newFakeCA(t)
	dir := t.TempDir()
	m := f.manager(dir, "op8t_good")
	require.NoError(t, m.Init(context.Background()))
	c, err := m.Certificate()
	require.NoError(t, err, "bad cert")
	require.Equal(t, "c1", c.Leaf.Subject.CommonName, "bad cert")
	fi, err := os.Stat(filepath.Join(dir, "tls.key"))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), fi.Mode().Perm(), "key must be stored 0600")

	// Restart without a token: stored credentials are enough.
	m2 := f.manager(dir, "")
	require.NoError(t, m2.Init(context.Background()), "restart with stored creds")
	c2, _ := m2.Certificate()
	require.Equal(t, c.Certificate[0], c2.Certificate[0], "expected the stored certificate to be reused")
}

func TestEnrollFailures(t *testing.T) {
	f := newFakeCA(t)
	require.Error(t, f.manager(t.TempDir(), "").Init(context.Background()), "no creds and no token must fail")
	require.Error(t, f.manager(t.TempDir(), "op8t_bad").Init(context.Background()), "bad token must fail")
	// A server that issues a cert for a different cluster must be refused.
	f.issueCN = "other"
	require.Error(t, f.manager(t.TempDir(), "op8t_good").Init(context.Background()), "cert for another identity must be rejected")
	m := f.manager(t.TempDir(), "op8t_good")
	m.URL = "http://insecure"
	require.Error(t, m.Init(context.Background()), "plain http enrollment URL must be rejected")
}

func TestRenewRotatesKey(t *testing.T) {
	f := newFakeCA(t)
	f.ttl = 3 * time.Second // renew at ~2s
	m := f.manager(t.TempDir(), "op8t_good")
	require.NoError(t, m.Init(context.Background()))
	before, _ := m.Certificate()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)

	require.Eventually(t, func() bool { return f.renewals.Load() != 0 }, 6*time.Second, 50*time.Millisecond,
		"certificate was not renewed")
	time.Sleep(100 * time.Millisecond)
	after, _ := m.Certificate()
	require.False(t, after.PrivateKey.(*ecdsa.PrivateKey).Equal(before.PrivateKey), "renewal must generate a new private key")
}

// Timers stop while a machine sleeps but the clock moves on: the renewal must
// follow the clock, or the certificate expires before the timer fires.
func TestRenewsAfterSleep(t *testing.T) {
	f := newFakeCA(t) // certificates last an hour: renewal is due after 40 minutes
	m := f.manager(t.TempDir(), "op8t_good")
	var slept atomic.Int64
	m.Now = func() time.Time { return time.Now().Add(time.Duration(slept.Load())) }
	m.clockCheck = 10 * time.Millisecond
	require.NoError(t, m.Init(context.Background()))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); m.Run(ctx) }()
	defer func() { cancel(); <-done }()

	time.Sleep(200 * time.Millisecond)
	require.Zero(t, f.renewals.Load(), "renewed before it was due")
	slept.Store(int64(45 * time.Minute))
	require.Eventually(t, func() bool { return f.renewals.Load() != 0 }, 5*time.Second, 5*time.Millisecond,
		"not renewed after the machine slept past the renewal time")
}

// The control plane can issue agents' certificates from a CA other than the
// gateway's. The agent accepts them only if its CA file has both.
func TestSeparateAgentCA(t *testing.T) {
	f := newFakeCA(t)
	f.issuerKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "ca"}, // same name as the other, as in production
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true, MaxPathLenZero: true,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &f.issuerKey.PublicKey, f.issuerKey)
	f.issuer, _ = x509.ParseCertificate(der)

	require.Error(t, f.manager(t.TempDir(), "op8t_good").Init(context.Background()), "a certificate from a CA that is not in the CA file must be rejected")
	both, _ := os.ReadFile(f.caFile)
	both = append(both, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	require.NoError(t, os.WriteFile(f.caFile, both, 0o600))
	require.NoError(t, f.manager(t.TempDir(), "op8t_good").Init(context.Background()), "both CAs in the CA file")

	// The agent CA cannot pose as the gateway.
	skey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	sder, _ := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(4), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, f.issuer, &skey.PublicKey, f.issuerKey)
	fake := httptest.NewUnstartedServer(http.HandlerFunc(f.serve))
	fake.Config.ErrorLog = log.New(io.Discard, "", 0)
	fake.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{sder}, PrivateKey: skey}}}
	fake.StartTLS()
	t.Cleanup(fake.Close)
	m := f.manager(t.TempDir(), "op8t_good")
	m.URL = fake.URL
	require.Error(t, m.Init(context.Background()), "a gateway certificate from the agent CA must be rejected")
}

// fakeCA is a minimal stand-in for the control plane's enrollment endpoint.
type fakeCA struct {
	cert     *x509.Certificate
	key      *ecdsa.PrivateKey
	pool     *x509.CertPool
	caFile   string
	token    string
	issueCN  string        // CN to put in issued certs (to test identity checks)
	ttl      time.Duration // lifetime of issued certs
	renewals atomic.Int32
	srv      *httptest.Server

	// What signs agents' certificates: this CA unless a test replaces it.
	issuer    *x509.Certificate
	issuerKey *ecdsa.PrivateKey
}

func newFakeCA(t *testing.T) *fakeCA {
	t.Helper()
	f := &fakeCA{token: "op8t_good", issueCN: "c1", ttl: time.Hour}
	f.key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &f.key.PublicKey, f.key)
	f.cert, _ = x509.ParseCertificate(der)
	f.issuer, f.issuerKey = f.cert, f.key
	f.pool = x509.NewCertPool()
	f.pool.AddCert(f.cert)
	f.caFile = filepath.Join(t.TempDir(), "ca.crt")
	_ = os.WriteFile(f.caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)

	skey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	stmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:   time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	sder, _ := x509.CreateCertificate(rand.Reader, stmpl, f.cert, &skey.PublicKey, f.key)

	f.srv = httptest.NewUnstartedServer(http.HandlerFunc(f.serve))
	f.srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{sder}, PrivateKey: skey}},
		ClientCAs:    f.pool, ClientAuth: tls.VerifyClientCertIfGiven,
	}
	f.srv.StartTLS()
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeCA) serve(w http.ResponseWriter, r *http.Request) {
	var req protocol.EnrollRequest
	_ = json.NewDecoder(r.Body).Decode(&req)
	switch r.URL.Path {
	case protocol.EnrollPath:
		if req.JoinToken != f.token {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(protocol.ErrorResponse{Error: "bad token"})
			return
		}
	case protocol.RenewPath:
		if len(r.TLS.VerifiedChains) == 0 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		f.renewals.Add(1)
	}
	block, _ := pem.Decode([]byte(req.CSR))
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	now := time.Now()
	der, _ := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(now.UnixNano()), Subject: pkix.Name{CommonName: f.issueCN},
		NotBefore: now.Add(-time.Second), NotAfter: now.Add(f.ttl),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, f.issuer, csr.PublicKey, f.issuerKey)
	_ = json.NewEncoder(w).Encode(protocol.EnrollResponse{
		ClusterID:   f.issueCN,
		Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		NotAfter:    now.Add(f.ttl).Unix(),
	})
}

func (f *fakeCA) manager(dir, token string) *Manager {
	return &Manager{
		ClusterID: "c1", URL: f.srv.URL, JoinToken: token, CAFile: f.caFile,
		Store: DirStore{Dir: dir}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
}
