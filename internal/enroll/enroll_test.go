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
)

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

func TestEnrollPersistsAndReloads(t *testing.T) {
	f := newFakeCA(t)
	dir := t.TempDir()
	m := f.manager(dir, "op8t_good")
	if err := m.Init(context.Background()); err != nil {
		t.Fatal(err)
	}
	c, err := m.Certificate()
	if err != nil || c.Leaf.Subject.CommonName != "c1" {
		t.Fatalf("bad cert: %v", err)
	}
	if fi, err := os.Stat(filepath.Join(dir, "tls.key")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key must be stored 0600: %v %v", fi.Mode(), err)
	}

	// Restart without a token: stored credentials are enough.
	m2 := f.manager(dir, "")
	if err := m2.Init(context.Background()); err != nil {
		t.Fatalf("restart with stored creds: %v", err)
	}
	c2, _ := m2.Certificate()
	if string(c2.Certificate[0]) != string(c.Certificate[0]) {
		t.Fatal("expected the stored certificate to be reused")
	}
}

func TestEnrollFailures(t *testing.T) {
	f := newFakeCA(t)
	if err := f.manager(t.TempDir(), "").Init(context.Background()); err == nil {
		t.Fatal("no creds and no token must fail")
	}
	if err := f.manager(t.TempDir(), "op8t_bad").Init(context.Background()); err == nil {
		t.Fatal("bad token must fail")
	}
	// A server that issues a cert for a different cluster must be refused.
	f.issueCN = "other"
	if err := f.manager(t.TempDir(), "op8t_good").Init(context.Background()); err == nil {
		t.Fatal("cert for another identity must be rejected")
	}
	m := f.manager(t.TempDir(), "op8t_good")
	m.URL = "http://insecure"
	if err := m.Init(context.Background()); err == nil {
		t.Fatal("plain http enrollment URL must be rejected")
	}
}

func TestRenewRotatesKey(t *testing.T) {
	f := newFakeCA(t)
	f.ttl = 3 * time.Second // renew at ~2s
	m := f.manager(t.TempDir(), "op8t_good")
	if err := m.Init(context.Background()); err != nil {
		t.Fatal(err)
	}
	before, _ := m.Certificate()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)

	deadline := time.Now().Add(6 * time.Second)
	for f.renewals.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("certificate was not renewed")
		}
		time.Sleep(50 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	after, _ := m.Certificate()
	if after.PrivateKey.(*ecdsa.PrivateKey).Equal(before.PrivateKey) {
		t.Fatal("renewal must generate a new private key")
	}
}

// Timers stop while a machine sleeps but the clock moves on: the renewal must
// follow the clock, or the certificate expires before the timer fires.
func TestRenewsAfterSleep(t *testing.T) {
	f := newFakeCA(t) // certificates last an hour: renewal is due after 40 minutes
	m := f.manager(t.TempDir(), "op8t_good")
	var slept atomic.Int64
	m.Now = func() time.Time { return time.Now().Add(time.Duration(slept.Load())) }
	m.clockCheck = 10 * time.Millisecond
	if err := m.Init(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); m.Run(ctx) }()
	defer func() { cancel(); <-done }()

	time.Sleep(200 * time.Millisecond)
	if n := f.renewals.Load(); n != 0 {
		t.Fatalf("renewed %d times before it was due", n)
	}
	slept.Store(int64(45 * time.Minute))
	for deadline := time.Now().Add(5 * time.Second); f.renewals.Load() == 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("not renewed after the machine slept past the renewal time")
		}
	}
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

	if err := f.manager(t.TempDir(), "op8t_good").Init(context.Background()); err == nil {
		t.Fatal("a certificate from a CA that is not in the CA file must be rejected")
	}
	both, _ := os.ReadFile(f.caFile)
	both = append(both, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	if err := os.WriteFile(f.caFile, both, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := f.manager(t.TempDir(), "op8t_good").Init(context.Background()); err != nil {
		t.Fatalf("both CAs in the CA file: %v", err)
	}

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
	if err := m.Init(context.Background()); err == nil {
		t.Fatal("a gateway certificate from the agent CA must be rejected")
	}
}
