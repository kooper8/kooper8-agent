// Package enroll obtains and rotates the agent's mTLS certificate. The key is
// generated in the cluster and never leaves it; the certificate is renewed
// with a fresh key at 2/3 of its lifetime. Any CA the server returns is
// ignored, so a compromised enrollment endpoint cannot replace the trust root.
package enroll

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	mrand "math/rand/v2"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/oper8-live/oper8-protocol/protocol"
)

var ErrNoCredentials = errors.New("no stored credentials")

type Store interface {
	// Load returns ErrNoCredentials when nothing is stored.
	Load(ctx context.Context) (certPEM, keyPEM []byte, err error)
	Save(ctx context.Context, certPEM, keyPEM []byte) error
}

type Manager struct {
	ClusterID string
	URL       string
	JoinToken string
	CAFile    string
	Store     Store
	Log       *slog.Logger
	Now       func() time.Time

	clockCheck time.Duration // how often to look at the clock; default a minute

	mu   sync.RWMutex
	cert *tls.Certificate
	leaf *x509.Certificate
}

// Init loads a valid stored certificate, or enrolls with the join token.
func (m *Manager) Init(ctx context.Context) error {
	if m.Now == nil {
		m.Now = time.Now
	}
	if !strings.HasPrefix(m.URL, "https://") {
		return errors.New("enrollment URL must be https://")
	}
	certPEM, keyPEM, err := m.Store.Load(ctx)
	switch {
	case err == nil:
		if err := m.set(certPEM, keyPEM); err != nil {
			m.Log.Warn("stored credentials unusable (expired or wrong CA), re-enrolling", "err", err)
			break
		}
		m.Log.Info("loaded stored agent certificate", "notAfter", m.leaf.NotAfter.UTC())
		return nil
	case !errors.Is(err, ErrNoCredentials):
		return fmt.Errorf("load credentials: %w", err)
	}

	if m.JoinToken == "" {
		return errors.New("no valid stored certificate and no join token: create a join token for this cluster and set JOIN_TOKEN")
	}
	return m.request(ctx, protocol.EnrollPath, m.JoinToken, nil)
}

func (m *Manager) Certificate() (*tls.Certificate, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.cert == nil {
		return nil, errors.New("agent has no certificate yet")
	}
	return m.cert, nil
}

// Run renews the certificate until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	backoff := 30 * time.Second
	for {
		m.mu.RLock()
		leaf := m.leaf
		m.mu.RUnlock()
		renewAt := leaf.NotBefore.Add(leaf.NotAfter.Sub(leaf.NotBefore) * 2 / 3)
		if m.Now().Before(renewAt) {
			m.Log.Info("next certificate renewal scheduled", "at", renewAt.UTC())
			if !m.waitUntil(ctx, renewAt) {
				return
			}
		}
		current, err := m.Certificate()
		if err == nil {
			err = m.request(ctx, protocol.RenewPath, "", current)
		}
		if err == nil {
			backoff = 30 * time.Second
			continue
		}
		if ctx.Err() != nil {
			return
		}
		sleep := backoff/2 + time.Duration(mrand.Int64N(int64(backoff/2)))
		m.Log.Error("certificate renewal failed", "err", err, "retryIn", sleep.Round(time.Second), "expires", leaf.NotAfter.UTC())
		select {
		case <-ctx.Done():
			return
		case <-time.After(sleep):
		}
		backoff = min(backoff*2, 5*time.Minute)
	}
}

// waitUntil waits for the wall clock to reach t, and reports false if ctx ends
// first. Timers stop while a machine sleeps, so one long timer could fire
// hours late, after the certificate expired: this looks at the clock again
// every minute instead.
func (m *Manager) waitUntil(ctx context.Context, t time.Time) bool {
	every := m.clockCheck
	if every <= 0 {
		every = time.Minute
	}
	for {
		// t comes from a certificate and has no monotonic reading, so this
		// compares wall clocks.
		wait := t.Sub(m.Now())
		if wait <= 0 {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(min(wait, every)):
		}
	}
}

func (m *Manager) request(ctx context.Context, path, token string, clientCert *tls.Certificate) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: m.ClusterID}}, key)
	if err != nil {
		return err
	}
	body, _ := json.Marshal(protocol.EnrollRequest{
		JoinToken: token,
		CSR:       string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})),
	})

	client, err := m.httpClient(clientCert)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(m.URL, "/")+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		var e protocol.ErrorResponse
		_ = json.Unmarshal(raw, &e)
		return fmt.Errorf("%s: HTTP %d: %s", path, resp.StatusCode, e.Error)
	}
	var out protocol.EnrollResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return fmt.Errorf("%s: bad response: %w", path, err)
	}

	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	certPEM := []byte(out.Certificate)
	if err := m.set(certPEM, keyPEM); err != nil {
		return fmt.Errorf("issued certificate rejected: %w", err)
	}
	if err := m.Store.Save(ctx, certPEM, keyPEM); err != nil {
		m.Log.Error("could not persist agent credentials", "err", err)
	}
	m.Log.Info("agent certificate issued", "via", path, "notAfter", m.leaf.NotAfter.UTC())
	return nil
}

// set installs a key pair only if its certificate names this cluster and
// chains to the pinned CA.
func (m *Manager) set(certPEM, keyPEM []byte) error {
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return err
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return err
	}
	if leaf.Subject.CommonName != m.ClusterID {
		return fmt.Errorf("certificate is for %q, this agent is %q", leaf.Subject.CommonName, m.ClusterID)
	}
	pool, err := m.caPool()
	if err != nil {
		return err
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, CurrentTime: m.Now(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return fmt.Errorf("certificate does not verify against pinned CA: %w", err)
	}
	pair.Leaf = leaf
	m.mu.Lock()
	m.cert, m.leaf = &pair, leaf
	m.mu.Unlock()
	return nil
}

func (m *Manager) caPool() (*x509.CertPool, error) {
	caPEM, err := os.ReadFile(m.CAFile)
	if err != nil {
		return nil, fmt.Errorf("read backend CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("backend CA file contains no certificates")
	}
	return pool, nil
}

func (m *Manager) httpClient(clientCert *tls.Certificate) (*http.Client, error) {
	pool, err := m.caPool()
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool}
	if clientCert != nil {
		cfg.Certificates = []tls.Certificate{*clientCert}
	}
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			Proxy:               http.ProxyFromEnvironment,
			TLSClientConfig:     cfg,
			TLSHandshakeTimeout: 10 * time.Second,
		},
	}, nil
}
