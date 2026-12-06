// Package enroll bootstraps and rotates the agent's mTLS identity.
//
//  1. On first start the agent generates an ECDSA P-256 key IN THE CLUSTER,
//     sends only a CSR plus a one-time join token, and receives a short-lived
//     client certificate. The private key never leaves the cluster.
//  2. It persists key+cert (Kubernetes Secret, or a directory in dev) so a
//     restart does not need a new token.
//  3. At 2/3 of the certificate lifetime it generates a NEW key and renews
//     over mTLS with the current certificate. A revoked cluster is refused at
//     renewal and locks itself out within one certificate lifetime.
//
// The CA bundle returned by the server is ignored on purpose: the agent keeps
// trusting only the CA it was installed with, so a compromised enrollment
// endpoint cannot swap the trust root.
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

// Store persists the agent's key and certificate between restarts.
type Store interface {
	Load(ctx context.Context) (certPEM, keyPEM []byte, err error) // ErrNoCredentials if empty
	Save(ctx context.Context, certPEM, keyPEM []byte) error
}

type Manager struct {
	ClusterID string
	URL       string // https://host:port of the enrollment endpoint
	JoinToken string
	CAFile    string // pinned trust root for the enrollment endpoint
	Store     Store
	Log       *slog.Logger
	Now       func() time.Time

	mu   sync.RWMutex
	cert *tls.Certificate
	leaf *x509.Certificate
}

// Init makes sure a usable certificate exists: stored, or freshly enrolled.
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

// Certificate is plugged into tls.Config.GetClientCertificate.
func (m *Manager) Certificate() (*tls.Certificate, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.cert == nil {
		return nil, errors.New("agent has no certificate yet")
	}
	return m.cert, nil
}

// Run renews the certificate until ctx is cancelled.
func (m *Manager) Run(ctx context.Context) {
	backoff := 30 * time.Second
	for {
		m.mu.RLock()
		leaf := m.leaf
		m.mu.RUnlock()
		renewAt := leaf.NotBefore.Add(leaf.NotAfter.Sub(leaf.NotBefore) * 2 / 3)
		wait := renewAt.Sub(m.Now())
		if wait > 0 {
			m.Log.Info("next certificate renewal scheduled", "at", renewAt.UTC())
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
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
		// Keep running with the in-memory cert; we only lose it on restart.
		m.Log.Error("could not persist agent credentials", "err", err)
	}
	m.Log.Info("agent certificate issued", "via", path, "notAfter", m.leaf.NotAfter.UTC())
	return nil
}

// set validates and installs a key pair. The certificate must be for this
// cluster and must chain to the pinned CA, so a misbehaving server cannot
// hand us an identity we would then present elsewhere.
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
	// Expired stored certs fail here too; Init then falls back to enrolling.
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
