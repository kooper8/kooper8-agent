// Package commands verifies and runs commands from the backend. The mTLS
// channel alone is not trusted: every command must carry an Ed25519 signature
// from a key held apart from the backend's web tier.
package commands

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/oper8-live/oper8-protocol/protocol"
)

const (
	MaxCommandLifetime = 5 * time.Minute
	ClockSkew          = 30 * time.Second
	maxNonces          = 10000
)

var ErrReplay = errors.New("replayed command (nonce already used)")

type Verifier struct {
	pubKeys   []ed25519.PublicKey
	clusterID string
	now       func() time.Time
	// notBefore rejects commands issued before start: the nonce cache does not survive restarts.
	notBefore time.Time

	mu             sync.Mutex
	nonceExpiresAt map[string]time.Time
}

func NewVerifier(clusterID string, keys ...ed25519.PublicKey) *Verifier {
	return &Verifier{pubKeys: keys, clusterID: clusterID, now: time.Now, notBefore: time.Now(), nonceExpiresAt: map[string]time.Time{}}
}

// LoadPublicKeys reads one or more PEM Ed25519 public keys; several allow key rotation.
func LoadPublicKeys(path string) ([]ed25519.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var keys []ed25519.PublicKey
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		pub, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse public key: %w", err)
		}
		edKey, ok := pub.(ed25519.PublicKey)
		if !ok {
			return nil, errors.New("command signing key must be Ed25519")
		}
		keys = append(keys, edKey)
	}
	if len(keys) == 0 {
		return nil, errors.New("no PEM public keys found")
	}
	return keys, nil
}

// Verify checks signature, cluster binding, freshness and replay; nothing in
// the payload is read before the signature passes.
func (v *Verifier) Verify(sc protocol.SignedCommand) (*protocol.CommandPayload, error) {
	payload, err := base64.StdEncoding.DecodeString(sc.Payload)
	if err != nil {
		return nil, errors.New("payload is not valid base64")
	}
	sig, err := base64.StdEncoding.DecodeString(sc.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, errors.New("malformed signature")
	}
	if !v.signatureValid(payload, sig) {
		return nil, errors.New("invalid signature")
	}

	var p protocol.CommandPayload
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("decode payload: %w", err)
	}

	if p.ClusterID != v.clusterID {
		return nil, fmt.Errorf("command is for cluster %q, this is %q", p.ClusterID, v.clusterID)
	}
	if p.ID == "" || len(p.Nonce) < 16 {
		return nil, errors.New("missing id or nonce too short")
	}

	issued, expires := time.Unix(p.IssuedAt, 0), time.Unix(p.ExpiresAt, 0)
	now := v.now()
	switch {
	case !expires.After(issued):
		return nil, errors.New("expiresAt must be after issuedAt")
	case expires.Sub(issued) > MaxCommandLifetime:
		return nil, fmt.Errorf("command lifetime exceeds %s", MaxCommandLifetime)
	case now.Before(issued.Add(-ClockSkew)):
		return nil, errors.New("command issued in the future (check clocks)")
	case now.After(expires):
		return nil, errors.New("command expired")
	case issued.Before(v.notBefore.Add(-ClockSkew)):
		return nil, errors.New("command issued before agent start (possible replay)")
	}

	if err := v.markNonce(p.Nonce, expires.Add(ClockSkew), now); err != nil {
		return nil, err
	}
	return &p, nil
}

// Seed adds nonces another replica already accepted (from the command
// journal), so a new leader refuses them as replays.
func (v *Verifier) Seed(nonces map[string]time.Time) {
	v.mu.Lock()
	defer v.mu.Unlock()
	for n, until := range nonces {
		if until.After(v.nonceExpiresAt[n]) {
			v.nonceExpiresAt[n] = until
		}
	}
}

// KeyIDs returns the protocol.KeyID of each key, in order.
func KeyIDs(keys []ed25519.PublicKey) []string {
	ids := make([]string, len(keys))
	for i, k := range keys {
		ids[i] = protocol.KeyID(k)
	}
	return ids
}

// signatureValid accepts Ed25519 over the payload, or Ed25519ph over its
// SHA-512 (protocol.FeaturePrehash), by any trusted key.
func (v *Verifier) signatureValid(payload, sig []byte) bool {
	for _, k := range v.pubKeys {
		if ed25519.Verify(k, payload, sig) || protocol.VerifyPrehashed(k, payload, sig) {
			return true
		}
	}
	return false
}

func (v *Verifier) markNonce(nonce string, until, now time.Time) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	for n, exp := range v.nonceExpiresAt {
		if now.After(exp) {
			delete(v.nonceExpiresAt, n)
		}
	}
	if _, dup := v.nonceExpiresAt[nonce]; dup {
		return ErrReplay
	}
	if len(v.nonceExpiresAt) >= maxNonces {
		return errors.New("replay cache full; refusing command")
	}
	v.nonceExpiresAt[nonce] = until
	return nil
}
