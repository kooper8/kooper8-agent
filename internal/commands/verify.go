// Package commands verifies and executes admin commands from the backend.
//
// The websocket is already mTLS-authenticated, but we do NOT trust it alone.
// Every command carries an Ed25519 signature made by a key the backend keeps
// in a KMS/HSM, separate from the web tier. So an attacker who gets code
// execution on the backend's websocket servers, or a man-in-the-middle with
// a stolen TLS cert, still cannot forge commands.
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
	pubKeys   []ed25519.PublicKey // more than one key allows rotation without downtime
	clusterID string
	now       func() time.Time
	// The nonce cache is in memory and lost on restart. Rejecting commands
	// issued before this process started closes that replay gap (down to
	// ClockSkew).
	notBefore time.Time

	mu   sync.Mutex
	seen map[string]time.Time // nonce -> expiry
}

func NewVerifier(clusterID string, keys ...ed25519.PublicKey) *Verifier {
	return &Verifier{pubKeys: keys, clusterID: clusterID, now: time.Now, notBefore: time.Now(), seen: map[string]time.Time{}}
}

// LoadPublicKeys reads one or more PEM "PUBLIC KEY" blocks (Ed25519, PKIX).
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

// Verify checks signature, cluster binding, freshness and replay, in that
// order. Nothing in the payload is trusted until the signature passes.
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

	// Cluster binding: a command signed for cluster A cannot be replayed
	// against cluster B, even though both trust the same signing key.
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

func (v *Verifier) signatureValid(payload, sig []byte) bool {
	for _, k := range v.pubKeys {
		if ed25519.Verify(k, payload, sig) {
			return true
		}
	}
	return false
}

func (v *Verifier) markNonce(nonce string, until, now time.Time) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	for n, exp := range v.seen {
		if now.After(exp) {
			delete(v.seen, n)
		}
	}
	if _, dup := v.seen[nonce]; dup {
		return ErrReplay
	}
	if len(v.seen) >= maxNonces {
		return errors.New("replay cache full; refusing command") // fail closed
	}
	v.seen[nonce] = until
	return nil
}
