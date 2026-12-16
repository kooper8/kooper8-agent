package commands

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/oper8-live/oper8-protocol/protocol"

	appsv1 "k8s.io/api/apps/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
)

var now = time.Unix(1_800_000_000, 0)

func sign(t *testing.T, priv ed25519.PrivateKey, p protocol.CommandPayload) protocol.SignedCommand {
	t.Helper()
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return protocol.SignedCommand{
		Payload:   base64.StdEncoding.EncodeToString(raw),
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, raw)),
	}
}

func payload(action, ns, name string) protocol.CommandPayload {
	return protocol.CommandPayload{
		ID: "cmd-1", ClusterID: "prod-eu", Action: action, Namespace: ns, Name: name,
		IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Minute).Unix(),
		Nonce: "0123456789abcdef0123",
	}
}

func newVerifier(t *testing.T) (*Verifier, ed25519.PrivateKey) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	v := NewVerifier("prod-eu", pub)
	v.now = func() time.Time { return now }
	v.notBefore = now.Add(-time.Hour)
	return v, priv
}

// Ed25519ph signatures (protocol.FeaturePrehash) are accepted under the same
// rules; other uses of the digest are not.
func TestVerifyPrehashed(t *testing.T) {
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	raw, err := json.Marshal(payload("restart_deployment", "default", "web"))
	if err != nil {
		t.Fatal(err)
	}
	digest, once := protocol.Prehash(raw), sha512.Sum512(raw)
	ph := func(k ed25519.PrivateKey, msg []byte, o ed25519.Options) []byte {
		sig, err := k.Sign(nil, msg, &o)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	v, priv := newVerifier(t)
	for name, sig := range map[string][]byte{
		"wrong key":             ph(otherPriv, digest, ed25519.Options{Hash: crypto.SHA512}),
		"another payload":       ph(priv, protocol.Prehash([]byte("other")), ed25519.Options{Hash: crypto.SHA512}),
		"with a context":        ph(priv, digest, ed25519.Options{Hash: crypto.SHA512, Context: "x"}),
		"hashed only once":      ph(priv, once[:], ed25519.Options{Hash: crypto.SHA512}),
		"plain over the digest": ed25519.Sign(priv, digest),
	} {
		if _, err := v.Verify(protocol.SignedCommand{Payload: base64.StdEncoding.EncodeToString(raw), Signature: base64.StdEncoding.EncodeToString(sig)}); err == nil || !strings.Contains(err.Error(), "invalid signature") {
			t.Errorf("%s: %v", name, err)
		}
	}
	sc := protocol.SignedCommand{Payload: base64.StdEncoding.EncodeToString(raw), Signature: base64.StdEncoding.EncodeToString(ph(priv, digest, ed25519.Options{Hash: crypto.SHA512}))}
	if p, err := v.Verify(sc); err != nil || p.Name != "web" {
		t.Fatalf("%+v %v", p, err)
	}
	// Signing the same command the other way does not get around the nonce.
	sc.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, raw))
	if _, err := v.Verify(sc); !errors.Is(err, ErrReplay) {
		t.Fatalf("replay: %v", err)
	}
}

func TestVerify(t *testing.T) {
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)

	cases := []struct {
		name    string
		mutate  func(*protocol.CommandPayload)
		signer  string // "" = correct key
		tamper  bool
		wantErr string
	}{
		{name: "valid"},
		{name: "wrong key", signer: "other", wantErr: "invalid signature"},
		{name: "tampered payload", tamper: true, wantErr: "invalid signature"},
		{name: "other cluster", mutate: func(p *protocol.CommandPayload) { p.ClusterID = "prod-us" }, wantErr: "is for cluster"},
		{name: "expired", mutate: func(p *protocol.CommandPayload) {
			p.IssuedAt, p.ExpiresAt = now.Add(-3*time.Minute).Unix(), now.Add(-time.Minute).Unix()
		}, wantErr: "expired"},
		{name: "too long lived", mutate: func(p *protocol.CommandPayload) { p.ExpiresAt = now.Add(time.Hour).Unix() }, wantErr: "lifetime"},
		{name: "from the future", mutate: func(p *protocol.CommandPayload) {
			p.IssuedAt, p.ExpiresAt = now.Add(2*time.Minute).Unix(), now.Add(3*time.Minute).Unix()
		}, wantErr: "future"},
		{name: "short nonce", mutate: func(p *protocol.CommandPayload) { p.Nonce = "abc" }, wantErr: "nonce"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v, priv := newVerifier(t)
			p := payload("delete_pod", "default", "web-1")
			if tc.mutate != nil {
				tc.mutate(&p)
			}
			key := priv
			if tc.signer == "other" {
				key = otherPriv
			}
			sc := sign(t, key, p)
			if tc.tamper {
				raw, _ := base64.StdEncoding.DecodeString(sc.Payload)
				raw = []byte(strings.Replace(string(raw), "web-1", "db-0", 1))
				sc.Payload = base64.StdEncoding.EncodeToString(raw)
			}
			_, err := v.Verify(sc)
			if tc.wantErr == "" && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("want error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestVerifyRejectsReplay(t *testing.T) {
	v, priv := newVerifier(t)
	sc := sign(t, priv, payload("delete_pod", "default", "web-1"))
	if _, err := v.Verify(sc); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(sc); err != ErrReplay {
		t.Fatalf("want ErrReplay, got %v", err)
	}
}

func TestVerifyRejectsCommandsFromBeforeRestart(t *testing.T) {
	v, priv := newVerifier(t)
	v.notBefore = now // agent "restarted" just now
	p := payload("delete_pod", "default", "web-1")
	p.IssuedAt, p.ExpiresAt = now.Add(-2*time.Minute).Unix(), now.Add(2*time.Minute).Unix()
	if _, err := v.Verify(sign(t, priv, p)); err == nil || !strings.Contains(err.Error(), "before agent start") {
		t.Fatalf("want pre-start rejection, got %v", err)
	}
}

func TestVerifyRejectsUnknownFields(t *testing.T) {
	v, priv := newVerifier(t)
	raw := []byte(`{"id":"x","clusterId":"prod-eu","action":"delete_pod","namespace":"default","name":"a","issuedAt":1800000000,"expiresAt":1800000060,"nonce":"0123456789abcdef","exec":"rm -rf /"}`)
	sc := protocol.SignedCommand{
		Payload:   base64.StdEncoding.EncodeToString(raw),
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, raw)),
	}
	if _, err := v.Verify(sc); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("want unknown field error, got %v", err)
	}
}

func newExecutor(t *testing.T, pol Policy, objs ...any) (*Executor, ed25519.PrivateKey, *fake.Clientset, *[]*protocol.Actor) {
	v, priv := newVerifier(t)
	var rtObjs []any
	rtObjs = append(rtObjs, objs...)
	cs := fake.NewSimpleClientset()
	for _, o := range rtObjs {
		if x, ok := o.(runtime.Object); ok {
			if err := cs.Tracker().Add(x); err != nil {
				t.Fatal(err)
			}
		}
	}
	var actors []*protocol.Actor
	if pol.MaxReplicas == 0 {
		pol.MaxReplicas = 50
	}
	return &Executor{
		Verifier: v,
		Policy:   pol,
		Clients: func(a *protocol.Actor) (kubernetes.Interface, error) {
			actors = append(actors, a)
			return cs, nil
		},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}, priv, cs, &actors
}

func TestWriteDisabledByDefault(t *testing.T) {
	e, priv, _, _ := newExecutor(t, Policy{})
	res := e.Handle(context.Background(), sign(t, priv, payload("delete_pod", "default", "web-1")))
	if res.OK || !strings.Contains(res.Error, "disabled") {
		t.Fatalf("want disabled, got %+v", res)
	}
}

func TestUnknownActionRejected(t *testing.T) {
	e, priv, _, _ := newExecutor(t, Policy{EnableWrite: true})
	res := e.Handle(context.Background(), sign(t, priv, payload("exec_shell", "default", "web-1")))
	if res.OK || !strings.Contains(res.Error, "unknown action") {
		t.Fatalf("got %+v", res)
	}
}

func TestNamespaceAllowlist(t *testing.T) {
	e, priv, _, _ := newExecutor(t, Policy{EnableWrite: true, WriteNamespaces: []string{"staging"}})
	res := e.Handle(context.Background(), sign(t, priv, payload("delete_pod", "kube-system", "coredns-1")))
	if res.OK || !strings.Contains(res.Error, "WRITE_NAMESPACES") {
		t.Fatalf("got %+v", res)
	}
	p := payload("cordon_node", "", "node-1")
	p.Nonce = "another-nonce-123456"
	res = e.Handle(context.Background(), sign(t, priv, p))
	if res.OK || !strings.Contains(res.Error, "cluster-scoped") {
		t.Fatalf("got %+v", res)
	}
}

func TestImpersonationBlocksSystemGroups(t *testing.T) {
	e, priv, _, actors := newExecutor(t, Policy{EnableWrite: true, ImpersonateActors: true})
	p := payload("delete_pod", "default", "web-1")
	p.Actor = &protocol.Actor{User: "mallory@corp.com", Groups: []string{"system:masters"}}
	res := e.Handle(context.Background(), sign(t, priv, p))
	if res.OK || !strings.Contains(res.Error, "system group") {
		t.Fatalf("got %+v", res)
	}
	if len(*actors) != 0 {
		t.Fatal("no client should have been created")
	}
}

func TestScaleAndRestartWithImpersonation(t *testing.T) {
	replicas := int32(2)
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "default"},
		Spec:       appsv1.DeploymentSpec{Replicas: &replicas},
	}
	e, priv, cs, actors := newExecutor(t, Policy{EnableWrite: true, ImpersonateActors: true, MaxReplicas: 10}, dep)
	actor := &protocol.Actor{User: "alice@corp.com", Groups: []string{"oncall"}}

	p := payload("restart_deployment", "default", "web")
	p.Actor = actor
	if res := e.Handle(context.Background(), sign(t, priv, p)); !res.OK {
		t.Fatalf("restart failed: %+v", res)
	}
	got, _ := cs.AppsV1().Deployments("default").Get(context.Background(), "web", metav1.GetOptions{})
	if got.Spec.Template.Annotations["kubectl.kubernetes.io/restartedAt"] == "" {
		t.Fatal("restart annotation not set")
	}
	if (*actors)[0] == nil || (*actors)[0].User != "alice@corp.com" {
		t.Fatal("command did not run as the requesting user")
	}

	p = payload("scale_deployment", "default", "web")
	p.Nonce, p.Actor, p.Params = "scale-nonce-0000001", actor, map[string]string{"replicas": "11"}
	if res := e.Handle(context.Background(), sign(t, priv, p)); res.OK || !strings.Contains(res.Error, "MAX_REPLICAS") {
		t.Fatalf("want MAX_REPLICAS rejection, got %+v", res)
	}

	p.Nonce, p.Params = "scale-nonce-0000002", map[string]string{"replicas": "4"}
	if res := e.Handle(context.Background(), sign(t, priv, p)); !res.OK {
		t.Fatalf("scale failed: %+v", res)
	}
	got, _ = cs.AppsV1().Deployments("default").Get(context.Background(), "web", metav1.GetOptions{})
	if *got.Spec.Replicas != 4 {
		t.Fatalf("want 4 replicas, got %d", *got.Spec.Replicas)
	}
}

// The IDs reported in hello must be the control plane's key IDs, in the
// order the keys were loaded.
func TestKeyIDsMatchProtocol(t *testing.T) {
	a := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	b, _, _ := ed25519.GenerateKey(rand.Reader)
	got := KeyIDs([]ed25519.PublicKey{a, b})
	if len(got) != 2 || got[0] != "139e3940e64b5491" || got[1] != protocol.KeyID(b) {
		t.Fatalf("KeyIDs = %v", got)
	}
}

// A refused command's result carries the ID it claimed, so the control
// plane can route the refusal to the caller instead of timing out (found
// by the HA e2e: a replay was refused, but the caller saw a timeout).
func TestRejectionCarriesTheClaimedID(t *testing.T) {
	e, priv, _, _ := newExecutor(t, Policy{EnableWrite: true})
	sc := sign(t, priv, payload("delete_pod", "default", "web-1"))
	// The pod does not exist; what matters is that it passed verification.
	if res := e.Handle(context.Background(), sc); res.ID != "cmd-1" || strings.Contains(res.Error, "rejected") {
		t.Fatalf("first run: %+v", res)
	}
	res := e.Handle(context.Background(), sc)
	if res.OK || res.ID != "cmd-1" || !strings.Contains(res.Error, "replay") {
		t.Fatalf("replay: %+v", res)
	}
	forged := sign(t, priv, payload("delete_pod", "default", "web-2"))
	forged.Signature = sign(t, priv, payload("delete_pod", "default", "web-3")).Signature
	if res := e.Handle(context.Background(), forged); res.OK || res.ID != "cmd-1" {
		t.Fatalf("forged: %+v", res)
	}
	bad := payload("delete_pod", "default", "web-1")
	bad.ID = "id with spaces\n"
	badSC := sign(t, priv, bad)
	badSC.Signature = forged.Signature
	if res := e.Handle(context.Background(), badSC); res.OK || res.ID != "" {
		t.Fatalf("an ID that is not a token was echoed: %q", res.ID)
	}
	if res := e.Handle(context.Background(), protocol.SignedCommand{Payload: "%%%"}); res.OK || res.ID != "" {
		t.Fatalf("undecodable: %+v", res)
	}
}
