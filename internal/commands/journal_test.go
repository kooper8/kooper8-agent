package commands

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/kooper8/kooper8-protocol/protocol"
)

const journalNS, journalName = "kooper8", "kooper8-commands"

func journalCM() *corev1.ConfigMap {
	return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: journalNS, Name: journalName}}
}

func newJournal(cs kubernetes.Interface, at *time.Time) *ConfigMapJournal {
	return &ConfigMapJournal{Client: cs, Namespace: journalNS, Name: journalName, Now: func() time.Time { return *at }}
}

// replica is one agent replica sharing the cluster (and journal) with others.
func replica(t *testing.T, e *Executor, cs *fake.Clientset, leader *atomic.Bool, at *time.Time) *Executor {
	t.Helper()
	r := *e
	v, _ := newVerifier(t)
	v.pubKeys = e.Verifier.pubKeys
	r.Verifier = v
	r.Clients = func(*protocol.Actor) (kubernetes.Interface, error) { return cs, nil }
	r.Journal = newJournal(cs, at)
	r.Leader = leader.Load
	return &r
}

func scaleCmd(i int) protocol.CommandPayload {
	p := payload("scale_deployment", "default", "web")
	p.ID = fmt.Sprintf("cmd-%d", i)
	p.Nonce = fmt.Sprintf("failover-nonce-%08d", i)
	p.Params = map[string]string{"replicas": "3"}
	return p
}

func withDeployment(t *testing.T) (*fake.Clientset, *atomic.Int64) {
	t.Helper()
	two := int32(2)
	cs := fake.NewSimpleClientset(journalCM(), &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "default"},
		Spec:       appsv1.DeploymentSpec{Replicas: &two},
	})
	var writes atomic.Int64
	cs.PrependReactor("*", "deployments", func(a k8stesting.Action) (bool, runtime.Object, error) {
		if a.GetVerb() == "patch" || a.GetVerb() == "update" {
			if a.GetSubresource() == "" || a.GetSubresource() == "scale" {
				writes.Add(1)
			}
		}
		return false, nil, nil
	})
	return cs, &writes
}

// A command the old leader accepted must not run again on the new one,
// whether or not the old leader finished it. 50 failovers, each replaying
// every command the previous leader saw: exactly one execution each.
func TestJournalNoDoubleExecutionAcrossFailover(t *testing.T) {
	at := now
	cs, writes := withDeployment(t)
	base, priv, _, _ := newExecutor(t, Policy{EnableWrite: true, MaxReplicas: 10})

	var leaderA, leaderB atomic.Bool
	a := replica(t, base, cs, &leaderA, &at)
	b := replica(t, base, cs, &leaderB, &at)
	cur, next := a, b
	curLeader, nextLeader := &leaderA, &leaderB
	curLeader.Store(true)

	for i := range 50 {
		sc := sign(t, priv, scaleCmd(i))
		if res := cur.Handle(context.Background(), sc); !res.OK {
			t.Fatalf("command %d on the leader: %+v", i, res)
		}
		// Failover: the old leader loses the lease, the new one takes over.
		curLeader.Store(false)
		if res := cur.Handle(context.Background(), sign(t, priv, scaleCmd(1000+i))); res.OK || !strings.Contains(res.Error, "not the leader") {
			t.Fatalf("a replica that lost the lease ran a command: %+v", res)
		}
		nonces, _, err := next.Journal.(*ConfigMapJournal).Takeover(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		next.Verifier.Seed(nonces)
		nextLeader.Store(true)
		if res := next.Handle(context.Background(), sc); res.OK || !strings.Contains(res.Error, "replay") {
			t.Fatalf("command %d replayed on the new leader: %+v", i, res)
		}
		cur, next = next, cur
		curLeader, nextLeader = nextLeader, curLeader
	}
	if got := writes.Load(); got != 50 {
		t.Fatalf("want 50 executions, got %d", got)
	}
}

// A command started by a leader that died before finishing is reported
// interrupted exactly once, and stays refused.
func TestJournalInterruptedCommand(t *testing.T) {
	at := now
	cs := fake.NewSimpleClientset(journalCM())
	j := newJournal(cs, &at)
	p := scaleCmd(1)
	if err := j.Begin(context.Background(), &p, true); err != nil {
		t.Fatal(err)
	}
	read := scaleCmd(2)
	if err := j.Begin(context.Background(), &read, false); err != nil {
		t.Fatal(err)
	}
	nonces, interrupted, err := j.Takeover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(interrupted) != 1 || interrupted[0].ID != p.ID || interrupted[0].State != JournalInterrupted {
		t.Fatalf("interrupted = %+v", interrupted)
	}
	if len(nonces) != 2 {
		t.Fatalf("want both nonces carried over, got %d", len(nonces))
	}
	res := InterruptedResults(interrupted)
	if len(res) != 1 || res[0].ID != p.ID || res[0].OK || !strings.HasPrefix(res[0].Error, "interrupted:") {
		t.Fatalf("results to report = %+v", res)
	}
	if _, again, _ := j.Takeover(context.Background()); len(again) != 0 {
		t.Fatalf("reported twice: %+v", again)
	}
	if err := j.Begin(context.Background(), &p, true); err != ErrReplay {
		t.Fatalf("want ErrReplay, got %v", err)
	}
}

func TestJournalFinishedStates(t *testing.T) {
	at := now
	cs := fake.NewSimpleClientset(journalCM())
	j := newJournal(cs, &at)
	ok, bad := scaleCmd(1), scaleCmd(2)
	for _, p := range []*protocol.CommandPayload{&ok, &bad} {
		if err := j.Begin(context.Background(), p, true); err != nil {
			t.Fatal(err)
		}
	}
	if err := j.End(context.Background(), ok.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := j.End(context.Background(), bad.ID, false); err != nil {
		t.Fatal(err)
	}
	if _, interrupted, _ := j.Takeover(context.Background()); len(interrupted) != 0 {
		t.Fatalf("finished commands reported interrupted: %+v", interrupted)
	}
}

// Entries leave the journal once their command has expired everywhere.
func TestJournalPrunesExpired(t *testing.T) {
	at := now
	cs := fake.NewSimpleClientset(journalCM())
	j := newJournal(cs, &at)
	p := scaleCmd(1)
	if err := j.Begin(context.Background(), &p, true); err != nil {
		t.Fatal(err)
	}
	at = time.Unix(p.ExpiresAt, 0).Add(ClockSkew + time.Second)
	nonces, interrupted, err := j.Takeover(context.Background())
	if err != nil || len(nonces) != 0 || len(interrupted) != 0 {
		t.Fatalf("expired entry kept: %v %v %v", nonces, interrupted, err)
	}
}

// No journal, no command: a leader that cannot record a command refuses it.
func TestJournalFailsClosed(t *testing.T) {
	at := now
	cs, writes := withDeployment(t)
	if err := cs.CoreV1().ConfigMaps(journalNS).Delete(context.Background(), journalName, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	base, priv, _, _ := newExecutor(t, Policy{EnableWrite: true, MaxReplicas: 10})
	var leader atomic.Bool
	leader.Store(true)
	e := replica(t, base, cs, &leader, &at)
	res := e.Handle(context.Background(), sign(t, priv, scaleCmd(1)))
	if res.OK || !strings.Contains(res.Error, "journal") {
		t.Fatalf("want journal refusal, got %+v", res)
	}
	if writes.Load() != 0 {
		t.Fatal("command ran without a journal entry")
	}
}

func TestVerifierSeedRefusesCarriedNonces(t *testing.T) {
	v, priv := newVerifier(t)
	p := scaleCmd(1)
	v.Seed(map[string]time.Time{p.Nonce: time.Unix(p.ExpiresAt, 0).Add(ClockSkew)})
	if _, err := v.Verify(sign(t, priv, p)); err != ErrReplay {
		t.Fatalf("want ErrReplay, got %v", err)
	}
}
