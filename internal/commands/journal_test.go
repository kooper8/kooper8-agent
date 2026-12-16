package commands

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/oper8-live/oper8-protocol/protocol"

	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

const journalNS, journalName = "oper8", "oper8-commands"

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
		res := cur.Handle(context.Background(), sc)
		require.True(t, res.OK, "command %d on the leader: %+v", i, res)
		// Failover: the old leader loses the lease, the new one takes over.
		curLeader.Store(false)
		res = cur.Handle(context.Background(), sign(t, priv, scaleCmd(1000+i)))
		require.False(t, res.OK, "a replica that lost the lease ran a command")
		require.Contains(t, res.Error, "not the leader", "a replica that lost the lease ran a command")
		nonces, _, err := next.Journal.(*ConfigMapJournal).Takeover(context.Background())
		require.NoError(t, err)
		next.Verifier.Seed(nonces)
		nextLeader.Store(true)
		res = next.Handle(context.Background(), sc)
		require.False(t, res.OK, "command %d replayed on the new leader", i)
		require.Contains(t, res.Error, "replay", "command %d replayed on the new leader", i)
		cur, next = next, cur
		curLeader, nextLeader = nextLeader, curLeader
	}
	require.Equal(t, int64(50), writes.Load(), "executions")
}

// A command started by a leader that died before finishing is reported
// interrupted exactly once, and stays refused.
func TestJournalInterruptedCommand(t *testing.T) {
	at := now
	cs := fake.NewSimpleClientset(journalCM())
	j := newJournal(cs, &at)
	p := scaleCmd(1)
	require.NoError(t, j.Begin(context.Background(), &p, true))
	read := scaleCmd(2)
	require.NoError(t, j.Begin(context.Background(), &read, false))
	nonces, interrupted, err := j.Takeover(context.Background())
	require.NoError(t, err)
	require.Len(t, interrupted, 1)
	require.Equal(t, p.ID, interrupted[0].ID)
	require.Equal(t, JournalInterrupted, interrupted[0].State)
	require.Len(t, nonces, 2, "want both nonces carried over")
	res := InterruptedResults(interrupted)
	require.Len(t, res, 1)
	require.Equal(t, p.ID, res[0].ID)
	require.False(t, res[0].OK)
	require.True(t, strings.HasPrefix(res[0].Error, "interrupted:"), "error: %q", res[0].Error)
	_, again, _ := j.Takeover(context.Background())
	require.Empty(t, again, "reported twice")
	require.ErrorIs(t, j.Begin(context.Background(), &p, true), ErrReplay)
}

func TestJournalFinishedStates(t *testing.T) {
	at := now
	cs := fake.NewSimpleClientset(journalCM())
	j := newJournal(cs, &at)
	ok, bad := scaleCmd(1), scaleCmd(2)
	for _, p := range []*protocol.CommandPayload{&ok, &bad} {
		require.NoError(t, j.Begin(context.Background(), p, true))
	}
	require.NoError(t, j.End(context.Background(), ok.ID, true))
	require.NoError(t, j.End(context.Background(), bad.ID, false))
	_, interrupted, _ := j.Takeover(context.Background())
	require.Empty(t, interrupted, "finished commands reported interrupted")
}

// Entries leave the journal once their command has expired everywhere.
func TestJournalPrunesExpired(t *testing.T) {
	at := now
	cs := fake.NewSimpleClientset(journalCM())
	j := newJournal(cs, &at)
	p := scaleCmd(1)
	require.NoError(t, j.Begin(context.Background(), &p, true))
	at = time.Unix(p.ExpiresAt, 0).Add(ClockSkew + time.Second)
	nonces, interrupted, err := j.Takeover(context.Background())
	require.NoError(t, err)
	require.Empty(t, nonces, "expired entry kept")
	require.Empty(t, interrupted, "expired entry kept")
}

// No journal, no command: a leader that cannot record a command refuses it.
func TestJournalFailsClosed(t *testing.T) {
	at := now
	cs, writes := withDeployment(t)
	require.NoError(t, cs.CoreV1().ConfigMaps(journalNS).Delete(context.Background(), journalName, metav1.DeleteOptions{}))
	base, priv, _, _ := newExecutor(t, Policy{EnableWrite: true, MaxReplicas: 10})
	var leader atomic.Bool
	leader.Store(true)
	e := replica(t, base, cs, &leader, &at)
	res := e.Handle(context.Background(), sign(t, priv, scaleCmd(1)))
	require.False(t, res.OK, "want journal refusal")
	require.Contains(t, res.Error, "journal", "want journal refusal")
	require.Zero(t, writes.Load(), "command ran without a journal entry")
}

func TestVerifierSeedRefusesCarriedNonces(t *testing.T) {
	v, priv := newVerifier(t)
	p := scaleCmd(1)
	v.Seed(map[string]time.Time{p.Nonce: time.Unix(p.ExpiresAt, 0).Add(ClockSkew)})
	_, err := v.Verify(sign(t, priv, p))
	require.ErrorIs(t, err, ErrReplay)
}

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
