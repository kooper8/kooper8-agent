package ha

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func elector(cs *fake.Clientset, id string) *Elector {
	return &Elector{Client: cs, Namespace: "kooper8", LeaseName: "kooper8-leader", Identity: id,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

// The chart creates the Lease empty; the agent only gets and updates it.
func lease() *coordinationv1.Lease {
	return &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Namespace: "kooper8", Name: "kooper8-leader"}}
}

func waitFor(t *testing.T, what string, d time.Duration, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !f() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// One leader at a time; when it stops, the other takes over well within the
// 15 s the plan allows, and the old one never leads again in this process.
func TestOneLeaderAndFailover(t *testing.T) {
	cs := fake.NewSimpleClientset(lease())
	a, b := elector(cs, "agent-a"), elector(cs, "agent-b")
	var leading atomic.Int32
	var overlap atomic.Bool
	lead := func(ctx context.Context) error {
		if leading.Add(1) > 1 {
			overlap.Store(true)
		}
		<-ctx.Done()
		leading.Add(-1)
		return nil
	}

	ctxA, stopA := context.WithCancel(context.Background())
	doneA := make(chan error, 1)
	go func() { doneA <- a.Run(ctxA, lead) }()
	waitFor(t, "a to lead", 5*time.Second, a.IsLeader)

	ctxB, stopB := context.WithCancel(context.Background())
	defer stopB()
	doneB := make(chan error, 1)
	go func() { doneB <- b.Run(ctxB, lead) }()
	time.Sleep(3 * RetryPeriod / 2)
	if b.IsLeader() {
		t.Fatal("b leads while a holds the lease")
	}

	killed := time.Now()
	stopA() // the leader goes away (ReleaseOnCancel frees the lease)
	<-doneA
	waitFor(t, "b to take over", LeaseDuration, b.IsLeader)
	t.Logf("failover took %s", time.Since(killed).Round(time.Millisecond))
	if a.IsLeader() {
		t.Fatal("a still reports leading after it stopped")
	}
	if overlap.Load() {
		t.Fatal("two leaders at once")
	}
}

// A leader killed without releasing the lease (its renewals just stop) is
// replaced within 15 s.
func TestFailoverAfterHardKill(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for a lease to expire")
	}
	held := lease()
	id, secs := "agent-dead", int32(LeaseDuration/time.Second)
	renewed := metav1.NewMicroTime(time.Now())
	held.Spec = coordinationv1.LeaseSpec{HolderIdentity: &id, LeaseDurationSeconds: &secs, AcquireTime: &renewed, RenewTime: &renewed}
	cs := fake.NewSimpleClientset(held)
	b := elector(cs, "agent-b")
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	go b.Run(ctx, func(ctx context.Context) error { <-ctx.Done(); return nil })
	waitFor(t, "b to take over from a dead leader", 15*time.Second, b.IsLeader)
	t.Logf("took over %s after the last renewal", time.Since(renewed.Time).Round(time.Millisecond))
}

// A lead function that fails ends Run with its error.
func TestLeadErrorEndsRun(t *testing.T) {
	cs := fake.NewSimpleClientset(lease())
	want := errors.New("enrollment failed")
	err := elector(cs, "agent-a").Run(context.Background(), func(context.Context) error { return want })
	if !errors.Is(err, want) {
		t.Fatalf("got %v", err)
	}
}
