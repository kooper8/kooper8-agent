// Package ha elects one leader among the agent's replicas with a
// coordination.k8s.io/v1 Lease. Only the leader connects to the backend and
// runs commands: the gateway keeps one session per cluster, so a second
// connected replica would replace the first.
package ha

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/leaderelection"
	"k8s.io/client-go/tools/leaderelection/resourcelock"
)

// ErrLostLeadership ends the process: a replica that lost the lease restarts
// as a follower rather than carry state from its time as leader.
var ErrLostLeadership = errors.New("lost leadership")

// Durations bound failover: a leader that dies without releasing the lease
// is replaced within LeaseDuration plus one RetryPeriod (14 s); one that
// stops cleanly releases it at once.
const (
	LeaseDuration = 12 * time.Second
	RenewDeadline = 8 * time.Second
	RetryPeriod   = 2 * time.Second
)

type Elector struct {
	Client    kubernetes.Interface
	Namespace string
	LeaseName string
	Identity  string
	Log       *slog.Logger

	leader atomic.Bool
}

// IsLeader reports whether this replica holds the lease now.
func (e *Elector) IsLeader() bool { return e.leader.Load() }

// Run blocks until ctx ends or leadership is lost. lead runs while this
// replica leads, with a context cancelled when it stops leading; its error
// ends Run.
func (e *Elector) Run(ctx context.Context, lead func(ctx context.Context) error) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	lock := &resourcelock.LeaseLock{
		LeaseMeta:  metav1.ObjectMeta{Namespace: e.Namespace, Name: e.LeaseName},
		Client:     e.Client.CoordinationV1(),
		LockConfig: resourcelock.ResourceLockConfig{Identity: e.Identity},
	}
	led := false
	le, err := leaderelection.NewLeaderElector(leaderelection.LeaderElectionConfig{
		Lock:            lock,
		LeaseDuration:   LeaseDuration,
		RenewDeadline:   RenewDeadline,
		RetryPeriod:     RetryPeriod,
		ReleaseOnCancel: true,
		Name:            e.LeaseName,
		Callbacks: leaderelection.LeaderCallbacks{
			OnStartedLeading: func(lctx context.Context) {
				led = true
				e.leader.Store(true)
				e.Log.Info("became leader", "identity", e.Identity)
				if err := lead(lctx); err != nil && lctx.Err() == nil {
					cancel(err)
				}
			},
			OnStoppedLeading: func() {
				e.leader.Store(false)
				if led && ctx.Err() == nil {
					e.Log.Warn("lost leadership", "identity", e.Identity)
					cancel(ErrLostLeadership)
				}
			},
			OnNewLeader: func(id string) {
				if id != e.Identity {
					e.Log.Info("following leader", "leader", id)
				}
			},
		},
	})
	if err != nil {
		return err
	}
	// Run returns when leadership ends or ctx is done; retry until then, so a
	// follower keeps trying to acquire.
	for ctx.Err() == nil {
		le.Run(ctx)
	}
	if err := context.Cause(ctx); !errors.Is(err, context.Canceled) {
		return err
	}
	return ctx.Err()
}
