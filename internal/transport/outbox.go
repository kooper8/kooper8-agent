package transport

import (
	"context"
	"sync/atomic"

	pb "github.com/oper8-live/oper8-protocol/protocol/kubeagentv2"
)

// Outbox is a bounded frame queue. It drops rather than blocks informer
// callbacks; the snapshot sent on reconnect repairs dropped deltas.
type Outbox struct {
	ch      chan *pb.AgentFrame
	dropped atomic.Uint64
}

func NewOutbox(size int) *Outbox {
	return &Outbox{ch: make(chan *pb.AgentFrame, size)}
}

// Offer enqueues without blocking and reports false if the frame was dropped.
func (o *Outbox) Offer(msg *pb.AgentFrame) bool {
	select {
	case o.ch <- msg:
		return true
	default:
		o.dropped.Add(1)
		return false
	}
}

// Put blocks until there is room; snapshots must be complete.
func (o *Outbox) Put(ctx context.Context, msg *pb.AgentFrame) error {
	select {
	case o.ch <- msg:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Drain discards queued frames: a replica that just became leader sends a
// full snapshot, so deltas queued while it followed are stale.
func (o *Outbox) Drain() {
	for {
		select {
		case <-o.ch:
		default:
			return
		}
	}
}

func (o *Outbox) C() <-chan *pb.AgentFrame { return o.ch }

// Len is how many frames wait to be sent.
func (o *Outbox) Len() int { return len(o.ch) }

func (o *Outbox) Dropped() uint64 { return o.dropped.Load() }
