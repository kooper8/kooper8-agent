package transport

import (
	"context"
	"sync/atomic"

	pb "github.com/oper8-live/oper8-protocol/protocol/kubeagentv2"
)

// Outbox is a bounded queue between the collector and the websocket.
// When the backend is slow or unreachable we drop messages instead of
// blocking informer callbacks (blocking them stalls the agent and grows
// memory without limit). A full snapshot is re-sent on every reconnect,
// so dropped deltas are repaired.
//
// It holds frames, not bytes: the encoding (v1 JSON or v2 protobuf) is
// negotiated per connection and applied when a frame is written.
type Outbox struct {
	ch      chan *pb.AgentFrame
	dropped atomic.Uint64
}

func NewOutbox(size int) *Outbox {
	return &Outbox{ch: make(chan *pb.AgentFrame, size)}
}

// Offer enqueues without blocking. Returns false if the message was dropped.
func (o *Outbox) Offer(msg *pb.AgentFrame) bool {
	select {
	case o.ch <- msg:
		return true
	default:
		o.dropped.Add(1)
		return false
	}
}

// Put enqueues, blocking until there is room or ctx is done. Used for
// snapshots, which must be complete to be useful.
func (o *Outbox) Put(ctx context.Context, msg *pb.AgentFrame) error {
	select {
	case o.ch <- msg:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (o *Outbox) C() <-chan *pb.AgentFrame { return o.ch }

func (o *Outbox) Dropped() uint64 { return o.dropped.Load() }
