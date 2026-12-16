package commands

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/oper8-live/oper8-protocol/protocol"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// Journal states. A mutating command is "started" before it runs and
// "done" or "failed" after; one a dead leader never finished becomes
// "interrupted" when the next leader loads the journal. Reads and dry runs
// are recorded once, as "read".
const (
	JournalStarted     = "started"
	JournalDone        = "done"
	JournalFailed      = "failed"
	JournalRead        = "read"
	JournalInterrupted = "interrupted"
)

const (
	journalKey        = "commands.json"
	maxJournalEntries = 2000
	journalRetries    = 5
)

// InterruptedError is the error of the result the next leader reports for
// a command a dead leader started but never finished. The control plane
// recognises the "interrupted:" prefix and audits it as that command's
// outcome.
const InterruptedError = "interrupted: the agent's leader changed while this command ran; " +
	"it will not run again and whether it took effect is unknown: check the target"

// InterruptedResults are the results to report for the commands Takeover
// marked interrupted.
func InterruptedResults(es []JournalEntry) []protocol.CommandResult {
	out := make([]protocol.CommandResult, 0, len(es))
	for _, e := range es {
		out = append(out, protocol.CommandResult{ID: e.ID, Error: InterruptedError})
	}
	return out
}

// JournalEntry is one command a leader accepted.
type JournalEntry struct {
	ID      string `json:"id"`
	Nonce   string `json:"nonce"`
	Expires int64  `json:"expires"` // unix seconds, after which the command can no longer run anywhere
	State   string `json:"state"`
}

// Journal records commands across leader changes, so a command accepted by
// one replica cannot run again on the next (its nonce is carried over) and
// one in flight when the leader died ends in a known state.
type Journal interface {
	Begin(ctx context.Context, p *protocol.CommandPayload, mutating bool) error
	End(ctx context.Context, id string, ok bool) error
}

// ConfigMapJournal keeps the journal in one ConfigMap the chart creates; the
// agent only gets and updates it.
type ConfigMapJournal struct {
	Client    kubernetes.Interface
	Namespace string
	Name      string
	Now       func() time.Time

	mu sync.Mutex
}

func (j *ConfigMapJournal) now() time.Time {
	if j.Now != nil {
		return j.Now()
	}
	return time.Now()
}

// Begin records p before it runs. An error means the command must not run.
func (j *ConfigMapJournal) Begin(ctx context.Context, p *protocol.CommandPayload, mutating bool) error {
	state := JournalRead
	if mutating {
		state = JournalStarted
	}
	return j.update(ctx, func(es []JournalEntry) ([]JournalEntry, error) {
		for _, e := range es {
			if e.Nonce == p.Nonce {
				return nil, ErrReplay
			}
		}
		if len(es) >= maxJournalEntries {
			return nil, errors.New("command journal full; refusing command")
		}
		return append(es, JournalEntry{ID: p.ID, Nonce: p.Nonce, Expires: p.ExpiresAt, State: state}), nil
	})
}

// End records how a started command finished.
func (j *ConfigMapJournal) End(ctx context.Context, id string, ok bool) error {
	state := JournalFailed
	if ok {
		state = JournalDone
	}
	return j.update(ctx, func(es []JournalEntry) ([]JournalEntry, error) {
		for i := range es {
			if es[i].ID == id && es[i].State == JournalStarted {
				es[i].State = state
			}
		}
		return es, nil
	})
}

// Takeover is run by a new leader before it accepts commands: it returns the
// nonces still live (to seed the verifier) and marks the commands the last
// leader started but never finished as interrupted, returning them.
func (j *ConfigMapJournal) Takeover(ctx context.Context) (nonces map[string]time.Time, interrupted []JournalEntry, err error) {
	err = j.update(ctx, func(es []JournalEntry) ([]JournalEntry, error) {
		nonces = make(map[string]time.Time, len(es))
		interrupted = nil
		for i := range es {
			nonces[es[i].Nonce] = time.Unix(es[i].Expires, 0).Add(ClockSkew)
			if es[i].State == JournalStarted {
				es[i].State = JournalInterrupted
				interrupted = append(interrupted, es[i])
			}
		}
		return es, nil
	})
	return nonces, interrupted, err
}

// update applies f to the live entries (expired ones dropped) and writes the
// result, retrying on conflicts.
func (j *ConfigMapJournal) update(ctx context.Context, f func([]JournalEntry) ([]JournalEntry, error)) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	cms := j.Client.CoreV1().ConfigMaps(j.Namespace)
	var lastErr error
	for range journalRetries {
		cm, err := cms.Get(ctx, j.Name, metav1.GetOptions{})
		if err != nil {
			return fmt.Errorf("read command journal: %w", err)
		}
		var es []JournalEntry
		if raw := cm.Data[journalKey]; raw != "" {
			if err := json.Unmarshal([]byte(raw), &es); err != nil {
				return fmt.Errorf("command journal is corrupt: %w", err)
			}
		}
		now := j.now()
		live := es[:0]
		for _, e := range es {
			if now.Before(time.Unix(e.Expires, 0).Add(ClockSkew)) {
				live = append(live, e)
			}
		}
		out, err := f(live)
		if err != nil {
			return err
		}
		raw, err := json.Marshal(out)
		if err != nil {
			return err
		}
		if cm.Data == nil {
			cm.Data = map[string]string{}
		}
		cm.Data[journalKey] = string(raw)
		_, err = cms.Update(ctx, cm, metav1.UpdateOptions{FieldManager: fieldManager})
		if err == nil {
			return nil
		}
		if !apierrors.IsConflict(err) {
			return fmt.Errorf("write command journal: %w", err)
		}
		lastErr = err
	}
	return fmt.Errorf("write command journal: %w", lastErr)
}
