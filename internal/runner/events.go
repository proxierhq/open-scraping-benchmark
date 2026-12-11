package runner

import (
	"sync"
	"time"

	"github.com/proxierhq/open-scraping-benchmark/internal/db"
)

const (
	// EventTypeStatus is emitted when a Live Test run transitions to an active
	// non-terminal status (for example, "queued" -> "running").
	EventTypeStatus = "status"

	// EventTypeAttempt is emitted when a contender finishes a Live Test attempt.
	EventTypeAttempt = "attempt"

	// EventTypeDone is the terminal event emitted when a Live Test run finishes.
	EventTypeDone = "done"

	subscriberBufferSize = 64
)

// StatusPayload is emitted for EventTypeStatus transitions.
type StatusPayload struct {
	RunID     string     `json:"run_id"`
	Status    string     `json:"status"`
	StartedAt *time.Time `json:"started_at,omitempty"`
}

// DonePayload is the terminal SSE payload emitted for EventTypeDone.
type DonePayload struct {
	RunID       string     `json:"run_id"`
	Status      string     `json:"status"`
	CompletedAt *time.Time `json:"completed_at,omitempty"`
}

// Event is a single public-safe Live Test SSE event.
// Attempt strictly uses db.PublicAttempt (never visible_text_sample or raw HTML).
type Event struct {
	Type    string            `json:"type"`
	RunID   string            `json:"run_id"`
	Status  *StatusPayload    `json:"status,omitempty"`
	Attempt *db.PublicAttempt `json:"attempt,omitempty"`
	Done    *DonePayload      `json:"done,omitempty"`
}

// EventHub is a thread-safe per-run pub/sub broker for Live Test SSE streams.
type EventHub struct {
	mu   sync.RWMutex
	subs map[string]map[chan Event]struct{}
}

// NewEventHub constructs an empty EventHub.
func NewEventHub() *EventHub {
	return &EventHub{
		subs: make(map[string]map[chan Event]struct{}),
	}
}

// Subscribe registers a listener for runID and returns a receive channel plus
// an idempotent unsubscribe function.
func (h *EventHub) Subscribe(runID string) (<-chan Event, func()) {
	ch := make(chan Event, subscriberBufferSize)
	if h == nil {
		return ch, func() {}
	}

	h.mu.Lock()
	if h.subs[runID] == nil {
		h.subs[runID] = make(map[chan Event]struct{})
	}
	h.subs[runID][ch] = struct{}{}
	h.mu.Unlock()

	var once sync.Once
	unsubscribe := func() {
		once.Do(func() {
			h.mu.Lock()
			if set, ok := h.subs[runID]; ok {
				delete(set, ch)
				if len(set) == 0 {
					delete(h.subs, runID)
				}
			}
			h.mu.Unlock()
		})
	}
	return ch, unsubscribe
}

// Publish broadcasts ev to all active subscribers for runID without blocking the runner.
func (h *EventHub) Publish(runID string, ev Event) {
	if h == nil || runID == "" {
		return
	}
	ev.RunID = runID

	h.mu.RLock()
	set := h.subs[runID]
	if len(set) == 0 {
		h.mu.RUnlock()
		return
	}
	targets := make([]chan Event, 0, len(set))
	for ch := range set {
		targets = append(targets, ch)
	}
	h.mu.RUnlock()

	for _, ch := range targets {
		select {
		case ch <- ev:
		default:
			// For terminal done events, evict one stale queued item so the client
			// always learns the stream has finished.
			if ev.Type == EventTypeDone {
				select {
				case <-ch:
				default:
				}
				select {
				case ch <- ev:
				default:
				}
			}
		}
	}
}
