package runner

import (
	"context"
	"sync"
)

const defaultMaxConsecutiveHighGrants = 2

type slotWaiter struct {
	ch chan struct{}
}

type contenderSlot struct {
	mu                 sync.Mutex
	busy               bool
	consecutiveHigh    int
	maxConsecutiveHigh int
	highWaiters        []*slotWaiter
	lowWaiters         []*slotWaiter
}

func removeWaiter(queue *[]*slotWaiter, target *slotWaiter) bool {
	q := *queue
	for i, w := range q {
		if w == target {
			copy(q[i:], q[i+1:])
			q[len(q)-1] = nil
			*queue = q[:len(q)-1]
			return true
		}
	}
	return false
}

func (s *contenderSlot) release() {
	s.mu.Lock()
	maxHigh := s.maxConsecutiveHigh
	if maxHigh <= 0 {
		maxHigh = defaultMaxConsecutiveHighGrants
	}
	var next *slotWaiter
	if len(s.highWaiters) > 0 && (len(s.lowWaiters) == 0 || s.consecutiveHigh < maxHigh) {
		next = s.highWaiters[0]
		copy(s.highWaiters, s.highWaiters[1:])
		s.highWaiters[len(s.highWaiters)-1] = nil
		s.highWaiters = s.highWaiters[:len(s.highWaiters)-1]
		if len(s.lowWaiters) > 0 {
			s.consecutiveHigh++
		} else {
			s.consecutiveHigh = 0
		}
	} else if len(s.lowWaiters) > 0 {
		next = s.lowWaiters[0]
		copy(s.lowWaiters, s.lowWaiters[1:])
		s.lowWaiters[len(s.lowWaiters)-1] = nil
		s.lowWaiters = s.lowWaiters[:len(s.lowWaiters)-1]
		s.consecutiveHigh = 0
	} else {
		s.busy = false
		s.consecutiveHigh = 0
	}
	s.mu.Unlock()

	if next != nil {
		// Direct handoff: s.busy remains true so no newcomer can barge ahead
		// of the selected waiter.
		next.ch <- struct{}{}
	}
}

func (s *contenderSlot) acquire(ctx context.Context, highPriority bool) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	s.mu.Lock()
	if !s.busy && (highPriority || len(s.highWaiters) == 0) {
		s.busy = true
		s.mu.Unlock()
		var once sync.Once
		return func() { once.Do(s.release) }, nil
	}
	waiter := &slotWaiter{ch: make(chan struct{}, 1)}
	if highPriority {
		s.highWaiters = append(s.highWaiters, waiter)
	} else {
		s.lowWaiters = append(s.lowWaiters, waiter)
	}
	s.mu.Unlock()

	select {
	case <-waiter.ch:
		if err := ctx.Err(); err != nil {
			s.release()
			return nil, err
		}
		var once sync.Once
		return func() { once.Do(s.release) }, nil
	case <-ctx.Done():
		s.mu.Lock()
		removed := removeWaiter(&s.highWaiters, waiter) || removeWaiter(&s.lowWaiters, waiter)
		s.mu.Unlock()
		if !removed {
			// release() already popped waiter and transferred ownership to it;
			// wait for the handoff token and pass ownership onward.
			<-waiter.ch
			s.release()
		}
		return nil, ctx.Err()
	}
}

// contenderGateMap enforces strict concurrency = 1 per contender adapter
// container across concurrent Daily Runs and Live Tests, while giving Live Test
// attempts priority over queued Daily Run targets on the same adapter.
type contenderGateMap struct {
	mu    sync.Mutex
	slots map[string]*contenderSlot
}

func newContenderGateMap() *contenderGateMap {
	return &contenderGateMap{
		slots: make(map[string]*contenderSlot),
	}
}

func (m *contenderGateMap) slotFor(slug string) *contenderSlot {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.slots == nil {
		m.slots = make(map[string]*contenderSlot)
	}
	slot, ok := m.slots[slug]
	if !ok {
		slot = &contenderSlot{}
		m.slots[slug] = slot
	}
	return slot
}

func (m *contenderGateMap) Acquire(ctx context.Context, slug string, highPriority bool) (func(), error) {
	return m.slotFor(slug).acquire(ctx, highPriority)
}
