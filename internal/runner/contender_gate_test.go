package runner

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/proxierhq/open-scraping-benchmark/internal/adapter"
	"github.com/proxierhq/open-scraping-benchmark/internal/db"
)

func TestContenderGatePrioritizesLiveOverDaily(t *testing.T) {
	gates := newContenderGateMap()
	ctx := context.Background()

	// Hold the slot with an active daily attempt.
	releaseInitial, err := gates.Acquire(ctx, "playwright", false)
	if err != nil {
		t.Fatalf("initial Acquire: %v", err)
	}

	var (
		orderMu sync.Mutex
		order   []string
	)
	record := func(label string) {
		orderMu.Lock()
		order = append(order, label)
		orderMu.Unlock()
	}

	dailyQueued := make(chan struct{})
	liveQueued := make(chan struct{})
	done := make(chan struct{}, 2)

	// Queue a low-priority daily waiter FIRST.
	go func() {
		close(dailyQueued)
		rel, err := gates.Acquire(ctx, "playwright", false)
		if err != nil {
			t.Errorf("daily waiter Acquire: %v", err)
			done <- struct{}{}
			return
		}
		record("daily")
		rel()
		done <- struct{}{}
	}()
	<-dailyQueued
	// Wait until the daily waiter is actually enqueued.
	slot := gates.slotFor("playwright")
	deadline := time.Now().Add(2 * time.Second)
	for {
		slot.mu.Lock()
		n := len(slot.lowWaiters)
		slot.mu.Unlock()
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for daily waiter to enqueue")
		}
		time.Sleep(time.Millisecond)
	}

	// Queue a high-priority live waiter SECOND.
	go func() {
		close(liveQueued)
		rel, err := gates.Acquire(ctx, "playwright", true)
		if err != nil {
			t.Errorf("live waiter Acquire: %v", err)
			done <- struct{}{}
			return
		}
		record("live")
		rel()
		done <- struct{}{}
	}()
	<-liveQueued
	deadline = time.Now().Add(2 * time.Second)
	for {
		slot.mu.Lock()
		n := len(slot.highWaiters)
		slot.mu.Unlock()
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for live waiter to enqueue")
		}
		time.Sleep(time.Millisecond)
	}

	// Release initial holder: live waiter MUST run before the earlier daily waiter.
	releaseInitial()
	<-done
	<-done

	if len(order) != 2 || order[0] != "live" || order[1] != "daily" {
		t.Fatalf("acquire order = %v, want [live daily]", order)
	}
}

func TestContenderGateCancellationDoesNotWedgeSlot(t *testing.T) {
	gates := newContenderGateMap()
	ctx := context.Background()

	releaseInitial, err := gates.Acquire(ctx, "camoufox", false)
	if err != nil {
		t.Fatalf("initial Acquire: %v", err)
	}

	cancelCtx, cancel := context.WithCancel(ctx)
	waitErrCh := make(chan error, 1)
	go func() {
		_, err := gates.Acquire(cancelCtx, "camoufox", true)
		waitErrCh <- err
	}()

	slot := gates.slotFor("camoufox")
	deadline := time.Now().Add(2 * time.Second)
	for {
		slot.mu.Lock()
		n := len(slot.highWaiters)
		slot.mu.Unlock()
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for cancellable waiter to enqueue")
		}
		time.Sleep(time.Millisecond)
	}

	cancel()
	if err := <-waitErrCh; err != context.Canceled {
		t.Fatalf("cancelled waiter err = %v, want context.Canceled", err)
	}

	// Releasing initial holder must cleanly allow a subsequent acquisition.
	releaseInitial()
	rel, err := gates.Acquire(ctx, "camoufox", false)
	if err != nil {
		t.Fatalf("post-cancel Acquire: %v", err)
	}
	// Double release must be safe (sync.Once).
	rel()
	rel()
}

type concurrencyTrackingAdapter struct {
	mu            sync.Mutex
	inFlight      map[string]int
	maxInFlight   map[string]int
	dailyStarted  chan struct{}
	onceDaily     sync.Once
	dailyDelay    time.Duration
	liveDelay     time.Duration
	liveTargetURL string
}

func (a *concurrencyTrackingAdapter) Scrape(ctx context.Context, baseURL string, req adapter.ScrapeRequest) (*adapter.ScrapeResponse, error) {
	a.mu.Lock()
	a.inFlight[baseURL]++
	if a.inFlight[baseURL] > a.maxInFlight[baseURL] {
		a.maxInFlight[baseURL] = a.inFlight[baseURL]
	}
	a.mu.Unlock()

	defer func() {
		a.mu.Lock()
		a.inFlight[baseURL]--
		a.mu.Unlock()
	}()

	isLive := req.URL == a.liveTargetURL
	if !isLive {
		a.onceDaily.Do(func() {
			if a.dailyStarted != nil {
				close(a.dailyStarted)
			}
		})
	}

	delay := a.dailyDelay
	if isLive {
		delay = a.liveDelay
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timer.C:
	}

	mem := 128.0
	return &adapter.ScrapeResponse{
		HTTPStatus:    200,
		FinalURL:      req.URL,
		Title:         "Example Page",
		ContentType:   "text/html",
		BodyBytes:     12000,
		TimingMS:      int(delay / time.Millisecond),
		PeakMemoryMB:  &mem,
		MemoryScope:       "container_cgroup",
		VisibleTextSample: "Substantial real public page content that passes Tier 1 thresholds cleanly.",
		HeadersSubset:     map[string]string{"content-type": "text/html"},
	}, nil
}

func TestRunnerExecutesLiveRunDuringActiveDailyRunWithStrictConcurrencyOne(t *testing.T) {
	const (
		dailyRunID = "11111111-1111-4111-8111-111111111111"
		liveRunID  = "22222222-2222-4222-8222-222222222222"
	)
	liveURL := "https://live-target.example/page"
	liveHost := "live-target.example"

	store := newMemRunStore()
	store.contenders = []db.Contender{
		{Slug: "curl-cffi", DisplayName: "curl_cffi", Kind: "http", Enabled: true, LiveTestEnabled: true},
		{Slug: "playwright", DisplayName: "Playwright", Kind: "browser", Enabled: true, LiveTestEnabled: true},
	}
	for i := 1; i <= 6; i++ {
		store.targets = append(store.targets, db.Target{
			ID:      int64(i),
			Domain:  "daily-" + string(rune('a'+i-1)) + ".example",
			URL:     "https://daily-" + string(rune('a'+i-1)) + ".example/item",
			Enabled: true,
		})
	}
	store.runs[dailyRunID] = &db.Run{
		ID:             dailyRunID,
		RunType:        "daily",
		Status:         "queued",
		RunnerLocation: "UK (London)",
		JudgeMode:      "none",
	}
	store.runs[liveRunID] = &db.Run{
		ID:             liveRunID,
		RunType:        "live",
		Status:         "queued",
		RunnerLocation: "UK (London)",
		JudgeMode:      "none",
		TargetURL:      &liveURL,
		NormalizedHost: &liveHost,
		RosterSlugs:    []string{"curl-cffi", "playwright"},
	}

	adapterClient := &concurrencyTrackingAdapter{
		inFlight:      make(map[string]int),
		maxInFlight:   make(map[string]int),
		dailyStarted:  make(chan struct{}),
		dailyDelay:    30 * time.Millisecond,
		liveDelay:     10 * time.Millisecond,
		liveTargetURL: liveURL,
	}

	r, err := New(Options{
		Store:         store,
		AdapterClient: adapterClient,
		AdapterURL: func(c db.Contender) string {
			return "http://adapter-" + c.Slug + ":8090"
		},
		RunnerMode: "mock",
	})
	if err != nil {
		t.Fatalf("New runner: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	dailyDone := make(chan error, 1)
	liveDone := make(chan error, 1)

	go func() {
		dailyDone <- r.ExecuteRun(ctx, dailyRunID)
	}()

	// Wait until the daily run is actively executing on at least one adapter.
	<-adapterClient.dailyStarted

	var liveFinishedBeforeDaily atomic.Bool
	go func() {
		err := r.ExecuteRun(ctx, liveRunID)
		if dailyRun, getErr := store.GetRun(ctx, dailyRunID); getErr == nil && dailyRun.Status != "completed" {
			liveFinishedBeforeDaily.Store(true)
		}
		liveDone <- err
	}()

	if err := <-liveDone; err != nil {
		t.Fatalf("live ExecuteRun: %v", err)
	}
	if err := <-dailyDone; err != nil {
		t.Fatalf("daily ExecuteRun: %v", err)
	}

	if !liveFinishedBeforeDaily.Load() {
		t.Fatal("expected live run to preempt and finish while daily run was still in progress")
	}

	adapterClient.mu.Lock()
	for baseURL, maxConc := range adapterClient.maxInFlight {
		if maxConc != 1 {
			t.Errorf("adapter %s max concurrent attempts = %d, want strictly 1", baseURL, maxConc)
		}
	}
	adapterClient.mu.Unlock()
	liveAttempts, err := store.ListAttemptsByRun(ctx, liveRunID)
	if err != nil {
		t.Fatalf("ListAttemptsByRun(live): %v", err)
	}
	if got := len(liveAttempts); got != 2 {
		t.Errorf("live run attempts = %d, want 2", got)
	}
	dailyAttempts, err := store.ListAttemptsByRun(ctx, dailyRunID)
	if err != nil {
		t.Fatalf("ListAttemptsByRun(daily): %v", err)
	}
	if got := len(dailyAttempts); got != 12 {
		t.Errorf("daily run attempts = %d, want 12", got)
	}
}

type typedStubJobStore struct {
	mu      sync.Mutex
	jobs    []*db.Job
	claimed []int64
}

func (s *typedStubJobStore) ClaimNextJob(ctx context.Context, workerID string, leaseDuration time.Duration) (*db.Job, error) {
	return s.ClaimNextJobForTypes(ctx, workerID, leaseDuration, nil)
}

func (s *typedStubJobStore) ClaimNextJobForTypes(_ context.Context, workerID string, _ time.Duration, jobTypes []string) (*db.Job, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	allowed := make(map[string]bool, len(jobTypes))
	for _, jt := range jobTypes {
		allowed[jt] = true
	}
	for _, j := range s.jobs {
		if j.Status != "queued" {
			continue
		}
		if len(allowed) > 0 && !allowed[j.JobType] {
			continue
		}
		j.Status = "running"
		tok := "tok"
		j.ClaimToken = &tok
		j.LockedBy = &workerID
		s.claimed = append(s.claimed, j.ID)
		cp := *j
		return &cp, nil
	}
	return nil, nil
}

func (s *typedStubJobStore) RenewJobLease(_ context.Context, _ int64, _ string, _ time.Duration) (bool, error) {
	return true, nil
}

func (s *typedStubJobStore) CompleteJob(_ context.Context, jobID int64, _ string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, j := range s.jobs {
		if j.ID == jobID {
			j.Status = "completed"
		}
	}
	return nil
}

func (s *typedStubJobStore) FailJob(_ context.Context, jobID int64, _, _ string) (*db.Job, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, j := range s.jobs {
		if j.ID == jobID {
			j.Status = "failed"
			cp := *j
			return &cp, nil
		}
	}
	return nil, nil
}

type blockingRunExecutor struct {
	dailyStarted chan struct{}
	releaseDaily chan struct{}
	liveExecuted chan string
}

func (e *blockingRunExecutor) ExecuteRun(ctx context.Context, runID string) error {
	if runID == "daily-run" {
		close(e.dailyStarted)
		select {
		case <-e.releaseDaily:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	e.liveExecuted <- runID
	return nil
}

func TestTypedWorkersRunLiveJobWhileDailyWorkerIsBlocked(t *testing.T) {
	store := &typedStubJobStore{
		jobs: []*db.Job{
			{ID: 1, JobType: "daily", RunID: "daily-run", Status: "queued", MaxAttempts: 3},
			{ID: 2, JobType: "live", RunID: "live-run", Status: "queued", MaxAttempts: 3},
		},
	}
	exec := &blockingRunExecutor{
		dailyStarted: make(chan struct{}),
		releaseDaily: make(chan struct{}),
		liveExecuted: make(chan string, 1),
	}

	dailyWorker, err := NewWorker(WorkerOptions{
		Store:        store,
		Executor:     exec,
		WorkerID:     "daily-1",
		JobTypes:     []string{"daily", "snapshot"},
		PollInterval: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewWorker(daily): %v", err)
	}
	liveWorker, err := NewWorker(WorkerOptions{
		Store:        store,
		Executor:     exec,
		WorkerID:     "live-1",
		JobTypes:     []string{"live"},
		PollInterval: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewWorker(live): %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	dailyDone := make(chan bool, 1)
	go func() {
		ok, _ := dailyWorker.ProcessNext(ctx)
		dailyDone <- ok
	}()

	<-exec.dailyStarted

	// While daily worker is blocked inside ExecuteRun, live worker must claim
	// and complete the queued live job immediately.
	ok, err := liveWorker.ProcessNext(ctx)
	if err != nil || !ok {
		t.Fatalf("liveWorker.ProcessNext = (%v, %v), want (true, nil)", ok, err)
	}

	select {
	case got := <-exec.liveExecuted:
		if got != "live-run" {
			t.Fatalf("live worker executed %q, want live-run", got)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for live job execution while daily worker was busy")
	}

	close(exec.releaseDaily)
	if !<-dailyDone {
		t.Fatal("expected dailyWorker.ProcessNext to return true")
	}
}

type untypedStubJobStore struct{}

func (u *untypedStubJobStore) ClaimNextJob(_ context.Context, _ string, _ time.Duration) (*db.Job, error) {
	return nil, nil
}

func (u *untypedStubJobStore) RenewJobLease(_ context.Context, _ int64, _ string, _ time.Duration) (bool, error) {
	return true, nil
}

func (u *untypedStubJobStore) CompleteJob(_ context.Context, _ int64, _ string) error {
	return nil
}

func (u *untypedStubJobStore) FailJob(_ context.Context, _ int64, _, _ string) (*db.Job, error) {
	return nil, nil
}

func TestNewWorkerJobTypesValidation(t *testing.T) {
	exec := &blockingRunExecutor{}

	if _, err := NewWorker(WorkerOptions{
		Store:    &typedStubJobStore{},
		Executor: exec,
		JobTypes: []string{"live", "   "},
	}); err == nil {
		t.Fatal("expected error for whitespace job type")
	}

	if _, err := NewWorker(WorkerOptions{
		Store:    &untypedStubJobStore{},
		Executor: exec,
		JobTypes: []string{"live"},
	}); err == nil {
		t.Fatal("expected error when store does not implement TypedJobQueueStore")
	}
}

func TestContenderGateConcurrentStress(t *testing.T) {
	gates := newContenderGateMap()
	var (
		inFlight    atomic.Int32
		maxInFlight atomic.Int32
		wg          sync.WaitGroup
	)

	for i := 0; i < 24; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			high := i%3 == 0
			for iter := 0; iter < 15; iter++ {
				ctx := context.Background()
				var cancel context.CancelFunc
				if (i+iter)%5 == 0 {
					ctx, cancel = context.WithTimeout(ctx, time.Millisecond)
				}
				rel, err := gates.Acquire(ctx, "stress-slug", high)
				if cancel != nil {
					cancel()
				}
				if err != nil {
					continue
				}
				cur := inFlight.Add(1)
				for {
					prev := maxInFlight.Load()
					if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
						break
					}
				}
				time.Sleep(200 * time.Microsecond)
				inFlight.Add(-1)
				rel()
			}
		}()
	}
	wg.Wait()

	if got := maxInFlight.Load(); got != 1 {
		t.Fatalf("max concurrent holders = %d, want strictly 1", got)
	}

	// Slot must remain completely unblocked after stress & cancellations.
	rel, err := gates.Acquire(context.Background(), "stress-slug", false)
	if err != nil {
		t.Fatalf("post-stress Acquire: %v", err)
	}
	rel()
}
