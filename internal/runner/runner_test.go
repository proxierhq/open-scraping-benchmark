package runner

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/proxierhq/open-scraping-benchmark/internal/adapter"
	"github.com/proxierhq/open-scraping-benchmark/internal/blobstore"
	"github.com/proxierhq/open-scraping-benchmark/internal/db"
	"github.com/proxierhq/open-scraping-benchmark/internal/metrics"
	"github.com/proxierhq/open-scraping-benchmark/internal/proxy"
	"github.com/proxierhq/open-scraping-benchmark/internal/snapshot"
	"github.com/proxierhq/open-scraping-benchmark/internal/verdict"
)

func makeValidWebPBytes() []byte {
	payload := []byte("VP8 \x04\x00\x00\x00\x00\x00\x00\x00")
	buf := make([]byte, 12+len(payload))
	copy(buf[0:4], "RIFF")
	binary.LittleEndian.PutUint32(buf[4:8], uint32(4+len(payload)))
	copy(buf[8:12], "WEBP")
	copy(buf[12:], payload)
	return buf
}

type memRunStore struct {
	mu         sync.Mutex
	runs       map[string]*db.Run
	contenders []db.Contender
	targets    []db.Target
	attempts   []db.Attempt
	rollups    map[string][]metrics.ContenderRollup
	nextAttID  int64
}

func newMemRunStore() *memRunStore {
	return &memRunStore{
		runs:    make(map[string]*db.Run),
		rollups: make(map[string][]metrics.ContenderRollup),
	}
}

func (m *memRunStore) GetRun(_ context.Context, runID string) (*db.Run, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.runs[runID]
	if !ok {
		return nil, db.ErrNotFound
	}
	cp := *r
	return &cp, nil
}

func (m *memRunStore) MarkRunRunning(_ context.Context, runID string, startedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.runs[runID]
	r.Status = "running"
	r.StartedAt = &startedAt
	return nil
}

func (m *memRunStore) MarkRunCompleted(_ context.Context, runID string, completedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.runs[runID]
	r.Status = "completed"
	r.CompletedAt = &completedAt
	return nil
}

func (m *memRunStore) MarkRunFailed(_ context.Context, runID string, completedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.runs[runID]
	r.Status = "failed"
	r.CompletedAt = &completedAt
	return nil
}

func (m *memRunStore) ListContenders(_ context.Context, enabledOnly bool) ([]db.Contender, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]db.Contender, 0, len(m.contenders))
	for _, c := range m.contenders {
		if enabledOnly && !c.Enabled {
			continue
		}
		out = append(out, c)
	}
	return out, nil
}

func (m *memRunStore) ListTargets(_ context.Context, enabledOnly bool) ([]db.Target, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]db.Target, 0, len(m.targets))
	for _, t := range m.targets {
		if enabledOnly && !t.Enabled {
			continue
		}
		out = append(out, t)
	}
	return out, nil
}

func (m *memRunStore) InsertAttempt(_ context.Context, a db.Attempt) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextAttID++
	a.ID = m.nextAttID
	m.attempts = append(m.attempts, a)
	return a.ID, nil
}

func (m *memRunStore) SaveRunRollups(_ context.Context, runID string, rollups []metrics.ContenderRollup) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := make([]metrics.ContenderRollup, len(rollups))
	copy(cp, rollups)
	m.rollups[runID] = cp
	return nil
}

type captureSnapshotPublisher struct {
	mu    sync.Mutex
	snaps []snapshot.DailySnapshot
}

func (p *captureSnapshotPublisher) PublishDailySnapshot(_ context.Context, snap snapshot.DailySnapshot) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.snaps = append(p.snaps, snap)
	return nil
}

func TestRunnerDailyRunConcurrencyFreshSessionsWebPAndSnapshot(t *testing.T) {
	webpB64 := base64.StdEncoding.EncodeToString(makeValidWebPBytes())

	var (
		inflightBrowser atomic.Int32
		maxInflightBr   atomic.Int32
		inflightHTTP    atomic.Int32
		maxInflightHTTP atomic.Int32

		sessionsMu sync.Mutex
		seenProxies = make(map[string]int)
	)

	makeAdapterSrv := func(inflight, maxSeen *atomic.Int32, memMB float64, sendScreenshot bool) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			cur := inflight.Add(1)
			defer inflight.Add(-1)
			for {
				prev := maxSeen.Load()
				if cur <= prev || maxSeen.CompareAndSwap(prev, cur) {
					break
				}
			}

			var req adapter.ScrapeRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			sessionsMu.Lock()
			seenProxies[req.ProxyURL]++
			sessionsMu.Unlock()

			// Small sleep to reliably expose any accidental per-contender concurrency > 1.
			time.Sleep(15 * time.Millisecond)

			resp := adapter.ScrapeResponse{
				HTTPStatus:        200,
				FinalURL:          req.URL,
				Title:             "Real Article Page",
				ContentType:       "text/html; charset=utf-8",
				BodyBytes:         24000,
				VisibleTextSample: "SECRET_VISIBLE_TEXT_SHOULD_STAY_INTERNAL Welcome to the authentic storefront catalog with rich product details and reviews.",
				TimingMS:          120,
				PeakMemoryMB:      &memMB,
				MemoryScope:       "container_cgroup",
			}
			if sendScreenshot && req.CaptureScreenshot {
				resp.ScreenshotWebPB64 = webpB64
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(resp)
		}))
	}

	browserSrv := makeAdapterSrv(&inflightBrowser, &maxInflightBr, 280.5, true)
	defer browserSrv.Close()
	httpSrv := makeAdapterSrv(&inflightHTTP, &maxInflightHTTP, 42.0, false)
	defer httpSrv.Close()

	store := newMemRunStore()
	runID := "11111111-1111-1111-1111-111111111111"
	store.runs[runID] = &db.Run{
		ID:             runID,
		RunType:        "daily",
		Status:         "queued",
		RunnerLocation: "EU (Helsinki)",
		JudgeMode:      "none",
	}
	store.contenders = []db.Contender{
		{Slug: "playwright", DisplayName: "Playwright", Kind: "browser", SupportsScreenshots: true, MemoryScope: "container_cgroup", Enabled: true},
		{Slug: "curl-cffi", DisplayName: "curl_cffi", Kind: "http", SupportsScreenshots: false, MemoryScope: "container_cgroup", Enabled: true},
		{Slug: "disabled-tool", DisplayName: "Disabled", Kind: "http", Enabled: false},
	}
	store.targets = []db.Target{
		{ID: 1, Domain: "a.example.com", URL: "https://a.example.com", Category: "news", AntiBot: "none", Enabled: true},
		{ID: 2, Domain: "b.example.com", URL: "https://b.example.com", Category: "news", AntiBot: "none", Enabled: true},
		{ID: 3, Domain: "c.example.com", URL: "https://c.example.com", Category: "news", AntiBot: "none", Enabled: true},
	}

	blobs, err := blobstore.NewLocalNVMeStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalNVMeStore: %v", err)
	}
	defer blobs.Close()

	proxyBuilder, err := proxy.NewSessionBuilder("http://user-session-{session}-country-US:pass123@proxy.example.com:8000")
	if err != nil {
		t.Fatalf("NewSessionBuilder: %v", err)
	}

	fixedNow := time.Date(2026, 6, 1, 2, 0, 0, 0, time.UTC)
	snapPub := &captureSnapshotPublisher{}

	r, err := New(Options{
		Store:         store,
		AdapterClient: adapter.NewClient(nil),
		AdapterURL: func(c db.Contender) string {
			if c.Slug == "playwright" {
				return browserSrv.URL
			}
			return httpSrv.URL
		},
		ProxySessions:     proxyBuilder,
		VerdictEngine:     verdict.NewEngine(nil),
		Blobs:             blobs,
		SnapshotPublisher: snapPub,
		RunnerMode:        "live",
		Now:               func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("runner.New: %v", err)
	}

	if err := r.ExecuteRun(context.Background(), runID); err != nil {
		t.Fatalf("ExecuteRun: %v", err)
	}

	// Verify per-contender concurrency strictly == 1.
	if maxInflightBr.Load() != 1 {
		t.Errorf("browser contender max in-flight = %d, want 1", maxInflightBr.Load())
	}
	if maxInflightHTTP.Load() != 1 {
		t.Errorf("http contender max in-flight = %d, want 1", maxInflightHTTP.Load())
	}

	// Verify 6 unique fresh -session- proxy URLs (2 enabled contenders x 3 targets).
	if len(seenProxies) != 6 {
		t.Fatalf("unique proxy URLs = %d, want 6", len(seenProxies))
	}
	for pURL, count := range seenProxies {
		if count != 1 || !strings.Contains(pURL, "-session-") || strings.Contains(pURL, "{session}") {
			t.Errorf("invalid or reused proxy URL %q (count=%d)", pURL, count)
		}
	}

	// Verify attempts: 6 attempts, browser ones have stored WebP with 7d TTL, http ones have nil screenshot.
	if len(store.attempts) != 6 {
		t.Fatalf("attempts count = %d, want 6", len(store.attempts))
	}
	expectedDailyExp := blobstore.ScreenshotExpiresAt(fixedNow, "daily")
	for _, att := range store.attempts {
		if att.Verdict != "pass" {
			t.Errorf("attempt %s verdict = %q, want pass", att.ContenderSlug, att.Verdict)
		}
		if att.ContenderSlug == "playwright" {
			if att.ScreenshotID == nil || *att.ScreenshotID == "" {
				t.Errorf("expected screenshot_id for browser contender")
			} else if _, err := blobs.GetWebP(context.Background(), *att.ScreenshotID); err != nil {
				t.Errorf("stored WebP missing for %q: %v", *att.ScreenshotID, err)
			}
			if att.ScreenshotExpiresAt == nil || !att.ScreenshotExpiresAt.Equal(expectedDailyExp) {
				t.Errorf("daily screenshot expiry = %v, want %v", att.ScreenshotExpiresAt, expectedDailyExp)
			}
		} else if att.ScreenshotID != nil {
			t.Errorf("expected nil screenshot_id for http contender, got %q", *att.ScreenshotID)
		}
	}

	// Verify rollups and ranking order (same 100% pass, same latency -> lower memory wins).
	rollups := store.rollups[runID]
	if len(rollups) != 2 {
		t.Fatalf("rollups count = %d, want 2", len(rollups))
	}
	if rollups[0].ContenderSlug != "curl-cffi" || rollups[1].ContenderSlug != "playwright" {
		t.Errorf("rollup ranking = [%s, %s], want [curl-cffi, playwright]", rollups[0].ContenderSlug, rollups[1].ContenderSlug)
	}

	// Verify snapshot published without visible_text_sample.
	if len(snapPub.snaps) != 1 {
		t.Fatalf("published snapshots = %d, want 1", len(snapPub.snaps))
	}
	snapBytes, _ := json.Marshal(snapPub.snaps[0])
	if strings.Contains(string(snapBytes), "SECRET_VISIBLE_TEXT") {
		t.Fatal("snapshot leaked visible_text_sample")
	}
}

func TestRunnerLiveTestSSEOmitsVisibleTextAndUses24hTTL(t *testing.T) {
	webpB64 := base64.StdEncoding.EncodeToString(makeValidWebPBytes())
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mem := 180.0
		_ = json.NewEncoder(w).Encode(adapter.ScrapeResponse{
			HTTPStatus:        200,
			FinalURL:          "https://example.org",
			Title:             "Example Domain",
			ContentType:       "text/html",
			BodyBytes:         12000,
			VisibleTextSample: "PRIVATE_LIVE_VISIBLE_TEXT_MUST_NEVER_BE_STREAMED Detailed article body text...",
			TimingMS:          95,
			PeakMemoryMB:      &mem,
			MemoryScope:       "container_cgroup",
			ScreenshotWebPB64: webpB64,
		})
	}))
	defer srv.Close()

	store := newMemRunStore()
	runID := "22222222-2222-2222-2222-222222222222"
	targetURL := "https://example.org"
	host := "example.org"
	store.runs[runID] = &db.Run{
		ID:             runID,
		RunType:        "live",
		Status:         "queued",
		RunnerLocation: "EU (Helsinki)",
		JudgeMode:      "none",
		TargetURL:      &targetURL,
		NormalizedHost: &host,
	}
	store.contenders = []db.Contender{
		{Slug: "playwright", DisplayName: "Playwright", Kind: "browser", SupportsScreenshots: true, Enabled: true},
	}

	blobs, err := blobstore.NewLocalNVMeStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalNVMeStore: %v", err)
	}
	defer blobs.Close()

	hub := NewEventHub()
	evCh, unsub := hub.Subscribe(runID)
	defer unsub()

	fixedNow := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	r, err := New(Options{
		Store:         store,
		AdapterClient: adapter.NewClient(nil),
		AdapterURL:    func(db.Contender) string { return srv.URL },
		VerdictEngine: verdict.NewEngine(nil),
		Blobs:         blobs,
		Events:        hub,
		RunnerMode:    "mock",
		Now:           func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("runner.New: %v", err)
	}

	if err := r.ExecuteRun(context.Background(), runID); err != nil {
		t.Fatalf("ExecuteRun live: %v", err)
	}

	// Expect 1 attempt event + 1 done event.
	var events []Event
	for i := 0; i < 2; i++ {
		select {
		case ev := <-evCh:
			events = append(events, ev)
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for event %d", i)
		}
	}
	if events[0].Type != EventTypeAttempt || events[0].Attempt == nil {
		t.Fatalf("event[0] = %+v, want attempt event", events[0])
	}
	if events[1].Type != EventTypeDone || events[1].Done == nil || events[1].Done.Status != "completed" {
		t.Fatalf("event[1] = %+v, want completed done event", events[1])
	}

	raw, _ := json.Marshal(events)
	if strings.Contains(string(raw), "PRIVATE_LIVE_VISIBLE_TEXT") || strings.Contains(string(raw), "visible_text_sample") {
		t.Fatalf("SSE event leaked visible_text_sample: %s", string(raw))
	}

	// Verify 24h TTL on live screenshot.
	wantExp := blobstore.ScreenshotExpiresAt(fixedNow, "live")
	if len(store.attempts) != 1 || store.attempts[0].ScreenshotExpiresAt == nil || !store.attempts[0].ScreenshotExpiresAt.Equal(wantExp) {
		t.Fatalf("live screenshot expiry = %v, want %v", store.attempts[0].ScreenshotExpiresAt, wantExp)
	}
}

type stubJobStore struct {
	mu          sync.Mutex
	jobs        []*db.Job
	completed   []int64
	failedRuns  []string
	failUpdates []*db.Job
}

func (s *stubJobStore) ClaimNextJob(_ context.Context, _ string) (*db.Job, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.jobs) == 0 {
		return nil, nil
	}
	j := s.jobs[0]
	s.jobs = s.jobs[1:]
	j.Attempts++
	j.Status = "running"
	return j, nil
}

func (s *stubJobStore) CompleteJob(_ context.Context, jobID int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.completed = append(s.completed, jobID)
	return nil
}

func (s *stubJobStore) FailJob(_ context.Context, jobID int64, errMsg string) (*db.Job, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	j := &db.Job{ID: jobID, Status: "failed", LastError: &errMsg}
	s.failUpdates = append(s.failUpdates, j)
	return j, nil
}

func (s *stubJobStore) MarkRunFailed(_ context.Context, runID string, _ time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failedRuns = append(s.failedRuns, runID)
	return nil
}

type stubExecutor struct {
	errByRun map[string]error
}

func (e stubExecutor) ExecuteRun(_ context.Context, runID string) error {
	return e.errByRun[runID]
}

func TestWorkerProcessNextSuccessAndPermanentFailure(t *testing.T) {
	q := &stubJobStore{
		jobs: []*db.Job{
			{ID: 1, JobType: "daily", RunID: "11111111-1111-1111-1111-111111111111", MaxAttempts: 3},
			{ID: 2, JobType: "live", RunID: "22222222-2222-2222-2222-222222222222", MaxAttempts: 1},
		},
	}
	hub := NewEventHub()
	evCh, unsub := hub.Subscribe("22222222-2222-2222-2222-222222222222")
	defer unsub()

	w, err := NewWorker(WorkerOptions{
		Store: q,
		Executor: stubExecutor{
			errByRun: map[string]error{
				"22222222-2222-2222-2222-222222222222": errors.New("boom"),
			},
		},
		Events: hub,
	})
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}

	if ok, err := w.ProcessNext(context.Background()); err != nil || !ok {
		t.Fatalf("ProcessNext #1 = (%v, %v), want (true, nil)", ok, err)
	}
	if ok, err := w.ProcessNext(context.Background()); err != nil || !ok {
		t.Fatalf("ProcessNext #2 = (%v, %v), want (true, nil)", ok, err)
	}
	if ok, err := w.ProcessNext(context.Background()); err != nil || ok {
		t.Fatalf("ProcessNext #3 = (%v, %v), want (false, nil)", ok, err)
	}

	if len(q.completed) != 1 || q.completed[0] != 1 {
		t.Errorf("completed = %v, want [1]", q.completed)
	}
	if len(q.failedRuns) != 1 || q.failedRuns[0] != "22222222-2222-2222-2222-222222222222" {
		t.Errorf("failedRuns = %v, want [22222222-2222-2222-2222-222222222222]", q.failedRuns)
	}

	select {
	case ev := <-evCh:
		if ev.Type != EventTypeDone || ev.Done == nil || ev.Done.Status != "failed" {
			t.Errorf("expected failed done event, got %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for failed done SSE event")
	}
}

type stubSchedulerStore struct {
	hasToday bool
	created  int
}

func (s *stubSchedulerStore) HasDailyRunForDate(_ context.Context, _ time.Time) (bool, error) {
	return s.hasToday, nil
}

func (s *stubSchedulerStore) CreateRunAndEnqueueJob(_ context.Context, run db.Run, _ any) (*db.Run, *db.Job, error) {
	s.created++
	s.hasToday = true
	run.ID = "33333333-3333-3333-3333-333333333333"
	return &run, &db.Job{ID: int64(s.created), RunID: run.ID}, nil
}

func TestDailySchedulerTriggersOncePerUTCDay(t *testing.T) {
	now := time.Date(2026, 6, 1, 1, 59, 0, 0, time.UTC)
	st := &stubSchedulerStore{}

	sched, err := NewDailyScheduler(DailySchedulerOptions{
		Store:          st,
		RunnerLocation: "EU (Helsinki)",
		JudgeMode:      "none",
		UTCHour:        2,
		UTCMinute:      0,
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewDailyScheduler: %v", err)
	}

	// Before 02:00 UTC -> should not trigger.
	if triggered, err := sched.Tick(context.Background()); err != nil || triggered {
		t.Fatalf("before schedule Tick = (%v, %v), want (false, nil)", triggered, err)
	}

	// At 02:00 UTC -> triggers once.
	now = time.Date(2026, 6, 1, 2, 0, 0, 0, time.UTC)
	if triggered, err := sched.Tick(context.Background()); err != nil || !triggered {
		t.Fatalf("at schedule Tick = (%v, %v), want (true, nil)", triggered, err)
	}

	// Later same UTC day -> must NOT trigger again.
	now = time.Date(2026, 6, 1, 14, 0, 0, 0, time.UTC)
	if triggered, err := sched.Tick(context.Background()); err != nil || triggered {
		t.Fatalf("same day second Tick = (%v, %v), want (false, nil)", triggered, err)
	}

	// Next UTC day at 02:05 UTC -> triggers again.
	st.hasToday = false
	now = time.Date(2026, 6, 2, 2, 5, 0, 0, time.UTC)
	if triggered, err := sched.Tick(context.Background()); err != nil || !triggered {
		t.Fatalf("next day Tick = (%v, %v), want (true, nil)", triggered, err)
	}

	if st.created != 2 {
		t.Fatalf("total created daily runs = %d, want 2", st.created)
	}
}
