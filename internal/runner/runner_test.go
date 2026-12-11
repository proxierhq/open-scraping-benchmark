package runner

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/proxierhq/open-scraping-benchmark/internal/adapter"
	"github.com/proxierhq/open-scraping-benchmark/internal/blobstore"
	"github.com/proxierhq/open-scraping-benchmark/internal/db"
	"github.com/proxierhq/open-scraping-benchmark/internal/egressproxy"
	"github.com/proxierhq/open-scraping-benchmark/internal/metrics"
	"github.com/proxierhq/open-scraping-benchmark/internal/proxy"
	"github.com/proxierhq/open-scraping-benchmark/internal/snapshot"
	"github.com/proxierhq/open-scraping-benchmark/internal/ssrf"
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
	mu                    sync.Mutex
	runs                  map[string]*db.Run
	contenders            []db.Contender
	targets               []db.Target
	attempts              []db.Attempt
	rollups               map[string][]metrics.ContenderRollup
	enqueuedJobs          []*db.Job
	stagedScreenshots     map[string]bool
	failInsertAfter       int // if > 0, fail InsertAttemptIdempotent once this many attempts have been inserted
	failInsertOnce        bool
	failVersionWriteErr   error
	failMarkCompletedOnce bool
	listRunVersionsErr    error
	activeClaimJobID      int64
	activeClaimToken      string
	nextAttID             int64
	nextJobID             int64
}

func newMemRunStore() *memRunStore {
	return &memRunStore{
		runs:              make(map[string]*db.Run),
		rollups:           make(map[string][]metrics.ContenderRollup),
		stagedScreenshots: make(map[string]bool),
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
	if r.StartedAt == nil {
		cp := startedAt
		r.StartedAt = &cp
	}
	return nil
}

func (m *memRunStore) MarkRunCompleted(_ context.Context, runID string, completedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failMarkCompletedOnce {
		m.failMarkCompletedOnce = false
		return errors.New("simulated transient mark completed failure")
	}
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

func (m *memRunStore) ListAttemptsByRun(_ context.Context, runID string) ([]db.Attempt, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]db.Attempt, 0)
	for _, a := range m.attempts {
		if a.RunID == runID {
			out = append(out, a)
		}
	}
	return out, nil
}

func (m *memRunStore) ListSnapshotAttemptsByRun(_ context.Context, runID string) ([]db.SnapshotAttempt, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	domainByTargetID := make(map[int64]string, len(m.targets))
	for _, t := range m.targets {
		domainByTargetID[t.ID] = t.Domain
	}
	out := make([]db.SnapshotAttempt, 0)
	for _, a := range m.attempts {
		if a.RunID != runID {
			continue
		}
		dom := a.TargetURL
		if a.TargetID != nil {
			if d, ok := domainByTargetID[*a.TargetID]; ok {
				dom = d
			}
		}
		out = append(out, db.SnapshotAttempt{
			ContenderSlug: a.ContenderSlug,
			Domain:        dom,
			Verdict:       a.Verdict,
			VerdictReason: a.VerdictReason,
			VerdictSource: a.VerdictSource,
			JudgeModel:    a.JudgeModel,
			Confidence:    a.Confidence,
			HTTPStatus:    a.HTTPStatus,
			TimingMS:      a.TimingMS,
			PeakMemoryMB:  a.PeakMemoryMB,
			MemoryScope:   a.MemoryScope,
		})
	}
	return out, nil
}

func (m *memRunStore) StagePendingScreenshotDeletion(_ context.Context, screenshotID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if screenshotID != "" {
		m.stagedScreenshots[screenshotID] = true
	}
	return nil
}

func (m *memRunStore) InsertAttemptIdempotent(_ context.Context, a db.Attempt) (int64, bool, error) {
	return m.insertAttemptWithVersion(a, "", 0, "")
}

func (m *memRunStore) InsertAttemptIdempotentWithVersion(_ context.Context, a db.Attempt, version string, jobID int64, claimToken string) (int64, bool, error) {
	return m.insertAttemptWithVersion(a, version, jobID, claimToken)
}

func (m *memRunStore) insertAttemptWithVersion(a db.Attempt, version string, jobID int64, claimToken string) (int64, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if jobID > 0 && m.activeClaimJobID > 0 && (jobID != m.activeClaimJobID || claimToken != m.activeClaimToken) {
		return 0, false, db.ErrJobLeaseLost
	}
	if strings.TrimSpace(version) != "" && m.failVersionWriteErr != nil {
		return 0, false, m.failVersionWriteErr
	}
	if m.failInsertAfter > 0 && len(m.attempts) >= m.failInsertAfter && !m.failInsertOnce {
		m.failInsertOnce = true
		return 0, false, errors.New("simulated transient db failure")
	}

	key := makeWorkKey(a.ContenderSlug, a.TargetID, a.TargetURL)
	for _, existing := range m.attempts {
		if existing.RunID == a.RunID && makeWorkKey(existing.ContenderSlug, existing.TargetID, existing.TargetURL) == key {
			if v := strings.TrimSpace(version); v != "" {
				m.recordRunContenderVersionLocked(a.RunID, a.ContenderSlug, v)
			}
			return existing.ID, false, nil
		}
	}

	m.nextAttID++
	a.ID = m.nextAttID
	m.attempts = append(m.attempts, a)
	if a.ScreenshotID != nil {
		delete(m.stagedScreenshots, *a.ScreenshotID)
	}
	if v := strings.TrimSpace(version); v != "" {
		m.recordRunContenderVersionLocked(a.RunID, a.ContenderSlug, v)
	}
	return a.ID, true, nil
}

func (m *memRunStore) SaveRunRollups(_ context.Context, runID string, rollups []metrics.ContenderRollup) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	existingVers := make(map[string]*string)
	for _, old := range m.rollups[runID] {
		if old.InstalledVersion != nil {
			v := *old.InstalledVersion
			existingVers[old.ContenderSlug] = &v
		}
	}
	cp := make([]metrics.ContenderRollup, len(rollups))
	copy(cp, rollups)
	for i := range cp {
		if prev, ok := existingVers[cp[i].ContenderSlug]; ok {
			cp[i].InstalledVersion = prev
		}
	}
	m.rollups[runID] = cp
	return nil
}

func (m *memRunStore) UpdateContenderInstalledVersion(_ context.Context, slug, version string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	v := strings.TrimSpace(version)
	if v == "" {
		return nil
	}
	for i := range m.contenders {
		if m.contenders[i].Slug == slug {
			cp := v
			m.contenders[i].InstalledVersion = &cp
		}
	}
	return nil
}

func (m *memRunStore) ListRunInstalledVersions(_ context.Context, runID string) (map[string]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.listRunVersionsErr != nil {
		return nil, m.listRunVersionsErr
	}
	out := make(map[string]string)
	for _, r := range m.rollups[runID] {
		if r.InstalledVersion != nil && strings.TrimSpace(*r.InstalledVersion) != "" {
			out[r.ContenderSlug] = strings.TrimSpace(*r.InstalledVersion)
		}
	}
	return out, nil
}

func (m *memRunStore) recordRunContenderVersionLocked(runID, slug, version string) {
	run, ok := m.runs[runID]
	if !ok || (run.Status != "queued" && run.Status != "running") {
		return
	}
	v := strings.TrimSpace(version)
	if v == "" {
		return
	}
	existing := m.rollups[runID]
	for i := range existing {
		if existing[i].ContenderSlug == slug {
			if existing[i].InstalledVersion == nil || strings.TrimSpace(*existing[i].InstalledVersion) == "" {
				cp := v
				existing[i].InstalledVersion = &cp
			}
			m.rollups[runID] = existing
			return
		}
	}
	cp := v
	m.rollups[runID] = append(existing, metrics.ContenderRollup{
		ContenderSlug:    slug,
		InstalledVersion: &cp,
	})
}

func (m *memRunStore) EnqueueJob(_ context.Context, jobType, runID string, _ any, maxAttempts int) (*db.Job, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextJobID++
	j := &db.Job{
		ID:          m.nextJobID,
		JobType:     jobType,
		RunID:       runID,
		Status:      "queued",
		MaxAttempts: maxAttempts,
	}
	m.enqueuedJobs = append(m.enqueuedJobs, j)
	return j, nil
}

type captureSnapshotPublisher struct {
	mu    sync.Mutex
	snaps []snapshot.DailySnapshot
	err   error
}

func (p *captureSnapshotPublisher) PublishDailySnapshot(_ context.Context, snap snapshot.DailySnapshot) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.err != nil {
		return p.err
	}
	p.snaps = append(p.snaps, snap)
	return nil
}

type stubLiveEgressProxy struct {
	mu                 sync.Mutex
	registeredUpstream []string
	cleanedUp          int
}

func (s *stubLiveEgressProxy) RegisterSession(upstreamProxyURL string) (string, func(), error) {
	s.mu.Lock()
	s.registeredUpstream = append(s.registeredUpstream, upstreamProxyURL)
	idx := len(s.registeredUpstream)
	s.mu.Unlock()

	cleanup := func() {
		s.mu.Lock()
		s.cleanedUp++
		s.mu.Unlock()
	}
	return fmt.Sprintf("http://live:ephemeraltoken%d@engine-egress:18081", idx), cleanup, nil
}

func TestRunnerDailyRunConcurrencyFreshSessionsWebPAndSnapshotJob(t *testing.T) {
	webpB64 := base64.StdEncoding.EncodeToString(makeValidWebPBytes())

	var (
		inflightBrowser atomic.Int32
		maxInflightBr   atomic.Int32
		inflightHTTP    atomic.Int32
		maxInflightHTTP atomic.Int32

		sessionsMu  sync.Mutex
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
	egressStub := &stubLiveEgressProxy{}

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
		LiveEgressProxy:   egressStub,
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

	// Verify adapters received strictly 6 unique ephemeral egress proxy URLs and NEVER raw upstream credentials.
	if len(seenProxies) != 6 {
		t.Fatalf("unique adapter egress proxy URLs = %d, want 6", len(seenProxies))
	}
	for pURL, count := range seenProxies {
		if count != 1 || !strings.HasPrefix(pURL, "http://live:ephemeraltoken") {
			t.Errorf("invalid or reused adapter egress proxy URL %q (count=%d)", pURL, count)
		}
		if strings.Contains(pURL, "pass123") || strings.Contains(pURL, "proxy.example.com") {
			t.Errorf("adapter proxy URL leaked upstream credentials: %q", pURL)
		}
	}

	// Verify 6 unique fresh -session- upstream residential proxy URLs were chained through the egress proxy.
	egressStub.mu.Lock()
	upstreamSessions := make(map[string]int, len(egressStub.registeredUpstream))
	for _, u := range egressStub.registeredUpstream {
		upstreamSessions[u]++
	}
	cleanedUp := egressStub.cleanedUp
	egressStub.mu.Unlock()
	if len(upstreamSessions) != 6 {
		t.Fatalf("unique upstream proxy URLs = %d, want 6", len(upstreamSessions))
	}
	for u, count := range upstreamSessions {
		if count != 1 || !strings.Contains(u, "-session-") || strings.Contains(u, "{session}") {
			t.Errorf("invalid or reused upstream proxy URL %q (count=%d)", u, count)
		}
	}
	if cleanedUp != 6 {
		t.Fatalf("egress session cleanups = %d, want 6", cleanedUp)
	}

	// Verify attempts & zero leftover staged screenshot deletions after successful inserts.
	if len(store.attempts) != 6 {
		t.Fatalf("attempts count = %d, want 6", len(store.attempts))
	}
	if len(store.stagedScreenshots) != 0 {
		t.Fatalf("expected all staged screenshot deletions cleared on insert, left: %v", store.stagedScreenshots)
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

	// Verify Daily Run enqueued a retryable `snapshot` job rather than swallowing publish errors inline.
	if len(store.enqueuedJobs) != 1 || store.enqueuedJobs[0].JobType != "snapshot" || store.enqueuedJobs[0].RunID != runID {
		t.Fatalf("expected 1 enqueued snapshot job, got %+v", store.enqueuedJobs)
	}

	// Execute the snapshot job and verify snapshot builds from persisted DB attempts without visible_text_sample.
	if err := r.ExecuteSnapshot(context.Background(), runID); err != nil {
		t.Fatalf("ExecuteSnapshot: %v", err)
	}
	if len(snapPub.snaps) != 1 {
		t.Fatalf("published snapshots = %d, want 1", len(snapPub.snaps))
	}
	if len(snapPub.snaps[0].Attempts) != 6 {
		t.Fatalf("snapshot attempts = %d, want 6", len(snapPub.snaps[0].Attempts))
	}
	snapBytes, _ := json.Marshal(snapPub.snaps[0])
	if strings.Contains(string(snapBytes), "SECRET_VISIBLE_TEXT") {
		t.Fatal("snapshot leaked visible_text_sample")
	}
}

func TestRunnerIdempotentResumeOnRetryProducesZeroDuplicatesAndExactRollups(t *testing.T) {
	var scrapeCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
			return
		}
		scrapeCalls.Add(1)
		var req adapter.ScrapeRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		mem := 50.0
		_ = json.NewEncoder(w).Encode(adapter.ScrapeResponse{
			HTTPStatus:        200,
			FinalURL:          req.URL,
			Title:             "Valid Page Title",
			ContentType:       "text/html",
			BodyBytes:         18000,
			VisibleTextSample: strings.Repeat("Rich article content across multiple paragraphs verifying a genuine page load. ", 4),
			TimingMS:          100,
			PeakMemoryMB:      &mem,
			MemoryScope:       "container_cgroup",
		})
	}))
	defer srv.Close()

	store := newMemRunStore()
	// Fail after 2 attempts commit on the first pass; retry must resume ONLY the remaining 2 targets!
	store.failInsertAfter = 2
	runID := "44444444-4444-4444-4444-444444444444"
	store.runs[runID] = &db.Run{
		ID:             runID,
		RunType:        "daily",
		Status:         "queued",
		RunnerLocation: "EU (Helsinki)",
		JudgeMode:      "none",
	}
	store.contenders = []db.Contender{
		{Slug: "curl-cffi", DisplayName: "curl_cffi", Kind: "http", Enabled: true},
	}
	store.targets = []db.Target{
		{ID: 1, Domain: "one.example.com", URL: "https://one.example.com", Enabled: true},
		{ID: 2, Domain: "two.example.com", URL: "https://two.example.com", Enabled: true},
		{ID: 3, Domain: "three.example.com", URL: "https://three.example.com", Enabled: true},
		{ID: 4, Domain: "four.example.com", URL: "https://four.example.com", Enabled: true},
	}

	r, err := New(Options{
		Store:         store,
		AdapterClient: adapter.NewClient(nil),
		AdapterURL:    func(db.Contender) string { return srv.URL },
		VerdictEngine: verdict.NewEngine(nil),
		RunnerMode:    "mock",
	})
	if err != nil {
		t.Fatalf("runner.New: %v", err)
	}

	// Phase 1: fails on attempt #3 after 2 attempts committed.
	if err := r.ExecuteRun(context.Background(), runID); err == nil {
		t.Fatal("expected phase 1 ExecuteRun to fail on simulated DB error")
	}
	if len(store.attempts) != 2 {
		t.Fatalf("after phase 1 attempts = %d, want 2", len(store.attempts))
	}

	// Phase 2 (retry): skips the 2 already-persisted attempts, runs only targets #3 and #4,
	// persists zero duplicates, and builds exact rollups across ALL 4 persisted attempts!
	callsBeforeRetry := scrapeCalls.Load()
	if err := r.ExecuteRun(context.Background(), runID); err != nil {
		t.Fatalf("phase 2 ExecuteRun retry failed: %v", err)
	}
	retryScrapes := scrapeCalls.Load() - callsBeforeRetry
	if retryScrapes != 2 {
		t.Fatalf("retry executed %d scrapes, want strictly 2 (skipping already-committed work)", retryScrapes)
	}
	if len(store.attempts) != 4 {
		t.Fatalf("total persisted attempts = %d, want strictly 4 (zero duplicates)", len(store.attempts))
	}
	rollups := store.rollups[runID]
	if len(rollups) != 1 || rollups[0].TotalAttempts != 4 || rollups[0].PassCount != 4 || rollups[0].SuccessRate != 100 {
		t.Fatalf("rollups after resume = %+v, want TotalAttempts=4 PassCount=4 SuccessRate=100", rollups)
	}
}

func TestRunnerLiveTestSSEOriginOnlyEgressProxyAnd24hTTL(t *testing.T) {
	webpB64 := base64.StdEncoding.EncodeToString(makeValidWebPBytes())
	var gotProxyURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
			return
		}
		var req adapter.ScrapeRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		gotProxyURL = req.ProxyURL
		mem := 180.0
		_ = json.NewEncoder(w).Encode(adapter.ScrapeResponse{
			HTTPStatus:        200,
			FinalURL:          "https://www.example.org/private/final?secret=token123",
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
	targetURL := "https://example.org/private/path?token=supersecret"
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
		{Slug: "playwright", DisplayName: "Playwright", Kind: "browser", SupportsScreenshots: true, Enabled: true, LiveTestEnabled: true},
		{Slug: "cloakbrowser", DisplayName: "CloakBrowser (0.6.5)", Kind: "browser", SupportsScreenshots: true, Enabled: true, LiveTestEnabled: false},
	}

	blobs, err := blobstore.NewLocalNVMeStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalNVMeStore: %v", err)
	}
	defer blobs.Close()

	hub := NewEventHub()
	evCh, unsub := hub.Subscribe(runID)
	defer unsub()

	egressStub := &stubLiveEgressProxy{}
	fixedNow := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	r, err := New(Options{
		Store:           store,
		AdapterClient:   adapter.NewClient(nil),
		AdapterURL:      func(db.Contender) string { return srv.URL },
		LiveEgressProxy: egressStub,
		VerdictEngine:   verdict.NewEngine(nil),
		Blobs:           blobs,
		Events:          hub,
		RunnerMode:      "mock",
		Now:             func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("runner.New: %v", err)
	}

	if err := r.ExecuteRun(context.Background(), runID); err != nil {
		t.Fatalf("ExecuteRun live: %v", err)
	}

	// Verify live scrape routed through egress proxy and session was cleaned up.
	if !strings.HasPrefix(gotProxyURL, "http://live:ephemeraltoken") {
		t.Fatalf("adapter proxy_url = %q, want egress proxy session URL", gotProxyURL)
	}
	if egressStub.cleanedUp != 1 {
		t.Fatalf("egress session cleanups = %d, want 1", egressStub.cleanedUp)
	}
	// Verify live_test_enabled=false contender (cloakbrowser) was excluded from Live Test.
	if len(store.attempts) != 1 || store.attempts[0].ContenderSlug != "playwright" {
		t.Fatalf("live test attempts = %+v, want strictly 1 attempt for playwright (excluding cloakbrowser)", store.attempts)
	}

	// Expect 1 status ("running") event + 1 attempt event + 1 done event.
	var events []Event
	for i := 0; i < 3; i++ {
		select {
		case ev := <-evCh:
			events = append(events, ev)
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for event %d", i)
		}
	}
	if events[0].Type != EventTypeStatus || events[0].Status == nil || events[0].Status.Status != "running" {
		t.Fatalf("event[0] = %+v, want running status event", events[0])
	}
	if events[1].Type != EventTypeAttempt || events[1].Attempt == nil {
		t.Fatalf("event[1] = %+v, want attempt event", events[1])
	}
	// Verify origin-only privacy on SSE attempt payload!
	if events[1].Attempt.TargetURL != "https://example.org" {
		t.Fatalf("SSE attempt target_url = %q, want https://example.org", events[1].Attempt.TargetURL)
	}
	if events[1].Attempt.FinalURL == nil || *events[1].Attempt.FinalURL != "https://www.example.org" {
		t.Fatalf("SSE attempt final_url = %v, want https://www.example.org", events[1].Attempt.FinalURL)
	}
	if events[2].Type != EventTypeDone || events[2].Done == nil || events[2].Done.Status != "completed" {
		t.Fatalf("event[2] = %+v, want completed done event", events[2])
	}

	raw, _ := json.Marshal(events)
	for _, forbidden := range []string{"PRIVATE_LIVE_VISIBLE_TEXT", "visible_text_sample", "supersecret", "token123", "/private/path"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("SSE event leaked forbidden content (%q): %s", forbidden, string(raw))
		}
	}

	// Verify full URLs are still preserved internally in DB for admin flagged verdict review.
	if len(store.attempts) != 1 || store.attempts[0].TargetURL != targetURL {
		t.Fatalf("internal DB attempt target_url = %q, want full %q", store.attempts[0].TargetURL, targetURL)
	}

	// Verify 24h TTL on live screenshot.
	wantExp := blobstore.ScreenshotExpiresAt(fixedNow, "live")
	if store.attempts[0].ScreenshotExpiresAt == nil || !store.attempts[0].ScreenshotExpiresAt.Equal(wantExp) {
		t.Fatalf("live screenshot expiry = %v, want %v", store.attempts[0].ScreenshotExpiresAt, wantExp)
	}
}

type stubJobStore struct {
	mu          sync.Mutex
	jobs        []*db.Job
	completed   []int64
	renewals    int
	failUpdates []*db.Job
}

func (s *stubJobStore) ClaimNextJob(_ context.Context, _ string, _ time.Duration) (*db.Job, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.jobs) == 0 {
		return nil, nil
	}
	j := s.jobs[0]
	s.jobs = s.jobs[1:]
	j.Attempts++
	j.Status = "running"
	tok, _ := db.NewUUID()
	j.ClaimToken = &tok
	return j, nil
}

func (s *stubJobStore) RenewJobLease(_ context.Context, _ int64, _ string, _ time.Duration) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.renewals++
	return true, nil
}

func (s *stubJobStore) CompleteJob(_ context.Context, jobID int64, _ string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.completed = append(s.completed, jobID)
	return nil
}

func (s *stubJobStore) FailJob(_ context.Context, jobID int64, _ string, errMsg string) (*db.Job, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	j := &db.Job{ID: jobID, Status: "failed", LastError: &errMsg}
	s.failUpdates = append(s.failUpdates, j)
	return j, nil
}

type stubExecutor struct {
	errByRun      map[string]error
	snapshotCalls []string
	snapshotErr   error
	delay         time.Duration
}

func (e *stubExecutor) ExecuteRun(_ context.Context, runID string) error {
	if e.delay > 0 {
		time.Sleep(e.delay)
	}
	return e.errByRun[runID]
}

func (e *stubExecutor) ExecuteSnapshot(_ context.Context, runID string) error {
	e.snapshotCalls = append(e.snapshotCalls, runID)
	return e.snapshotErr
}

func TestWorkerProcessNextSuccessFailureLeaseHeartbeatAndSnapshot(t *testing.T) {
	q := &stubJobStore{
		jobs: []*db.Job{
			{ID: 1, JobType: "daily", RunID: "11111111-1111-1111-1111-111111111111", MaxAttempts: 3},
			{ID: 2, JobType: "live", RunID: "22222222-2222-2222-2222-222222222222", MaxAttempts: 1},
			{ID: 3, JobType: "snapshot", RunID: "11111111-1111-1111-1111-111111111111", MaxAttempts: 3},
		},
	}
	hub := NewEventHub()
	evCh, unsub := hub.Subscribe("22222222-2222-2222-2222-222222222222")
	defer unsub()

	execStub := &stubExecutor{
		errByRun: map[string]error{
			"22222222-2222-2222-2222-222222222222": errors.New("boom"),
		},
		delay: 35 * time.Millisecond,
	}

	w, err := NewWorker(WorkerOptions{
		Store:             q,
		Executor:          execStub,
		Events:            hub,
		LeaseDuration:     60 * time.Millisecond,
		HeartbeatInterval: 10 * time.Millisecond,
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
	if ok, err := w.ProcessNext(context.Background()); err != nil || !ok {
		t.Fatalf("ProcessNext #3 (snapshot) = (%v, %v), want (true, nil)", ok, err)
	}
	if ok, err := w.ProcessNext(context.Background()); err != nil || ok {
		t.Fatalf("ProcessNext #4 = (%v, %v), want (false, nil)", ok, err)
	}

	if len(q.completed) != 2 || q.completed[0] != 1 || q.completed[1] != 3 {
		t.Errorf("completed = %v, want [1 3]", q.completed)
	}
	if q.renewals == 0 {
		t.Errorf("expected lease renewal heartbeat to fire at least once")
	}
	if len(execStub.snapshotCalls) != 1 || execStub.snapshotCalls[0] != "11111111-1111-1111-1111-111111111111" {
		t.Errorf("snapshotCalls = %v, want [11111111-1111-1111-1111-111111111111]", execStub.snapshotCalls)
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

type testStaticResolver struct {
	ips map[string][]net.IPAddr
}

func (r testStaticResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	if addrs, ok := r.ips[strings.ToLower(host)]; ok {
		return addrs, nil
	}
	return nil, errors.New("host not found")
}

type dynamicBlocklist struct {
	mu      sync.RWMutex
	domains map[string]struct{}
	err     error
}

func newDynamicBlocklist(initial ...string) *dynamicBlocklist {
	m := make(map[string]struct{}, len(initial))
	for _, d := range initial {
		m[strings.ToLower(d)] = struct{}{}
	}
	return &dynamicBlocklist{domains: m}
}

func (b *dynamicBlocklist) Add(domain string) {
	b.mu.Lock()
	b.domains[strings.ToLower(domain)] = struct{}{}
	b.mu.Unlock()
}

func (b *dynamicBlocklist) SetError(err error) {
	b.mu.Lock()
	b.err = err
	b.mu.Unlock()
}

func (b *dynamicBlocklist) IsBlocklisted(_ context.Context, host string) (bool, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.err != nil {
		return false, b.err
	}
	for _, cand := range ssrf.DomainCandidates(strings.ToLower(host)) {
		if _, ok := b.domains[cand]; ok {
			return true, nil
		}
	}
	return false, nil
}

func TestRunnerDailyRunSSRFBlocklistAndEgressProxyEnforcement(t *testing.T) {
	t.Run("rejects blocklisted, private, restricted, and mid-run blocklisted targets while routing daily traffic through egress proxy with residential upstream chaining", func(t *testing.T) {
		bl := newDynamicBlocklist("opted-out.example.com")
		resolver := testStaticResolver{
			ips: map[string][]net.IPAddr{
				"allowed.example.com":       {{IP: net.ParseIP("93.184.216.34")}},
				"midrun.example.com":        {{IP: net.ParseIP("93.184.216.35")}},
				"opted-out.example.com":     {{IP: net.ParseIP("93.184.216.36")}},
				"sub.opted-out.example.com": {{IP: net.ParseIP("93.184.216.36")}},
				"private.example.com":       {{IP: net.ParseIP("10.0.0.5")}},
			},
		}
		validator := ssrf.NewValidator(ssrf.ValidatorOptions{
			Blocklist: bl,
			Resolver:  resolver,
		})

		var (
			mu          sync.Mutex
			scrapedURLs []string
			seenProxies []string
		)
		adapterSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req adapter.ScrapeRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			mu.Lock()
			scrapedURLs = append(scrapedURLs, req.URL)
			seenProxies = append(seenProxies, req.ProxyURL)
			mu.Unlock()

			// Simulate an admin adding midrun.example.com to bench.blocklist_domains
			// while the daily run is already in progress.
			if strings.Contains(req.URL, "allowed.example.com") {
				bl.Add("midrun.example.com")
			}

			mem := 64.0
			_ = json.NewEncoder(w).Encode(adapter.ScrapeResponse{
				HTTPStatus:        200,
				FinalURL:          req.URL,
				Title:             "Allowed Page",
				ContentType:       "text/html",
				BodyBytes:         18000,
				VisibleTextSample: "Authentic public storefront content with rich product description and customer reviews.",
				TimingMS:          110,
				PeakMemoryMB:      &mem,
				MemoryScope:       "container_cgroup",
			})
		}))
		defer adapterSrv.Close()

		store := newMemRunStore()
		runID := "55555555-5555-5555-5555-555555555555"
		store.runs[runID] = &db.Run{
			ID:             runID,
			RunType:        "daily",
			Status:         "queued",
			RunnerLocation: "EU (Helsinki)",
			JudgeMode:      "none",
		}
		store.contenders = []db.Contender{
			{Slug: "curl-cffi", DisplayName: "curl_cffi", Kind: "http", Enabled: true},
		}
		store.targets = []db.Target{
			{ID: 1, Domain: "allowed.example.com", URL: "https://allowed.example.com/page", Enabled: true},
			{ID: 2, Domain: "midrun.example.com", URL: "https://midrun.example.com/page", Enabled: true},
			{ID: 3, Domain: "opted-out.example.com", URL: "https://opted-out.example.com/", Enabled: true},
			{ID: 4, Domain: "good-domain.example.com", URL: "https://sub.opted-out.example.com/edited", Enabled: true},
			{ID: 5, Domain: "private.example.com", URL: "https://private.example.com/", Enabled: true},
			{ID: 6, Domain: "metadata.example.com", URL: "http://169.254.169.254/latest/meta-data/", Enabled: true},
			{ID: 7, Domain: "agency.gov", URL: "https://agency.gov/", Enabled: true},
		}

		proxyBuilder, err := proxy.NewSessionBuilder("http://user-session-{session}-country-US:secretpass@proxy.example.com:8000")
		if err != nil {
			t.Fatalf("NewSessionBuilder: %v", err)
		}
		egressStub := &stubLiveEgressProxy{}

		r, err := New(Options{
			Store:           store,
			AdapterClient:   adapter.NewClient(nil),
			AdapterURL:      func(db.Contender) string { return adapterSrv.URL },
			ProxySessions:   proxyBuilder,
			LiveEgressProxy: egressStub,
			Validator:       validator,
			VerdictEngine:   verdict.NewEngine(nil),
			RunnerMode:      "live",
		})
		if err != nil {
			t.Fatalf("runner.New: %v", err)
		}

		if err := r.ExecuteRun(context.Background(), runID); err != nil {
			t.Fatalf("ExecuteRun: %v", err)
		}

		// Strictly ONLY allowed.example.com should be scraped; all 6 blocked/private/midrun targets skipped.
		if len(scrapedURLs) != 1 || scrapedURLs[0] != "https://allowed.example.com/page" {
			t.Fatalf("scrapedURLs = %v, want strictly [https://allowed.example.com/page]", scrapedURLs)
		}
		if len(store.attempts) != 1 || store.attempts[0].TargetURL != "https://allowed.example.com/page" {
			t.Fatalf("persisted attempts = %+v, want 1 attempt for allowed.example.com", store.attempts)
		}

		// Daily traffic MUST route through the egress proxy with residential upstream session chaining
		// and NEVER leak upstream residential credentials to the adapter.
		if len(seenProxies) != 1 || !strings.HasPrefix(seenProxies[0], "http://live:ephemeraltoken") {
			t.Fatalf("daily adapter proxy_url = %v, want egress proxy session URL", seenProxies)
		}
		if strings.Contains(seenProxies[0], "secretpass") {
			t.Fatalf("daily adapter proxy_url leaked upstream password: %q", seenProxies[0])
		}
		if len(egressStub.registeredUpstream) != 1 || !strings.Contains(egressStub.registeredUpstream[0], "-session-") {
			t.Fatalf("egress upstream chaining = %v, want 1 residential -session- URL", egressStub.registeredUpstream)
		}
		if egressStub.cleanedUp != 1 {
			t.Fatalf("egress session cleanups = %d, want 1", egressStub.cleanedUp)
		}
	})

	t.Run("daily run via real egressproxy blocks redirects to blocklisted and private destinations", func(t *testing.T) {
		// Origin redirects to a blocklisted domain.
		origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://opted-out.example.com/secret", http.StatusFound)
		}))
		defer origin.Close()
		originAddr := strings.TrimPrefix(origin.URL, "http://")

		validator := ssrf.NewValidator(ssrf.ValidatorOptions{
			Blocklist: ssrf.NewStaticBlocklist("opted-out.example.com"),
			Resolver: testStaticResolver{
				ips: map[string][]net.IPAddr{
					"redirect.example.com":  {{IP: net.ParseIP("93.184.216.34")}},
					"opted-out.example.com": {{IP: net.ParseIP("93.184.216.35")}},
				},
			},
		})

		egressSrv, err := egressproxy.NewServer(egressproxy.Options{
			Validator:          validator,
			RequireSessionAuth: true,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if addr == "93.184.216.34:80" {
					return (&net.Dialer{}).DialContext(ctx, network, originAddr)
				}
				return nil, errors.New("unexpected dial: " + addr)
			},
		})
		if err != nil {
			t.Fatalf("egressproxy.NewServer: %v", err)
		}
		if _, err := egressSrv.Start("127.0.0.1:0"); err != nil {
			t.Fatalf("egressproxy.Start: %v", err)
		}
		defer func() { _ = egressSrv.Close(context.Background()) }()

		// Adapter uses req.ProxyURL (the real egress proxy) to fetch req.URL.
		var gotRedirectHTTPStatus int
		adapterSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req adapter.ScrapeRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			parsedProxy, err := url.Parse(req.ProxyURL)
			if err != nil {
				http.Error(w, "bad proxy url", http.StatusBadRequest)
				return
			}
			client := &http.Client{
				Timeout:   5 * time.Second,
				Transport: &http.Transport{Proxy: http.ProxyURL(parsedProxy)},
			}
			resp, err := client.Get(req.URL)
			if err != nil {
				_ = json.NewEncoder(w).Encode(adapter.ScrapeResponse{
					TimingMS:     15,
					MemoryScope:  "container_cgroup",
					ErrorKind:    "proxy_error",
					ErrorMessage: err.Error(),
				})
				return
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			gotRedirectHTTPStatus = resp.StatusCode
			_ = json.NewEncoder(w).Encode(adapter.ScrapeResponse{
				HTTPStatus:        resp.StatusCode,
				FinalURL:          resp.Request.URL.String(),
				BodyBytes:         int64(len(body)),
				VisibleTextSample: string(body),
				TimingMS:          20,
				MemoryScope:       "container_cgroup",
			})
		}))
		defer adapterSrv.Close()

		store := newMemRunStore()
		runID := "66666666-6666-6666-6666-666666666666"
		store.runs[runID] = &db.Run{
			ID:             runID,
			RunType:        "daily",
			Status:         "queued",
			RunnerLocation: "EU (Helsinki)",
			JudgeMode:      "none",
		}
		store.contenders = []db.Contender{
			{Slug: "curl-cffi", DisplayName: "curl_cffi", Kind: "http", Enabled: true},
		}
		store.targets = []db.Target{
			{ID: 1, Domain: "redirect.example.com", URL: "http://redirect.example.com/start", Enabled: true},
		}

		r, err := New(Options{
			Store:           store,
			AdapterClient:   adapter.NewClient(nil),
			AdapterURL:      func(db.Contender) string { return adapterSrv.URL },
			LiveEgressProxy: egressSrv,
			Validator:       validator,
			VerdictEngine:   verdict.NewEngine(nil),
			RunnerMode:      "mock",
		})
		if err != nil {
			t.Fatalf("runner.New: %v", err)
		}

		if err := r.ExecuteRun(context.Background(), runID); err != nil {
			t.Fatalf("ExecuteRun: %v", err)
		}
		if gotRedirectHTTPStatus != http.StatusForbidden {
			t.Fatalf("daily redirect to blocklisted domain returned HTTP %d, want 403", gotRedirectHTTPStatus)
		}
		if len(store.attempts) != 1 || store.attempts[0].Verdict != "blocked" {
			t.Fatalf("attempts = %+v, want 1 blocked attempt from egress proxy 403", store.attempts)
		}
	})

	t.Run("blocklist lookup infra error fails closed", func(t *testing.T) {
		bl := newDynamicBlocklist()
		bl.SetError(errors.New("postgres unavailable"))
		validator := ssrf.NewValidator(ssrf.ValidatorOptions{
			Blocklist: bl,
			Resolver: testStaticResolver{
				ips: map[string][]net.IPAddr{
					"allowed.example.com": {{IP: net.ParseIP("93.184.216.34")}},
				},
			},
		})

		store := newMemRunStore()
		runID := "77777777-7777-7777-7777-777777777777"
		store.runs[runID] = &db.Run{
			ID:             runID,
			RunType:        "daily",
			Status:         "queued",
			RunnerLocation: "EU (Helsinki)",
			JudgeMode:      "none",
		}
		store.contenders = []db.Contender{
			{Slug: "curl-cffi", DisplayName: "curl_cffi", Kind: "http", Enabled: true},
		}
		store.targets = []db.Target{
			{ID: 1, Domain: "allowed.example.com", URL: "https://allowed.example.com/", Enabled: true},
		}

		r, err := New(Options{
			Store:         store,
			AdapterClient: adapter.NewClient(nil),
			Validator:     validator,
			RunnerMode:    "mock",
		})
		if err != nil {
			t.Fatalf("runner.New: %v", err)
		}
		if err := r.ExecuteRun(context.Background(), runID); err == nil {
			t.Fatal("expected ExecuteRun to fail closed when blocklist lookup errors")
		}
	})

	t.Run("live mode fails closed on missing or invalid egress config and never leaks upstream credentials", func(t *testing.T) {
		proxyBuilder, err := proxy.NewSessionBuilder("http://user-session-{session}-country-US:topsecretpass@proxy.example.com:8000")
		if err != nil {
			t.Fatalf("NewSessionBuilder: %v", err)
		}
		store := newMemRunStore()
		runID := "88888888-8888-8888-8888-888888888888"
		store.runs[runID] = &db.Run{
			ID:             runID,
			RunType:        "daily",
			Status:         "queued",
			RunnerLocation: "EU (Helsinki)",
			JudgeMode:      "none",
		}
		store.contenders = []db.Contender{
			{Slug: "curl-cffi", DisplayName: "curl_cffi", Kind: "http", Enabled: true},
		}
		store.targets = []db.Target{
			{ID: 1, Domain: "allowed.example.com", URL: "https://allowed.example.com/", Enabled: true},
		}

		var adapterCalls atomic.Int32
		adapterSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			adapterCalls.Add(1)
			http.Error(w, "adapter should not have been called", http.StatusInternalServerError)
		}))
		defer adapterSrv.Close()

		// 1. Nil LiveEgressProxy in live mode fails closed at runner.New.
		if _, err := New(Options{
			Store:         store,
			AdapterClient: adapter.NewClient(nil),
			AdapterURL:    func(db.Contender) string { return adapterSrv.URL },
			ProxySessions: proxyBuilder,
			RunnerMode:    "live",
		}); err == nil {
			t.Fatal("expected runner.New to fail closed in live mode when LiveEgressProxy is nil")
		}

		// 2. Real egressproxy.Server with loopback/empty AdvertiseAddr fails closed at runner.New.
		badEgress, err := egressproxy.NewServer(egressproxy.Options{
			Validator:     ssrf.NewValidator(ssrf.ValidatorOptions{}),
			AdvertiseAddr: "127.0.0.1:9090",
		})
		if err != nil {
			t.Fatalf("egressproxy.NewServer: %v", err)
		}
		if _, err := New(Options{
			Store:           store,
			AdapterClient:   adapter.NewClient(nil),
			AdapterURL:      func(db.Contender) string { return adapterSrv.URL },
			ProxySessions:   proxyBuilder,
			LiveEgressProxy: badEgress,
			RunnerMode:      "live",
		}); err == nil {
			t.Fatal("expected runner.New to fail closed in live mode when egress proxy AdvertiseAddr is loopback")
		}

		// 3. Even if ExecuteRun is invoked when RegisterSession fails, fail closed with 0 adapter calls.
		failingEgress := failingLiveEgressProxy{err: errors.New("egress unavailable")}
		r, err := New(Options{
			Store:           store,
			AdapterClient:   adapter.NewClient(nil),
			AdapterURL:      func(db.Contender) string { return adapterSrv.URL },
			ProxySessions:   proxyBuilder,
			LiveEgressProxy: failingEgress,
			RunnerMode:      "live",
		})
		if err != nil {
			t.Fatalf("runner.New: %v", err)
		}
		if err := r.ExecuteRun(context.Background(), runID); err == nil {
			t.Fatal("expected ExecuteRun to fail closed when RegisterSession fails")
		}
		if adapterCalls.Load() != 0 {
			t.Fatalf("adapter was called %d times on failing egress config, want 0", adapterCalls.Load())
		}
	})

	t.Run("DNS timeout or resolver outage fails daily run instead of skipping all targets", func(t *testing.T) {
		timeoutResolver := failingResolver{
			err: &net.DNSError{
				Err:       "i/o timeout",
				Name:      "allowed.example.com",
				IsTimeout: true,
			},
		}
		validator := ssrf.NewValidator(ssrf.ValidatorOptions{
			Resolver: timeoutResolver,
		})

		store := newMemRunStore()
		runID := "99999999-9999-9999-9999-999999999999"
		store.runs[runID] = &db.Run{
			ID:             runID,
			RunType:        "daily",
			Status:         "queued",
			RunnerLocation: "EU (Helsinki)",
			JudgeMode:      "none",
		}
		store.contenders = []db.Contender{
			{Slug: "curl-cffi", DisplayName: "curl_cffi", Kind: "http", Enabled: true},
		}
		store.targets = []db.Target{
			{ID: 1, Domain: "allowed.example.com", URL: "https://allowed.example.com/", Enabled: true},
			{ID: 2, Domain: "second.example.com", URL: "https://second.example.com/", Enabled: true},
		}

		snapPub := &captureSnapshotPublisher{}
		r, err := New(Options{
			Store:             store,
			AdapterClient:     adapter.NewClient(nil),
			Validator:         validator,
			SnapshotPublisher: snapPub,
			RunnerMode:        "mock",
		})
		if err != nil {
			t.Fatalf("runner.New: %v", err)
		}

		execErr := r.ExecuteRun(context.Background(), runID)
		if execErr == nil {
			t.Fatal("expected ExecuteRun to fail on DNS timeout/outage instead of silently completing")
		}
		if !errors.Is(execErr, ssrf.ErrDNSResolutionFailed) {
			t.Fatalf("ExecuteRun error = %v, want wrapped ssrf.ErrDNSResolutionFailed", execErr)
		}
		var netErr net.Error
		if !errors.As(execErr, &netErr) || !netErr.Timeout() {
			t.Fatalf("ExecuteRun error did not preserve net.Error timeout: %v", execErr)
		}
		if store.runs[runID].Status == "completed" {
			t.Fatalf("run unexpectedly marked completed during DNS outage")
		}
		if len(store.enqueuedJobs) != 0 {
			t.Fatalf("unexpected snapshot job enqueued during DNS outage: %+v", store.enqueuedJobs)
		}
	})

	t.Run("resume deduplication preserves stored target URL key when dispatch URL is normalized", func(t *testing.T) {
		var (
			mu          sync.Mutex
			scrapedURLs []string
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/healthz" {
				_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
				return
			}
			var req adapter.ScrapeRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			scrapedURLs = append(scrapedURLs, req.URL)
			mu.Unlock()
			mem := 48.0
			_ = json.NewEncoder(w).Encode(adapter.ScrapeResponse{
				HTTPStatus:        200,
				FinalURL:          req.URL,
				Title:             "Normalized Target Page",
				ContentType:       "text/html",
				BodyBytes:         18000,
				VisibleTextSample: "Substantial article text verifying a valid Tier 1 pass result.",
				TimingMS:          90,
				PeakMemoryMB:      &mem,
				MemoryScope:       "container_cgroup",
			})
		}))
		defer srv.Close()

		validator := ssrf.NewValidator(ssrf.ValidatorOptions{
			Resolver: testStaticResolver{
				ips: map[string][]net.IPAddr{
					"one.example.com": {{IP: net.ParseIP("93.184.216.34")}},
					"two.example.com": {{IP: net.ParseIP("93.184.216.35")}},
				},
			},
		})

		store := newMemRunStore()
		store.failInsertAfter = 1
		runID := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
		store.runs[runID] = &db.Run{
			ID:             runID,
			RunType:        "daily",
			Status:         "queued",
			RunnerLocation: "EU (Helsinki)",
			JudgeMode:      "none",
		}
		store.contenders = []db.Contender{
			{Slug: "curl-cffi", DisplayName: "curl_cffi", Kind: "http", Enabled: true},
		}
		// Stored URLs differ from normalized dispatch URLs (uppercase host, explicit :443, fragment).
		storedURL1 := "HTTPS://One.Example.COM:443/Article#top"
		storedURL2 := "HTTPS://Two.Example.COM:443/Page"
		store.targets = []db.Target{
			{ID: 1, Domain: "one.example.com", URL: storedURL1, Enabled: true},
			{ID: 2, Domain: "two.example.com", URL: storedURL2, Enabled: true},
		}

		r, err := New(Options{
			Store:         store,
			AdapterClient: adapter.NewClient(nil),
			AdapterURL:    func(db.Contender) string { return srv.URL },
			Validator:     validator,
			VerdictEngine: verdict.NewEngine(nil),
			RunnerMode:    "mock",
		})
		if err != nil {
			t.Fatalf("runner.New: %v", err)
		}

		// Phase 1: persists target #1 under its stored URL, fails inserting target #2.
		if err := r.ExecuteRun(context.Background(), runID); err == nil {
			t.Fatal("expected phase 1 ExecuteRun to fail on simulated DB error")
		}
		if len(store.attempts) != 1 || store.attempts[0].TargetURL != storedURL1 {
			t.Fatalf("phase 1 attempts = %+v, want 1 attempt with stored URL %q", store.attempts, storedURL1)
		}

		mu.Lock()
		scrapedBeforeRetry := len(scrapedURLs)
		mu.Unlock()

		// Phase 2 (retry): must NOT re-scrape target #1 even though storedURL1 != normalized dispatch URL!
		if err := r.ExecuteRun(context.Background(), runID); err != nil {
			t.Fatalf("phase 2 ExecuteRun retry failed: %v", err)
		}

		mu.Lock()
		retryScrapes := append([]string(nil), scrapedURLs[scrapedBeforeRetry:]...)
		allScrapes := append([]string(nil), scrapedURLs...)
		mu.Unlock()

		if len(retryScrapes) != 1 || retryScrapes[0] != "https://two.example.com/Page" {
			t.Fatalf("retry scraped URLs = %v, want strictly [https://two.example.com/Page]", retryScrapes)
		}
		if allScrapes[0] != "https://one.example.com/Article" {
			t.Fatalf("phase 1 dispatched URL = %q, want normalized https://one.example.com/Article", allScrapes[0])
		}
		if len(store.attempts) != 2 {
			t.Fatalf("total persisted attempts = %d, want strictly 2 (zero duplicates)", len(store.attempts))
		}
		if store.attempts[0].TargetURL != storedURL1 || store.attempts[1].TargetURL != storedURL2 {
			t.Fatalf("persisted attempt TargetURLs = [%q, %q], want stored URLs [%q, %q]",
				store.attempts[0].TargetURL, store.attempts[1].TargetURL, storedURL1, storedURL2)
		}
	})

	t.Run("egress proxy DNS outage during scrape fails attempt instead of persisting synthetic 503", func(t *testing.T) {
		origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://outage-redirect.example.com/next", http.StatusFound)
		}))
		defer origin.Close()
		originAddr := strings.TrimPrefix(origin.URL, "http://")

		dnsOutageErr := &net.DNSError{
			Err:       "i/o timeout",
			Name:      "outage-redirect.example.com",
			IsTimeout: true,
		}
		validator := ssrf.NewValidator(ssrf.ValidatorOptions{
			Resolver: mixedResolver{
				ips: map[string][]net.IPAddr{
					"start.example.com": {{IP: net.ParseIP("93.184.216.34")}},
				},
				errs: map[string]error{
					"outage-redirect.example.com": dnsOutageErr,
				},
			},
		})

		egressSrv, err := egressproxy.NewServer(egressproxy.Options{
			Validator:          validator,
			RequireSessionAuth: true,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if addr == "93.184.216.34:80" {
					return (&net.Dialer{}).DialContext(ctx, network, originAddr)
				}
				return nil, errors.New("unexpected dial: " + addr)
			},
		})
		if err != nil {
			t.Fatalf("egressproxy.NewServer: %v", err)
		}
		if _, err := egressSrv.Start("127.0.0.1:0"); err != nil {
			t.Fatalf("egressproxy.Start: %v", err)
		}
		defer func() { _ = egressSrv.Close(context.Background()) }()

		// Adapter fetches the target through the egress proxy session URL and returns
		// whatever HTTP status the egress proxy replied with (503 during DNS outage).
		adapterSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req adapter.ScrapeRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, "bad req", http.StatusBadRequest)
				return
			}
			parsedProxy, err := url.Parse(req.ProxyURL)
			if err != nil {
				http.Error(w, "bad proxy", http.StatusBadRequest)
				return
			}
			hc := &http.Client{
				Timeout:   5 * time.Second,
				Transport: &http.Transport{Proxy: http.ProxyURL(parsedProxy)},
				CheckRedirect: func(*http.Request, []*http.Request) error {
					return http.ErrUseLastResponse
				},
			}
			resp, err := hc.Get(req.URL)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			_ = resp.Body.Close()
			_ = json.NewEncoder(w).Encode(adapter.ScrapeResponse{
				HTTPStatus: resp.StatusCode,
				FinalURL:   req.URL,
				TimingMS:   25,
			})
		}))
		defer adapterSrv.Close()

		store := newMemRunStore()
		runID := "bbbbbbbb-cccc-dddd-eeee-ffffffffffff"
		store.runs[runID] = &db.Run{
			ID:             runID,
			RunType:        "daily",
			Status:         "queued",
			RunnerLocation: "EU (Helsinki)",
			JudgeMode:      "none",
		}
		store.contenders = []db.Contender{
			{Slug: "curl-cffi", DisplayName: "curl_cffi", Kind: "http", Enabled: true},
		}
		store.targets = []db.Target{
			{ID: 1, Domain: "start.example.com", URL: "http://start.example.com/start", Enabled: true},
		}

		r, err := New(Options{
			Store:           store,
			AdapterClient:   adapter.NewClient(nil),
			AdapterURL:      func(db.Contender) string { return adapterSrv.URL },
			Validator:       validator,
			LiveEgressProxy: egressSrv,
			VerdictEngine:   verdict.NewEngine(nil),
			RunnerMode:      "mock",
		})
		if err != nil {
			t.Fatalf("runner.New: %v", err)
		}

		execErr := r.ExecuteRun(context.Background(), runID)
		if execErr == nil {
			t.Fatal("expected ExecuteRun to fail on egress redirect DNS outage instead of persisting a synthetic 503")
		}
		if !errors.Is(execErr, ssrf.ErrDNSResolutionFailed) {
			t.Fatalf("ExecuteRun error = %v, want wrapped ssrf.ErrDNSResolutionFailed", execErr)
		}
		if len(store.attempts) != 0 {
			t.Fatalf("persisted attempts = %d (%+v), want 0 on egress DNS outage", len(store.attempts), store.attempts)
		}
	})

	t.Run("subresource DNS timeout on otherwise loaded HTTP 200 page does not abort daily run", func(t *testing.T) {
		timeoutErr := &net.DNSError{Err: "i/o timeout", Name: "tracker.example.net", IsTimeout: true}
		validator := ssrf.NewValidator(ssrf.ValidatorOptions{
			Resolver: mixedResolver{
				ips: map[string][]net.IPAddr{
					"start.example.com": {{IP: net.ParseIP("93.184.216.34")}},
				},
				errs: map[string]error{
					"tracker.example.net": timeoutErr,
				},
			},
		})

		originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html><head><title>Real Page</title></head><body>" + strings.Repeat("Article content loaded cleanly. ", 15) + "</body></html>"))
		}))
		defer originSrv.Close()
		originAddr := strings.TrimPrefix(originSrv.URL, "http://")

		egressSrv, err := egressproxy.NewServer(egressproxy.Options{
			Validator: validator,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if addr == "93.184.216.34:80" {
					return (&net.Dialer{}).DialContext(ctx, network, originAddr)
				}
				return nil, errors.New("unexpected dial: " + addr)
			},
		})
		if err != nil {
			t.Fatalf("egressproxy.NewServer: %v", err)
		}
		if _, err := egressSrv.Start("127.0.0.1:0"); err != nil {
			t.Fatalf("egressproxy.Start: %v", err)
		}
		defer func() { _ = egressSrv.Close(context.Background()) }()

		// Adapter loads primary page (200) while a background subresource hits DNS timeout (503).
		adapterSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req adapter.ScrapeRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			parsedProxy, _ := url.Parse(req.ProxyURL)
			hc := &http.Client{
				Timeout:   5 * time.Second,
				Transport: &http.Transport{Proxy: http.ProxyURL(parsedProxy)},
			}
			// Background third-party tracker fails DNS -> 503 recorded in session infra error.
			if subResp, err := hc.Get("http://tracker.example.net/pixel.js"); err == nil {
				_ = subResp.Body.Close()
			}
			// Primary target succeeds with HTTP 200.
			resp, err := hc.Get(req.URL)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			bodyBytes, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			_ = json.NewEncoder(w).Encode(adapter.ScrapeResponse{
				HTTPStatus:        resp.StatusCode,
				FinalURL:          req.URL,
				Title:             "Real Page",
				ContentType:       "text/html; charset=utf-8",
				BodyBytes:         int64(len(bodyBytes)),
				VisibleTextSample: strings.Repeat("Article content loaded cleanly. ", 15),
				TimingMS:          30,
			})
		}))
		defer adapterSrv.Close()

		store := newMemRunStore()
		runID := "cccccccc-dddd-eeee-ffff-111111111111"
		store.runs[runID] = &db.Run{
			ID:             runID,
			RunType:        "daily",
			Status:         "queued",
			RunnerLocation: "UK (London)",
			JudgeMode:      "none",
		}
		store.contenders = []db.Contender{
			{Slug: "playwright", DisplayName: "Playwright", Kind: "browser", Enabled: true},
		}
		store.targets = []db.Target{
			{ID: 1, Domain: "start.example.com", URL: "http://start.example.com/page", Enabled: true},
		}

		r, err := New(Options{
			Store:           store,
			AdapterClient:   adapter.NewClient(nil),
			AdapterURL:      func(db.Contender) string { return adapterSrv.URL },
			Validator:       validator,
			LiveEgressProxy: egressSrv,
			VerdictEngine:   verdict.NewEngine(nil),
			RunnerMode:      "mock",
		})
		if err != nil {
			t.Fatalf("runner.New: %v", err)
		}

		if err := r.ExecuteRun(context.Background(), runID); err != nil {
			t.Fatalf("ExecuteRun unexpectedly failed on background subresource DNS timeout: %v", err)
		}
		if len(store.attempts) != 1 || store.attempts[0].Verdict != "pass" {
			t.Fatalf("attempts = %+v, want 1 pass attempt", store.attempts)
		}
	})

	t.Run("subresource DNS timeout does not abort daily run when origin returns genuine HTTP 503 challenge", func(t *testing.T) {
		timeoutErr := &net.DNSError{Err: "i/o timeout", Name: "tracker.example.net", IsTimeout: true}
		validator := ssrf.NewValidator(ssrf.ValidatorOptions{
			Resolver: mixedResolver{
				ips: map[string][]net.IPAddr{
					"challenge.example.com": {{IP: net.ParseIP("93.184.216.34")}},
				},
				errs: map[string]error{
					"tracker.example.net": timeoutErr,
				},
			},
		})

		originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Server", "cloudflare")
			w.Header().Set("CF-Mitigated", "challenge")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("<html><head><title>Just a moment...</title></head><body>Checking if the site connection is secure. Cloudflare Ray ID: abc123</body></html>"))
		}))
		defer originSrv.Close()
		originAddr := strings.TrimPrefix(originSrv.URL, "http://")

		egressSrv, err := egressproxy.NewServer(egressproxy.Options{
			Validator: validator,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if addr == "93.184.216.34:80" {
					return (&net.Dialer{}).DialContext(ctx, network, originAddr)
				}
				return nil, errors.New("unexpected dial: " + addr)
			},
		})
		if err != nil {
			t.Fatalf("egressproxy.NewServer: %v", err)
		}
		if _, err := egressSrv.Start("127.0.0.1:0"); err != nil {
			t.Fatalf("egressproxy.Start: %v", err)
		}
		defer func() { _ = egressSrv.Close(context.Background()) }()

		adapterSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req adapter.ScrapeRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			parsedProxy, _ := url.Parse(req.ProxyURL)
			hc := &http.Client{
				Timeout:   5 * time.Second,
				Transport: &http.Transport{Proxy: http.ProxyURL(parsedProxy)},
			}
			// Third-party tracker hits DNS timeout (503).
			if subResp, err := hc.Get("http://tracker.example.net/pixel.js"); err == nil {
				_ = subResp.Body.Close()
			}
			// Origin itself returns genuine Cloudflare 503 challenge.
			resp, err := hc.Get(req.URL)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			bodyBytes, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			_ = json.NewEncoder(w).Encode(adapter.ScrapeResponse{
				HTTPStatus:        resp.StatusCode,
				FinalURL:          req.URL,
				Title:             "Just a moment...",
				ContentType:       "text/html; charset=utf-8",
				BodyBytes:         int64(len(bodyBytes)),
				VisibleTextSample: "Checking if the site connection is secure. Cloudflare Ray ID: abc123",
				HeadersSubset: map[string]string{
					"server":       "cloudflare",
					"cf-mitigated": "challenge",
				},
				TimingMS: 35,
			})
		}))
		defer adapterSrv.Close()

		store := newMemRunStore()
		runID := "dddddddd-eeee-ffff-1111-222222222222"
		store.runs[runID] = &db.Run{
			ID:             runID,
			RunType:        "daily",
			Status:         "queued",
			RunnerLocation: "UK (London)",
			JudgeMode:      "none",
		}
		store.contenders = []db.Contender{
			{Slug: "playwright", DisplayName: "Playwright", Kind: "browser", Enabled: true},
		}
		store.targets = []db.Target{
			{ID: 1, Domain: "challenge.example.com", URL: "http://challenge.example.com/", Enabled: true},
		}

		r, err := New(Options{
			Store:           store,
			AdapterClient:   adapter.NewClient(nil),
			AdapterURL:      func(db.Contender) string { return adapterSrv.URL },
			Validator:       validator,
			LiveEgressProxy: egressSrv,
			VerdictEngine:   verdict.NewEngine(nil),
			RunnerMode:      "mock",
		})
		if err != nil {
			t.Fatalf("runner.New: %v", err)
		}

		if err := r.ExecuteRun(context.Background(), runID); err != nil {
			t.Fatalf("ExecuteRun unexpectedly aborted on origin 503 with unrelated subresource DNS timeout: %v", err)
		}
		if len(store.attempts) != 1 || store.attempts[0].Verdict != "blocked" {
			t.Fatalf("attempts = %+v, want 1 blocked attempt", store.attempts)
		}
	})

	t.Run("third-party HTTP redirect DNS timeout does not abort daily run on origin HTTP 503", func(t *testing.T) {
		timeoutErr := &net.DNSError{Err: "i/o timeout", Name: "dead-hop.example.net", IsTimeout: true}
		validator := ssrf.NewValidator(ssrf.ValidatorOptions{
			Resolver: mixedResolver{
				ips: map[string][]net.IPAddr{
					"challenge.example.com": {{IP: net.ParseIP("93.184.216.34")}},
					"tracker.example.net":   {{IP: net.ParseIP("93.184.216.35")}},
				},
				errs: map[string]error{
					"dead-hop.example.net": timeoutErr,
				},
			},
		})

		originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.EqualFold(r.Host, "tracker.example.net") {
				http.Redirect(w, r, "http://dead-hop.example.net/pixel.js", http.StatusFound)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Server", "cloudflare")
			w.Header().Set("CF-Mitigated", "challenge")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("<html><head><title>Just a moment...</title></head><body>Checking if the site connection is secure. Cloudflare Ray ID: abc123</body></html>"))
		}))
		defer originSrv.Close()
		originAddr := strings.TrimPrefix(originSrv.URL, "http://")

		egressSrv, err := egressproxy.NewServer(egressproxy.Options{
			Validator: validator,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if addr == "93.184.216.34:80" || addr == "93.184.216.35:80" {
					return (&net.Dialer{}).DialContext(ctx, network, originAddr)
				}
				return nil, errors.New("unexpected dial: " + addr)
			},
		})
		if err != nil {
			t.Fatalf("egressproxy.NewServer: %v", err)
		}
		if _, err := egressSrv.Start("127.0.0.1:0"); err != nil {
			t.Fatalf("egressproxy.Start: %v", err)
		}
		defer func() { _ = egressSrv.Close(context.Background()) }()

		adapterSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req adapter.ScrapeRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			parsedProxy, _ := url.Parse(req.ProxyURL)
			hc := &http.Client{
				Timeout:   5 * time.Second,
				Transport: &http.Transport{Proxy: http.ProxyURL(parsedProxy)},
				CheckRedirect: func(*http.Request, []*http.Request) error {
					return http.ErrUseLastResponse
				},
			}
			// Third-party tracker redirects to dead-hop.example.net -> proxy returns 503 on redirect DNS timeout.
			if subResp, err := hc.Get("http://tracker.example.net/pixel.js"); err == nil {
				_ = subResp.Body.Close()
			}
			// Origin returns genuine Cloudflare 503 challenge.
			resp, err := hc.Get(req.URL)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			bodyBytes, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			_ = json.NewEncoder(w).Encode(adapter.ScrapeResponse{
				HTTPStatus:        resp.StatusCode,
				FinalURL:          req.URL,
				Title:             "Just a moment...",
				ContentType:       "text/html; charset=utf-8",
				BodyBytes:         int64(len(bodyBytes)),
				VisibleTextSample: "Checking if the site connection is secure. Cloudflare Ray ID: abc123",
				HeadersSubset: map[string]string{
					"server":       "cloudflare",
					"cf-mitigated": "challenge",
				},
				TimingMS: 35,
			})
		}))
		defer adapterSrv.Close()

		store := newMemRunStore()
		runID := "eeeeeeee-ffff-1111-2222-333333333333"
		store.runs[runID] = &db.Run{
			ID:             runID,
			RunType:        "daily",
			Status:         "queued",
			RunnerLocation: "UK (London)",
			JudgeMode:      "none",
		}
		store.contenders = []db.Contender{
			{Slug: "playwright", DisplayName: "Playwright", Kind: "browser", Enabled: true},
		}
		store.targets = []db.Target{
			{ID: 1, Domain: "challenge.example.com", URL: "http://challenge.example.com/", Enabled: true},
		}

		r, err := New(Options{
			Store:           store,
			AdapterClient:   adapter.NewClient(nil),
			AdapterURL:      func(db.Contender) string { return adapterSrv.URL },
			Validator:       validator,
			LiveEgressProxy: egressSrv,
			VerdictEngine:   verdict.NewEngine(nil),
			RunnerMode:      "mock",
		})
		if err != nil {
			t.Fatalf("runner.New: %v", err)
		}

		if err := r.ExecuteRun(context.Background(), runID); err != nil {
			t.Fatalf("ExecuteRun unexpectedly aborted on third-party redirect DNS timeout: %v", err)
		}
		if len(store.attempts) != 1 || store.attempts[0].Verdict != "blocked" {
			t.Fatalf("attempts = %+v, want 1 blocked attempt", store.attempts)
		}
	})

	t.Run("cross-host HTTPS redirect CONNECT DNS outage triggers retry even when adapter reports initial final_url", func(t *testing.T) {
		timeoutErr := &net.DNSError{Err: "i/o timeout", Name: "dest.example.net", IsTimeout: true}
		validator := ssrf.NewValidator(ssrf.ValidatorOptions{
			Resolver: mixedResolver{
				ips: map[string][]net.IPAddr{
					"start.example.com": {{IP: net.ParseIP("93.184.216.34")}},
				},
				errs: map[string]error{
					"dest.example.net": timeoutErr,
				},
			},
		})

		egressSrv, err := egressproxy.NewServer(egressproxy.Options{
			Validator: validator,
		})
		if err != nil {
			t.Fatalf("egressproxy.NewServer: %v", err)
		}
		if _, err := egressSrv.Start("127.0.0.1:0"); err != nil {
			t.Fatalf("egressproxy.Start: %v", err)
		}
		defer func() { _ = egressSrv.Close(context.Background()) }()

		adapterSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req adapter.ScrapeRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			parsedProxy, _ := url.Parse(req.ProxyURL)
			hc := &http.Client{
				Timeout:   5 * time.Second,
				Transport: &http.Transport{Proxy: http.ProxyURL(parsedProxy)},
			}
			// Simulate browser following HTTPS redirect to dest.example.net -> CONNECT hits DNS timeout.
			_, _ = hc.Get("https://dest.example.net/landing")
			// Shared Node runtime returns original request URL as final_url alongside navigation error.
			_ = json.NewEncoder(w).Encode(adapter.ScrapeResponse{
				HTTPStatus:   0,
				FinalURL:     req.URL,
				ErrorKind:    "network_error",
				ErrorMessage: "net::ERR_TUNNEL_CONNECTION_FAILED at https://dest.example.net/landing",
				TimingMS:     40,
			})
		}))
		defer adapterSrv.Close()

		store := newMemRunStore()
		runID := "ffffffff-1111-2222-3333-444444444444"
		store.runs[runID] = &db.Run{
			ID:             runID,
			RunType:        "daily",
			Status:         "queued",
			RunnerLocation: "UK (London)",
			JudgeMode:      "none",
		}
		store.contenders = []db.Contender{
			{Slug: "playwright", DisplayName: "Playwright", Kind: "browser", Enabled: true},
		}
		store.targets = []db.Target{
			{ID: 1, Domain: "start.example.com", URL: "https://start.example.com/", Enabled: true},
		}

		r, err := New(Options{
			Store:           store,
			AdapterClient:   adapter.NewClient(nil),
			AdapterURL:      func(db.Contender) string { return adapterSrv.URL },
			Validator:       validator,
			LiveEgressProxy: egressSrv,
			VerdictEngine:   verdict.NewEngine(nil),
			RunnerMode:      "mock",
		})
		if err != nil {
			t.Fatalf("runner.New: %v", err)
		}

		execErr := r.ExecuteRun(context.Background(), runID)
		if !errors.Is(execErr, ssrf.ErrDNSResolutionFailed) {
			t.Fatalf("ExecuteRun error = %v, want wrapped ssrf.ErrDNSResolutionFailed", execErr)
		}
		if len(store.attempts) != 0 {
			t.Fatalf("persisted attempts = %d, want 0 on cross-host HTTPS redirect DNS outage", len(store.attempts))
		}
	})
}

type mixedResolver struct {
	ips  map[string][]net.IPAddr
	errs map[string]error
}

func (r mixedResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	h := strings.ToLower(host)
	if err, ok := r.errs[h]; ok {
		return nil, err
	}
	if addrs, ok := r.ips[h]; ok {
		return addrs, nil
	}
	return nil, errors.New("host not found")
}

type failingLiveEgressProxy struct {
	err error
}

func (f failingLiveEgressProxy) RegisterSession(_ string) (string, func(), error) {
	return "", nil, f.err
}

type failingResolver struct {
	err error
}

func (f failingResolver) LookupIPAddr(_ context.Context, _ string) ([]net.IPAddr, error) {
	return nil, f.err
}

func TestRunnerLiveTestZeroRosterFailsAndPersistedRosterSurvivesRetry(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mem := 120.0
		_ = json.NewEncoder(w).Encode(adapter.ScrapeResponse{
			HTTPStatus:   200,
			FinalURL:     "https://example.org",
			Title:        "Example",
			ContentType:  "text/html",
			BodyBytes:    4096,
			TimingMS:     80,
			PeakMemoryMB: &mem,
			MemoryScope:  "container_cgroup",
		})
	}))
	defer srv.Close()

	// 1. Live run with zero eligible contenders must fail and never mark completed.
	storeZero := newMemRunStore()
	zeroRunID := "33333333-3333-3333-3333-333333333333"
	targetURL := "https://example.org"
	host := "example.org"
	storeZero.runs[zeroRunID] = &db.Run{
		ID:             zeroRunID,
		RunType:        "live",
		Status:         "queued",
		RunnerLocation: "EU (Helsinki)",
		JudgeMode:      "none",
		TargetURL:      &targetURL,
		NormalizedHost: &host,
	}
	storeZero.contenders = []db.Contender{
		{Slug: "cloakbrowser", DisplayName: "CloakBrowser (0.6.5)", Kind: "browser", Enabled: true, LiveTestEnabled: false},
	}

	rZero, err := New(Options{
		Store:           storeZero,
		AdapterClient:   adapter.NewClient(nil),
		AdapterURL:      func(db.Contender) string { return srv.URL },
		LiveEgressProxy: &stubLiveEgressProxy{},
		VerdictEngine:   verdict.NewEngine(nil),
		RunnerMode:      "mock",
	})
	if err != nil {
		t.Fatalf("runner.New: %v", err)
	}
	if err := rZero.ExecuteRun(context.Background(), zeroRunID); err == nil {
		t.Fatalf("expected error executing live run with zero eligible contenders")
	}
	if storeZero.runs[zeroRunID].Status != "failed" {
		t.Fatalf("zero-roster live run status = %q, want failed", storeZero.runs[zeroRunID].Status)
	}

	// 2. Retrying a live run after an admin toggles live_test_enabled mid-run must
	// strictly execute the run's persisted RosterSlugs rather than mixing rosters.
	storeRetry := newMemRunStore()
	retryRunID := "44444444-4444-4444-4444-444444444444"
	storeRetry.runs[retryRunID] = &db.Run{
		ID:             retryRunID,
		RunType:        "live",
		Status:         "queued",
		RunnerLocation: "EU (Helsinki)",
		JudgeMode:      "none",
		TargetURL:      &targetURL,
		NormalizedHost: &host,
		RosterSlugs:    []string{"playwright"},
	}
	// Admin disabled playwright for future live tests and enabled cloakbrowser before retry.
	storeRetry.contenders = []db.Contender{
		{Slug: "playwright", DisplayName: "Playwright", Kind: "browser", Enabled: true, LiveTestEnabled: false},
		{Slug: "cloakbrowser", DisplayName: "CloakBrowser (0.6.5)", Kind: "browser", Enabled: true, LiveTestEnabled: true},
	}

	rRetry, err := New(Options{
		Store:           storeRetry,
		AdapterClient:   adapter.NewClient(nil),
		AdapterURL:      func(db.Contender) string { return srv.URL },
		LiveEgressProxy: &stubLiveEgressProxy{},
		VerdictEngine:   verdict.NewEngine(nil),
		RunnerMode:      "mock",
	})
	if err != nil {
		t.Fatalf("runner.New retry: %v", err)
	}
	if err := rRetry.ExecuteRun(context.Background(), retryRunID); err != nil {
		t.Fatalf("ExecuteRun retry: %v", err)
	}
	if len(storeRetry.attempts) != 1 || storeRetry.attempts[0].ContenderSlug != "playwright" {
		t.Fatalf("retry mixed rosters: attempts = %+v, want strictly [playwright]", storeRetry.attempts)
	}
}

func TestRunnerProbesAdapterInstalledVersionAndPublishesSnapshot(t *testing.T) {
	var pwHealthHits atomic.Int32
	pwSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			pwHealthHits.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"status":       "ok",
				"tool_version": "v1.65.2",
			})
			return
		}
		mem := 120.0
		_ = json.NewEncoder(w).Encode(adapter.ScrapeResponse{
			HTTPStatus:   200,
			FinalURL:     "https://example.org",
			Title:        "Example",
			ContentType:  "text/html",
			BodyBytes:    4096,
			TimingMS:     90,
			PeakMemoryMB: &mem,
			MemoryScope:  "container_cgroup",
		})
	}))
	defer pwSrv.Close()

	// Second adapter returns 500 on /healthz to prove version probing is best-effort
	// and falls back cleanly to catalog installed_version without failing the run.
	scraplingSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		mem := 85.0
		_ = json.NewEncoder(w).Encode(adapter.ScrapeResponse{
			HTTPStatus:   200,
			FinalURL:     "https://example.org",
			Title:        "Example",
			ContentType:  "text/html",
			BodyBytes:    4096,
			TimingMS:     110,
			PeakMemoryMB: &mem,
			MemoryScope:  "container_cgroup",
		})
	}))
	defer scraplingSrv.Close()

	store := newMemRunStore()
	runID := "55555555-5555-5555-5555-555555555555"
	fallbackVer := "0.5.2"
	store.runs[runID] = &db.Run{
		ID:             runID,
		RunType:        "daily",
		Status:         "queued",
		RunnerLocation: "EU (Helsinki)",
		JudgeMode:      "none",
	}
	store.contenders = []db.Contender{
		{Slug: "playwright", DisplayName: "Playwright", Kind: "browser", Enabled: true},
		{Slug: "scrapling", DisplayName: "Scrapling", Kind: "stealth_browser", Enabled: true, InstalledVersion: &fallbackVer},
	}
	store.targets = []db.Target{
		{ID: 1, Domain: "a.example.org", URL: "https://a.example.org/", Enabled: true},
		{ID: 2, Domain: "b.example.org", URL: "https://b.example.org/", Enabled: true},
	}

	pub := &captureSnapshotPublisher{}
	r, err := New(Options{
		Store:         store,
		AdapterClient: adapter.NewClient(nil),
		AdapterURL: func(c db.Contender) string {
			if c.Slug == "playwright" {
				return pwSrv.URL
			}
			return scraplingSrv.URL
		},
		LiveEgressProxy:   &stubLiveEgressProxy{},
		VerdictEngine:     verdict.NewEngine(nil),
		SnapshotPublisher: pub,
		RunnerMode:        "mock",
	})
	if err != nil {
		t.Fatalf("runner.New: %v", err)
	}

	if err := r.ExecuteRun(context.Background(), runID); err != nil {
		t.Fatalf("ExecuteRun: %v", err)
	}
	if got := pwHealthHits.Load(); got != 1 {
		t.Fatalf("playwright /healthz hits = %d, want 1 (probed once per contender per run)", got)
	}
	// Catalog contender installed_version must be updated with normalized "1.65.2".
	if store.contenders[0].InstalledVersion == nil || *store.contenders[0].InstalledVersion != "1.65.2" {
		t.Fatalf("playwright catalog InstalledVersion = %v, want 1.65.2", store.contenders[0].InstalledVersion)
	}
	// Rollups must capture probed "1.65.2" for playwright and leave scrapling nil
	// (never backfilling unknown run versions from the mutable catalog).
	rollupVer := make(map[string]string)
	for _, ro := range store.rollups[runID] {
		if ro.InstalledVersion != nil {
			rollupVer[ro.ContenderSlug] = *ro.InstalledVersion
		}
	}
	if rollupVer["playwright"] != "1.65.2" {
		t.Fatalf("saved rollup playwright version = %q, want 1.65.2", rollupVer["playwright"])
	}
	if _, hasScrapling := rollupVer["scrapling"]; hasScrapling {
		t.Fatalf("saved rollup scrapling version = %q, want absent when /healthz probe failed", rollupVer["scrapling"])
	}

	// If ListRunInstalledVersions fails during ExecuteSnapshot, snapshot publication
	// must return an error so the worker retries instead of publishing incomplete versions.
	store.listRunVersionsErr = errors.New("transient db timeout")
	if err := r.ExecuteSnapshot(context.Background(), runID); err == nil {
		t.Fatal("expected ExecuteSnapshot to fail and trigger retry when ListRunInstalledVersions errors")
	}
	if len(pub.snaps) != 0 {
		t.Fatalf("published snapshots on lookup error = %d, want 0", len(pub.snaps))
	}
	store.listRunVersionsErr = nil

	// Simulate a later catalog upgrade before snapshot publishing: ExecuteSnapshot must
	// still emit this run's persisted version ("1.65.2") and omit scrapling's unknown version.
	newerCatalog := "1.66.0"
	store.contenders[0].InstalledVersion = &newerCatalog
	if err := r.ExecuteSnapshot(context.Background(), runID); err != nil {
		t.Fatalf("ExecuteSnapshot: %v", err)
	}
	if len(pub.snaps) != 1 {
		t.Fatalf("published snapshots = %d, want 1", len(pub.snaps))
	}
	snapVer := make(map[string]string)
	for _, cs := range pub.snaps[0].Contenders {
		if cs.InstalledVersion != nil {
			snapVer[cs.ContenderSlug] = *cs.InstalledVersion
		}
	}
	if snapVer["playwright"] != "1.65.2" {
		t.Fatalf("snapshot playwright version = %q, want 1.65.2", snapVer["playwright"])
	}
	if _, hasScrapling := snapVer["scrapling"]; hasScrapling {
		t.Fatalf("snapshot scrapling version = %q, want absent (must not backfill from catalog)", snapVer["scrapling"])
	}
}

func TestRunnerCompletionRetryPreservesSavedPerRunVersion(t *testing.T) {
	var (
		mu             sync.Mutex
		currentVersion = "1.65.1"
		healthHits     atomic.Int32
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			healthHits.Add(1)
			mu.Lock()
			v := currentVersion
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]string{
				"status":       "ok",
				"tool_version": v,
			})
			return
		}
		mem := 110.0
		_ = json.NewEncoder(w).Encode(adapter.ScrapeResponse{
			HTTPStatus:   200,
			FinalURL:     "https://example.org",
			Title:        "Example",
			ContentType:  "text/html",
			BodyBytes:    4096,
			TimingMS:     80,
			PeakMemoryMB: &mem,
			MemoryScope:  "container_cgroup",
		})
	}))
	defer srv.Close()

	store := newMemRunStore()
	store.failMarkCompletedOnce = true
	runID := "66666666-6666-6666-6666-666666666666"
	store.runs[runID] = &db.Run{
		ID:             runID,
		RunType:        "daily",
		Status:         "queued",
		RunnerLocation: "EU (Helsinki)",
		JudgeMode:      "none",
	}
	store.contenders = []db.Contender{
		{Slug: "playwright", DisplayName: "Playwright", Kind: "browser", Enabled: true},
	}
	store.targets = []db.Target{
		{ID: 1, Domain: "a.example.org", URL: "https://a.example.org/", Enabled: true},
	}

	r, err := New(Options{
		Store:           store,
		AdapterClient:   adapter.NewClient(nil),
		AdapterURL:      func(db.Contender) string { return srv.URL },
		LiveEgressProxy: &stubLiveEgressProxy{},
		VerdictEngine:   verdict.NewEngine(nil),
		RunnerMode:      "mock",
	})
	if err != nil {
		t.Fatalf("runner.New: %v", err)
	}

	// Phase 1: attempts + SaveRunRollups succeed (recording 1.65.1), MarkRunCompleted fails transiently.
	if err := r.ExecuteRun(context.Background(), runID); err == nil {
		t.Fatal("expected phase 1 ExecuteRun to fail on transient MarkRunCompleted error")
	}
	if got := healthHits.Load(); got != 1 {
		t.Fatalf("phase 1 /healthz hits = %d, want 1", got)
	}

	// Deploy a newer adapter version BEFORE the retry executes.
	mu.Lock()
	currentVersion = "1.65.2"
	mu.Unlock()

	// Phase 2 retry: skips already-persisted attempts, must NOT re-probe /healthz or overwrite 1.65.1.
	if err := r.ExecuteRun(context.Background(), runID); err != nil {
		t.Fatalf("phase 2 ExecuteRun retry: %v", err)
	}
	if got := healthHits.Load(); got != 1 {
		t.Fatalf("total /healthz hits after zero-attempt completion retry = %d, want strictly 1", got)
	}
	if len(store.rollups[runID]) != 1 || store.rollups[runID][0].InstalledVersion == nil || *store.rollups[runID][0].InstalledVersion != "1.65.1" {
		t.Fatalf("saved rollup version after retry = %+v, want strictly preserved 1.65.1", store.rollups[runID])
	}
}

func TestRunnerPolicySkippedRetryDoesNotStampOldAttemptsWithNewVersion(t *testing.T) {
	var healthHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			healthHits.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"status":       "ok",
				"tool_version": "1.99.0",
			})
			return
		}
		t.Errorf("unexpected adapter scrape call to %s", r.URL.Path)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	store := newMemRunStore()
	runID := "77777777-7777-7777-7777-777777777777"
	t1ID := int64(1)
	t2ID := int64(2)
	store.runs[runID] = &db.Run{
		ID:             runID,
		RunType:        "daily",
		Status:         "queued",
		RunnerLocation: "EU (Helsinki)",
		JudgeMode:      "none",
	}
	store.contenders = []db.Contender{
		{Slug: "playwright", DisplayName: "Playwright", Kind: "browser", Enabled: true},
	}
	store.targets = []db.Target{
		{ID: t1ID, Domain: "done.example.org", URL: "https://done.example.org/", Enabled: true},
		// Target 2 is a restricted/loopback URL rejected by SSRF policy before adapter dispatch.
		{ID: t2ID, Domain: "localhost", URL: "http://127.0.0.1/admin", Enabled: true},
	}
	// Earlier phase already persisted attempt 1 before rollups were saved.
	store.attempts = []db.Attempt{
		{
			ID:            1,
			RunID:         runID,
			ContenderSlug: "playwright",
			TargetID:      &t1ID,
			TargetURL:     "https://done.example.org/",
			Verdict:       "pass",
			TimingMS:      100,
		},
	}

	r, err := New(Options{
		Store:         store,
		AdapterClient: adapter.NewClient(nil),
		AdapterURL:    func(db.Contender) string { return srv.URL },
		Validator: ssrf.NewValidator(ssrf.ValidatorOptions{
			Resolver: testStaticResolver{
				ips: map[string][]net.IPAddr{
					"done.example.org": {{IP: net.ParseIP("93.184.216.34")}},
				},
			},
		}),
		LiveEgressProxy: &stubLiveEgressProxy{},
		VerdictEngine:   verdict.NewEngine(nil),
		RunnerMode:      "mock",
	})
	if err != nil {
		t.Fatalf("runner.New: %v", err)
	}

	if err := r.ExecuteRun(context.Background(), runID); err != nil {
		t.Fatalf("ExecuteRun: %v", err)
	}
	if got := healthHits.Load(); got != 0 {
		t.Fatalf("/healthz hits on zero-dispatch policy-skipped retry = %d, want 0", got)
	}
	if len(store.rollups[runID]) != 1 || store.rollups[runID][0].InstalledVersion != nil {
		t.Fatalf("rollup installed_version = %+v, want nil when retry dispatched zero scrapes", store.rollups[runID])
	}
}

func TestRunnerResumedRunPreservesContenderVersionsRecordedBeforeRestart(t *testing.T) {
	ctx1, cancel1 := context.WithCancel(context.Background())
	defer cancel1()

	fastDone := make(chan struct{})
	slowStarted := make(chan struct{})
	releaseSlow := make(chan struct{})
	var phase atomic.Int32
	phase.Store(1)

	fastSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			_ = json.NewEncoder(w).Encode(map[string]string{
				"status":       "ok",
				"tool_version": "0.73.0",
			})
			return
		}
		_ = json.NewEncoder(w).Encode(adapter.ScrapeResponse{
			HTTPStatus:        200,
			FinalURL:          "https://site.example.org/",
			Title:             "Real Page",
			VisibleTextSample: strings.Repeat("Product details and content. ", 20),
			BodyBytes:         2048,
			TimingMS:          80,
			MemoryScope:       "container_cgroup",
		})
	}))
	defer fastSrv.Close()

	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			_ = json.NewEncoder(w).Encode(map[string]string{
				"status":       "ok",
				"tool_version": "0.5.3",
			})
			return
		}
		if phase.Load() == 1 {
			select {
			case <-slowStarted:
			default:
				close(slowStarted)
			}
			// Wait until phase 1 context is cancelled (simulating process restart
			// after fast contender finished and persisted its version).
			select {
			case <-releaseSlow:
			case <-r.Context().Done():
			}
			w.WriteHeader(http.StatusRequestTimeout)
			return
		}
		_ = json.NewEncoder(w).Encode(adapter.ScrapeResponse{
			HTTPStatus:        200,
			FinalURL:          "https://site.example.org/",
			Title:             "Real Page",
			VisibleTextSample: strings.Repeat("Product details and content. ", 20),
			BodyBytes:         2048,
			TimingMS:          120,
			MemoryScope:       "container_cgroup",
		})
	}))
	defer slowSrv.Close()

	store := newMemRunStore()
	runID := "88888888-8888-8888-8888-888888888888"
	store.runs[runID] = &db.Run{
		ID:             runID,
		RunType:        "daily",
		Status:         "queued",
		RunnerLocation: "EU (Helsinki)",
		JudgeMode:      "none",
	}
	store.contenders = []db.Contender{
		{Slug: "clearcote", DisplayName: "Clearcote", Kind: "browser", Enabled: true},
		{Slug: "scrapling", DisplayName: "Scrapling", Kind: "browser", Enabled: true},
	}
	store.targets = []db.Target{
		{ID: 1, Domain: "site.example.org", URL: "https://site.example.org/", Enabled: true},
	}

	r, err := New(Options{
		Store:         store,
		AdapterClient: adapter.NewClient(nil),
		AdapterURL: func(c db.Contender) string {
			if c.Slug == "clearcote" {
				return fastSrv.URL
			}
			return slowSrv.URL
		},
		LiveEgressProxy: &stubLiveEgressProxy{},
		VerdictEngine:   verdict.NewEngine(nil),
		RunnerMode:      "mock",
	})
	if err != nil {
		t.Fatalf("runner.New: %v", err)
	}

	// Phase 1: fast contender finishes and persists its version, while slow
	// contender is interrupted by a simulated process restart.
	errCh := make(chan error, 1)
	go func() {
		errCh <- r.ExecuteRun(ctx1, runID)
	}()

	<-slowStarted
	// Cancel immediately as soon as clearcote's attempt commits (NOT waiting for
	// any post-loop work) to verify there is zero restart window between attempt
	// commit and durable version persistence.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		store.mu.Lock()
		committed := len(store.attempts) > 0
		store.mu.Unlock()
		if committed {
			close(fastDone)
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	select {
	case <-fastDone:
	default:
		t.Fatal("timed out waiting for fast contender attempt to commit")
	}
	cancel1()
	close(releaseSlow)
	if err := <-errCh; err == nil {
		t.Fatal("expected phase 1 ExecuteRun to return cancellation error")
	}

	// Phase 2: resumed worker executes only the remaining slow contender.
	// Clearcote executes zero attempts in phase 2, yet its rollup must still
	// preserve installed_version="0.73.0".
	phase.Store(2)
	if err := r.ExecuteRun(context.Background(), runID); err != nil {
		t.Fatalf("phase 2 ExecuteRun: %v", err)
	}

	gotVersions := make(map[string]string)
	for _, rollup := range store.rollups[runID] {
		if rollup.InstalledVersion != nil {
			gotVersions[rollup.ContenderSlug] = *rollup.InstalledVersion
		}
	}
	if gotVersions["clearcote"] != "0.73.0" {
		t.Fatalf("clearcote rollup version = %q, want 0.73.0 (all=%+v)", gotVersions["clearcote"], gotVersions)
	}
	if gotVersions["scrapling"] != "0.5.3" {
		t.Fatalf("scrapling rollup version = %q, want 0.5.3 (all=%+v)", gotVersions["scrapling"], gotVersions)
	}
}

func TestRunnerStaleLeaseCannotRecordContenderVersionAndRetryPreservesStartedAt(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			_ = json.NewEncoder(w).Encode(map[string]string{
				"status":       "ok",
				"tool_version": "0.99.9",
			})
			return
		}
		_ = json.NewEncoder(w).Encode(adapter.ScrapeResponse{
			HTTPStatus:        200,
			FinalURL:          "https://site.example.org/",
			Title:             "Real Page",
			VisibleTextSample: strings.Repeat("Product details and content. ", 20),
			BodyBytes:         2048,
			TimingMS:          80,
			MemoryScope:       "container_cgroup",
		})
	}))
	defer srv.Close()

	store := newMemRunStore()
	runID := "99999999-9999-9999-9999-999999999999"
	origStartedAt := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	retryNow := time.Date(2026, 6, 1, 10, 5, 0, 0, time.UTC)
	targetURL := "https://site.example.org/"
	host := "site.example.org"
	store.runs[runID] = &db.Run{
		ID:             runID,
		RunType:        "live",
		Status:         "running",
		TargetURL:      &targetURL,
		NormalizedHost: &host,
		StartedAt:      &origStartedAt,
	}
	store.contenders = []db.Contender{
		{Slug: "playwright", DisplayName: "Playwright", Kind: "browser", Enabled: true, LiveTestEnabled: true},
	}
	// Simulate another worker currently holding the active claim token.
	store.activeClaimJobID = 42
	store.activeClaimToken = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"

	hub := NewEventHub()
	evCh, unsub := hub.Subscribe(runID)
	defer unsub()

	r, err := New(Options{
		Store:           store,
		AdapterClient:   adapter.NewClient(nil),
		AdapterURL:      func(db.Contender) string { return srv.URL },
		LiveEgressProxy: &stubLiveEgressProxy{},
		VerdictEngine:   verdict.NewEngine(nil),
		Events:          hub,
		RunnerMode:      "mock",
		Now:             func() time.Time { return retryNow },
	})
	if err != nil {
		t.Fatalf("runner.New: %v", err)
	}

	// Execute with a stale claim token: must fail with ErrJobLeaseLost without
	// persisting the stale version or committing the attempt, AND the emitted
	// running SSE event must preserve the original run StartedAt.
	staleCtx := WithJobClaim(context.Background(), JobClaim{
		JobID:      42,
		ClaimToken: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
	})
	err = r.ExecuteRun(staleCtx, runID)
	if !errors.Is(err, db.ErrJobLeaseLost) {
		t.Fatalf("ExecuteRun with stale claim err = %v, want ErrJobLeaseLost", err)
	}
	if versions, _ := store.ListRunInstalledVersions(context.Background(), runID); len(versions) != 0 {
		t.Fatalf("stale worker persisted versions = %+v, want empty", versions)
	}
	if len(store.attempts) != 0 {
		t.Fatalf("stale worker committed %d attempts, want 0", len(store.attempts))
	}

	select {
	case ev := <-evCh:
		if ev.Type != EventTypeStatus || ev.Status == nil || ev.Status.StartedAt == nil {
			t.Fatalf("first SSE event = %+v, want status event with StartedAt", ev)
		}
		if !ev.Status.StartedAt.Equal(origStartedAt) {
			t.Fatalf("SSE status started_at = %v, want preserved %v", ev.Status.StartedAt, origStartedAt)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for status SSE event")
	}
}

func TestRunnerAtomicAttemptAndVersionCommitRollsBackBothOnError(t *testing.T) {
	var toolVer atomic.Value
	toolVer.Store("1.0.0")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			_ = json.NewEncoder(w).Encode(map[string]string{
				"status":       "ok",
				"tool_version": toolVer.Load().(string),
			})
			return
		}
		_ = json.NewEncoder(w).Encode(adapter.ScrapeResponse{
			HTTPStatus:        200,
			FinalURL:          "https://site.example.org/",
			Title:             "Real Page",
			VisibleTextSample: strings.Repeat("Product details and content. ", 20),
			BodyBytes:         2048,
			TimingMS:          80,
			MemoryScope:       "container_cgroup",
		})
	}))
	defer srv.Close()

	// Case 1: Version write failure prevents attempt commit (no version-less attempt).
	store1 := newMemRunStore()
	runID1 := "aaaaaaaa-1111-1111-1111-111111111111"
	store1.runs[runID1] = &db.Run{ID: runID1, RunType: "daily", Status: "queued", JudgeMode: "none"}
	store1.contenders = []db.Contender{{Slug: "playwright", DisplayName: "Playwright", Kind: "browser", Enabled: true}}
	store1.targets = []db.Target{{ID: 1, Domain: "site.example.org", URL: "https://site.example.org/", Enabled: true}}
	store1.failVersionWriteErr = errors.New("simulated version write error")

	r1, err := New(Options{
		Store:           store1,
		AdapterClient:   adapter.NewClient(nil),
		AdapterURL:      func(db.Contender) string { return srv.URL },
		LiveEgressProxy: &stubLiveEgressProxy{},
		VerdictEngine:   verdict.NewEngine(nil),
		RunnerMode:      "mock",
	})
	if err != nil {
		t.Fatalf("runner.New: %v", err)
	}
	if err := r1.ExecuteRun(context.Background(), runID1); err == nil {
		t.Fatal("expected ExecuteRun to fail when atomic version write fails")
	}
	if len(store1.attempts) != 0 {
		t.Fatalf("attempts committed despite version write failure = %d, want 0", len(store1.attempts))
	}

	// Case 2: Attempt write failure rolls back version so retry after adapter
	// upgrade records the upgraded version instead of reusing an orphaned one.
	store2 := newMemRunStore()
	runID2 := "bbbbbbbb-2222-2222-2222-222222222222"
	store2.runs[runID2] = &db.Run{ID: runID2, RunType: "daily", Status: "queued", JudgeMode: "none"}
	store2.contenders = []db.Contender{{Slug: "playwright", DisplayName: "Playwright", Kind: "browser", Enabled: true}}
	store2.targets = []db.Target{{ID: 1, Domain: "site.example.org", URL: "https://site.example.org/", Enabled: true}}
	store2.failInsertAfter = 0 // set below using a custom trigger
	store2.failVersionWriteErr = errors.New("simulated attempt tx rollback")

	r2, err := New(Options{
		Store:           store2,
		AdapterClient:   adapter.NewClient(nil),
		AdapterURL:      func(db.Contender) string { return srv.URL },
		LiveEgressProxy: &stubLiveEgressProxy{},
		VerdictEngine:   verdict.NewEngine(nil),
		RunnerMode:      "mock",
	})
	if err != nil {
		t.Fatalf("runner.New: %v", err)
	}
	if err := r2.ExecuteRun(context.Background(), runID2); err == nil {
		t.Fatal("expected first attempt tx to fail")
	}
	if versions, _ := store2.ListRunInstalledVersions(context.Background(), runID2); len(versions) != 0 {
		t.Fatalf("rolled-back attempt left orphaned versions = %+v, want empty", versions)
	}

	// Now adapter upgrades to 2.0.0 and retry succeeds -> rollup must record 2.0.0.
	toolVer.Store("2.0.0")
	store2.failVersionWriteErr = nil
	if err := r2.ExecuteRun(context.Background(), runID2); err != nil {
		t.Fatalf("retry ExecuteRun: %v", err)
	}
	if len(store2.rollups[runID2]) != 1 || store2.rollups[runID2][0].InstalledVersion == nil || *store2.rollups[runID2][0].InstalledVersion != "2.0.0" {
		t.Fatalf("rollup version after upgrade retry = %+v, want 2.0.0", store2.rollups[runID2])
	}
}

// makeSolidWhiteVP8LWebP builds a valid lossless VP8L WebP image (40x40 pure white)
// that both passes blobstore.IsValidWebP and decodes cleanly via golang.org/x/image/webp.
func makeSolidWhiteVP8LWebP() []byte {
	var (
		buf  []byte
		cur  uint64
		bits uint
	)
	writeBits := func(val uint64, n uint) {
		cur |= (val & ((uint64(1) << n) - 1)) << bits
		bits += n
		for bits >= 8 {
			buf = append(buf, byte(cur&0xff))
			cur >>= 8
			bits -= 8
		}
	}
	writeSingleSym := func(sym uint8) {
		writeBits(1, 1) // is_simple = 1
		writeBits(0, 1) // 1 symbol
		writeBits(1, 1) // 8-bit symbol
		writeBits(uint64(sym), 8)
	}
	writeBits(0x2f, 8)  // VP8L signature
	writeBits(39, 14)   // width - 1 = 39 (40px)
	writeBits(39, 14)   // height - 1 = 39 (40px)
	writeBits(0, 1)     // alpha_is_used = 0
	writeBits(0, 3)     // version = 0
	writeBits(0, 1)     // no transforms
	writeBits(0, 1)     // no color cache
	writeBits(0, 1)     // no meta Huffman codes
	writeSingleSym(255) // Green = 255
	writeSingleSym(255) // Red = 255
	writeSingleSym(255) // Blue = 255
	writeSingleSym(255) // Alpha = 255
	writeSingleSym(0)   // Distance = 0
	if bits > 0 {
		buf = append(buf, byte(cur&0xff))
	}
	pad := len(buf) & 1
	chunkLen := 8 + len(buf) + pad
	out := make([]byte, 12+chunkLen)
	copy(out[0:4], "RIFF")
	binary.LittleEndian.PutUint32(out[4:8], uint32(4+chunkLen))
	copy(out[8:12], "WEBP")
	copy(out[12:16], "VP8L")
	binary.LittleEndian.PutUint32(out[16:20], uint32(len(buf)))
	copy(out[20:20+len(buf)], buf)
	return out
}

func TestRunnerEvaluatesScreenshotSanityAndPersistsEvidenceQuality(t *testing.T) {
	blankWebPB64 := base64.StdEncoding.EncodeToString(makeSolidWhiteVP8LWebP())
	richText := strings.Repeat("Product listing specifications, customer ratings, and stock availability details. ", 5)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
			return
		}
		var req adapter.ScrapeRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		resp := adapter.ScrapeResponse{
			HTTPStatus:        200,
			FinalURL:          req.URL,
			Title:             "Storefront Page",
			ContentType:       "text/html",
			BodyBytes:         32000,
			VisibleTextSample: richText,
			TimingMS:          220,
			MemoryScope:       "container_cgroup",
		}
		if req.CaptureScreenshot {
			resp.ScreenshotWebPB64 = blankWebPB64
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	blobStore, err := blobstore.NewLocalNVMeStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalNVMeStore: %v", err)
	}
	defer blobStore.Close()

	store := newMemRunStore()
	runID := "99999999-9999-4999-8999-999999999999"
	targetURL := "https://shop.example.com/item"
	normHost := "shop.example.com"
	store.runs[runID] = &db.Run{
		ID:             runID,
		RunType:        "live",
		Status:         "queued",
		RunnerLocation: "EU (London)",
		JudgeMode:      "none",
		TargetURL:      &targetURL,
		NormalizedHost: &normHost,
		RosterSlugs:    []string{"curl-cffi", "playwright"},
	}
	store.contenders = []db.Contender{
		{Slug: "curl-cffi", DisplayName: "curl_cffi", Kind: "http", SupportsScreenshots: false, Enabled: true, LiveTestEnabled: true},
		{Slug: "playwright", DisplayName: "Playwright", Kind: "browser", SupportsScreenshots: true, Enabled: true, LiveTestEnabled: true},
	}

	hub := NewEventHub()
	evCh, unsub := hub.Subscribe(runID)
	defer unsub()

	r, err := New(Options{
		Store:         store,
		AdapterClient: adapter.NewClient(nil),
		AdapterURL:    func(db.Contender) string { return srv.URL },
		VerdictEngine: verdict.NewEngine(nil),
		Blobs:         blobStore,
		Events:        hub,
		RunnerMode:    "mock",
	})
	if err != nil {
		t.Fatalf("runner.New: %v", err)
	}

	if err := r.ExecuteRun(context.Background(), runID); err != nil {
		t.Fatalf("ExecuteRun: %v", err)
	}

	bySlug := make(map[string]db.Attempt)
	for _, a := range store.attempts {
		bySlug[a.ContenderSlug] = a
	}

	if a := bySlug["curl-cffi"]; a.Verdict != "pass" || a.EvidenceQuality != string(verdict.EvidenceNoScreenshot) {
		t.Errorf("curl-cffi attempt = (verdict=%q, eq=%q), want (pass, no_screenshot)", a.Verdict, a.EvidenceQuality)
	}
	if a := bySlug["playwright"]; a.Verdict != "blocked" || a.VerdictReason != "screenshot_blank_ambiguous" || a.EvidenceQuality != string(verdict.EvidenceDegradedBlank) || a.ScreenshotID == nil {
		t.Errorf("playwright attempt = (verdict=%q, reason=%q, eq=%q, shot=%v), want (blocked, screenshot_blank_ambiguous, degraded_blank, non-nil)",
			a.Verdict, a.VerdictReason, a.EvidenceQuality, a.ScreenshotID)
	}

	// Verify SSE events also carry evidence_quality and supports_screenshots.
	seenEQ := make(map[string]string)
	seenSS := make(map[string]*bool)
	for {
		select {
		case ev := <-evCh:
			if ev.Type == EventTypeAttempt && ev.Attempt != nil {
				seenEQ[ev.Attempt.ContenderSlug] = ev.Attempt.EvidenceQuality
				seenSS[ev.Attempt.ContenderSlug] = ev.Attempt.SupportsScreenshots
			}
			if ev.Type == EventTypeDone {
				goto done
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for SSE done event")
		}
	}
done:
	if seenEQ["curl-cffi"] != string(verdict.EvidenceNoScreenshot) {
		t.Errorf("SSE curl-cffi evidence_quality = %q, want no_screenshot", seenEQ["curl-cffi"])
	}
	if seenEQ["playwright"] != string(verdict.EvidenceDegradedBlank) {
		t.Errorf("SSE playwright evidence_quality = %q, want degraded_blank", seenEQ["playwright"])
	}
	if seenSS["curl-cffi"] == nil || *seenSS["curl-cffi"] {
		t.Errorf("SSE curl-cffi supports_screenshots = %v, want false", seenSS["curl-cffi"])
	}
	if seenSS["playwright"] == nil || !*seenSS["playwright"] {
		t.Errorf("SSE playwright supports_screenshots = %v, want true", seenSS["playwright"])
	}
}

func TestRunnerRetriesTransientProxyErrorsOnly(t *testing.T) {
	var proxyCalls atomic.Int32
	var blockedCalls atomic.Int32
	var seenProxiesMu sync.Mutex
	var seenProxies []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"ok","tool_version":"1.0.0"}`))
			return
		}
		var req adapter.ScrapeRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(req.URL, "flaky-proxy.example.org") {
			n := proxyCalls.Add(1)
			seenProxiesMu.Lock()
			seenProxies = append(seenProxies, req.ProxyURL)
			seenProxiesMu.Unlock()
			if n < 3 {
				_ = json.NewEncoder(w).Encode(adapter.ScrapeResponse{
					ErrorKind:    "proxy_error",
					ErrorMessage: "tunnel connect failed",
					TimingMS:     120,
				})
				return
			}
			_ = json.NewEncoder(w).Encode(adapter.ScrapeResponse{
				HTTPStatus:        200,
				FinalURL:          req.URL,
				Title:             "Recovered Page",
				ContentType:       "text/html",
				BodyBytes:         12000,
				VisibleTextSample: strings.Repeat("Recovered product listing content text. ", 12),
				VisibleTextChars:  480,
				TimingMS:          250,
			})
			return
		}
		blockedCalls.Add(1)
		_ = json.NewEncoder(w).Encode(adapter.ScrapeResponse{
			HTTPStatus:        403,
			FinalURL:          req.URL,
			Title:             "Access Denied",
			ContentType:       "text/html",
			BodyBytes:         1500,
			VisibleTextSample: "Access Denied Reference #18.abc.1700000000.def",
			TimingMS:          180,
		})
	}))
	defer srv.Close()

	store := newMemRunStore()
	runID := "run-proxy-retry"
	store.runs[runID] = &db.Run{
		ID:             runID,
		RunType:        "daily",
		Status:         "queued",
		RunnerLocation: "UK (London)",
		JudgeMode:      "none",
	}
	store.contenders = []db.Contender{
		{Slug: "playwright", DisplayName: "Playwright", Kind: "browser", Enabled: true},
	}
	store.targets = []db.Target{
		{ID: 1, Domain: "flaky-proxy.example.org", URL: "https://flaky-proxy.example.org/p", Enabled: true},
		{ID: 2, Domain: "blocked.example.org", URL: "https://blocked.example.org/p", Enabled: true},
	}

	proxyProvider, err := proxy.NewSessionBuilder("http://user-session-{session}:pass@proxy.example.net:20000")
	if err != nil {
		t.Fatalf("NewSessionBuilder: %v", err)
	}
	r, err := New(Options{
		Store:           store,
		AdapterClient:   adapter.NewClient(nil),
		AdapterURL:      func(db.Contender) string { return srv.URL },
		ProxySessions:   proxyProvider,
		VerdictEngine:   verdict.NewEngine(nil),
		RunnerMode:      "mock",
		MaxProxyRetries: 2,
		ProxyRetryDelay: time.Millisecond,
	})
	if err != nil {
		t.Fatalf("runner.New: %v", err)
	}

	if err := r.ExecuteRun(context.Background(), runID); err != nil {
		t.Fatalf("ExecuteRun: %v", err)
	}
	if got := proxyCalls.Load(); got != 3 {
		t.Fatalf("flaky proxy calls = %d, want 3 (1 initial + 2 retries)", got)
	}
	if got := blockedCalls.Load(); got != 1 {
		t.Fatalf("blocked target calls = %d, want 1 (blocked must NEVER retry)", got)
	}
	seenProxiesMu.Lock()
	uniqueSessions := make(map[string]bool, len(seenProxies))
	for _, p := range seenProxies {
		uniqueSessions[p] = true
	}
	seenProxiesMu.Unlock()
	if len(uniqueSessions) != 3 {
		t.Fatalf("unique proxy sessions on retry = %d, want 3 distinct sessions", len(uniqueSessions))
	}

	byTarget := make(map[int64]db.Attempt)
	for _, a := range store.attempts {
		if a.TargetID != nil {
			byTarget[*a.TargetID] = a
		}
	}
	if byTarget[1].Verdict != "pass" {
		t.Fatalf("flaky proxy target final verdict = %q, want pass", byTarget[1].Verdict)
	}
	if byTarget[2].Verdict != "blocked" {
		t.Fatalf("blocked target final verdict = %q, want blocked", byTarget[2].Verdict)
	}

	// Permanent proxy authentication (407 / proxy_auth) and invalid configuration errors must never retry.
	for _, tc := range []struct {
		name string
		resp adapter.ScrapeResponse
		want bool
	}{
		{name: "transient tunnel connect failure", resp: adapter.ScrapeResponse{ErrorKind: "proxy_error", ErrorMessage: "tunnel connect failed: 502 Bad Gateway"}, want: true},
		{name: "transient geoip proxy discovery timeout", resp: adapter.ScrapeResponse{ErrorKind: "proxy_error", ErrorMessage: "TimeoutError: GeoipError: geoip: could not resolve the proxy's region"}, want: true},
		{name: "transient geotimezone egress discovery timeout", resp: adapter.ScrapeResponse{ErrorKind: "proxy_error", ErrorMessage: "TimeoutError: GeoTimezoneError: could not discover the egress IP through the proxy"}, want: true},
		{name: "transient geoip resolution timeout", resp: adapter.ScrapeResponse{ErrorKind: "proxy_error", ErrorMessage: "TimeoutError: RuntimeError: GeoIP resolution timed out after 20.0s"}, want: true},
		{name: "transient geoip resolution egress discovery failure", resp: adapter.ScrapeResponse{ErrorKind: "proxy_error", ErrorMessage: "RuntimeError: GeoIP resolution failed: could not discover the egress IP"}, want: true},
		{name: "permanent HTTPStatus 403 during geoip resolution does not retry", resp: adapter.ScrapeResponse{HTTPStatus: 403, ErrorKind: "proxy_error", ErrorMessage: "RuntimeError: GeoIP resolution failed"}, want: false},
		{name: "permanent message HTTPStatus 403 during geoip resolution does not retry", resp: adapter.ScrapeResponse{ErrorKind: "proxy_error", ErrorMessage: "GeoIP resolution failed, HTTPStatus: 403"}, want: false},
		{name: "permanent parenthesized 403 during geoip resolution does not retry", resp: adapter.ScrapeResponse{ErrorKind: "proxy_error", ErrorMessage: "RuntimeError: GeoIP resolution failed (403)"}, want: false},
		{name: "permanent parenthesized 403 colon during geoip resolution does not retry", resp: adapter.ScrapeResponse{ErrorKind: "proxy_error", ErrorMessage: "GeoIP resolution (403): could not discover the egress IP"}, want: false},
		{name: "permanent 407 during geoip resolution does not retry", resp: adapter.ScrapeResponse{ErrorKind: "proxy_error", ErrorMessage: "407 Proxy Authentication Required during GeoIP resolution"}, want: false},
		{name: "url mentioning geoip resolution does not retry", resp: adapter.ScrapeResponse{ErrorKind: "proxy_error", ErrorMessage: "Error: custom policy refusal at https://docs.example.com/geoip%20resolution"}, want: false},
		{name: "quoted url with literal spaces mentioning geoip resolution does not retry", resp: adapter.ScrapeResponse{ErrorKind: "proxy_error", ErrorMessage: `DNS resolution failed for "https://docs.example.com/?q=why geoip resolution failed"`}, want: false},
		{name: "quoted url followed by period mentioning geoip resolution does not retry", resp: adapter.ScrapeResponse{ErrorKind: "proxy_error", ErrorMessage: `DNS resolution failed for "https://docs.example.com/?q=why geoip resolution failed".`}, want: false},
		{name: "quoted url with embedded quotes mentioning geoip resolution does not retry", resp: adapter.ScrapeResponse{ErrorKind: "proxy_error", ErrorMessage: `DNS resolution failed for "https://docs.example.com/?q=why "geoip resolution failed""`}, want: false},
		{name: "unclosed url quote followed by separate quoted tunnel error still retries", resp: adapter.ScrapeResponse{ErrorKind: "proxy_error", ErrorMessage: `Error: "https://example.com/ failed: "ERR_TUNNEL_CONNECTION_FAILED"`}, want: true},
		{name: "transient timeout at httpstatus host on port 403 still retries", resp: adapter.ScrapeResponse{ErrorKind: "proxy_error", ErrorMessage: "Proxy connection timeout at httpstatus:403"}, want: true},
		{name: "CONNECT tunnel policy denial 403", resp: adapter.ScrapeResponse{ErrorKind: "proxy_error", ErrorMessage: "ConnectionError: Failed to perform, curl: (7) CONNECT tunnel failed, response 403"}, want: false},
		{name: "CONNECT tunnel policy denial response colon 403", resp: adapter.ScrapeResponse{ErrorKind: "proxy_error", ErrorMessage: "CONNECT tunnel failed, response: 403"}, want: false},
		{name: "CONNECT tunnel policy denial response:403 no space", resp: adapter.ScrapeResponse{ErrorKind: "proxy_error", ErrorMessage: "CONNECT tunnel failed, response:403"}, want: false},
		{name: "CONNECT tunnel policy denial trailing period 403.", resp: adapter.ScrapeResponse{ErrorKind: "proxy_error", ErrorMessage: "CONNECT tunnel failed, response 403."}, want: false},
		{name: "CONNECT tunnel policy denial response 403 colon Forbidden", resp: adapter.ScrapeResponse{ErrorKind: "proxy_error", ErrorMessage: "CONNECT tunnel failed, response 403: Forbidden"}, want: false},
		{name: "CONNECT tunnel policy denial compact response 403:Forbidden", resp: adapter.ScrapeResponse{ErrorKind: "proxy_error", ErrorMessage: "CONNECT tunnel failed, response 403:Forbidden"}, want: false},
		{name: "CONNECT tunnel policy denial response:403: Access Denied", resp: adapter.ScrapeResponse{ErrorKind: "proxy_error", ErrorMessage: "CONNECT tunnel failed, response:403: Access Denied"}, want: false},
		{name: "CONNECT tunnel policy denial response:403: Policy Denied", resp: adapter.ScrapeResponse{ErrorKind: "proxy_error", ErrorMessage: "response:403: Policy Denied"}, want: false},
		{name: "CONNECT tunnel policy denial response:403: Connection refused by policy", resp: adapter.ScrapeResponse{ErrorKind: "proxy_error", ErrorMessage: "CONNECT tunnel failed, response:403: Connection refused by policy"}, want: false},
		{name: "CONNECT tunnel policy denial HTTP/2.0 403", resp: adapter.ScrapeResponse{ErrorKind: "proxy_error", ErrorMessage: "CONNECT tunnel failed: received HTTP/2.0 403"}, want: false},
		{name: "http.client tunnel connection failed 403", resp: adapter.ScrapeResponse{ErrorKind: "proxy_error", ErrorMessage: "Tunnel connection failed: 403"}, want: false},
		{name: "transient 502 with 403 inside port number", resp: adapter.ScrapeResponse{ErrorKind: "proxy_error", ErrorMessage: "proxyconnect tcp 10.0.0.1:14032: 502 Bad Gateway"}, want: true},
		{name: "transient DNS error with 403proxy inside hostname", resp: adapter.ScrapeResponse{ErrorKind: "proxy_error", ErrorMessage: "proxyconnect tcp: dial tcp: lookup p403proxy.example on 127.0.0.11:53: server misbehaving"}, want: true},
		{name: "transient connection refused with 403 IPv6 segment", resp: adapter.ScrapeResponse{ErrorKind: "proxy_error", ErrorMessage: "proxyconnect tcp: dial tcp [2001:db8:403::1]:8080: connect: connection refused"}, want: true},
		{name: "transient connection refused with host named status on port 403", resp: adapter.ScrapeResponse{ErrorKind: "proxy_error", ErrorMessage: "proxyconnect tcp: dial tcp status:403: connect: connection refused"}, want: true},
		{name: "transient timeout with proxy hostname ending in status:403", resp: adapter.ScrapeResponse{ErrorKind: "proxy_error", ErrorMessage: "proxy connection timeout at proxy-status:403"}, want: true},
		{name: "call-log URL containing tunnel error code", resp: adapter.ScrapeResponse{ErrorKind: "proxy_error", ErrorMessage: "Error: custom policy refusal\nCall log:\n  - navigating to \"https://docs.example.com/ERR_TUNNEL_CONNECTION_FAILED\""}, want: false},
		{name: "apostrophe URL containing proxy error code", resp: adapter.ScrapeResponse{ErrorKind: "proxy_error", ErrorMessage: "Error: custom policy refusal at https://docs.example.com/guide's/ERR_TUNNEL_CONNECTION_FAILED"}, want: false},
		{name: "quoted path URL containing proxy error code", resp: adapter.ScrapeResponse{ErrorKind: "proxy_error", ErrorMessage: `Error: custom policy refusal at https://docs.example.com/"ERR_TUNNEL_CONNECTION_FAILED"`}, want: false},
		{name: "quoted label colon URL containing proxy error code", resp: adapter.ScrapeResponse{ErrorKind: "proxy_error", ErrorMessage: `Error: custom policy refusal at https://docs.example.com/"label":ERR_TUNNEL_CONNECTION_FAILED`}, want: false},
		{name: "escaped quote colon inside quoted URL does not trigger retry", resp: adapter.ScrapeResponse{ErrorKind: "proxy_error", ErrorMessage: `Error: custom policy refusal for "https://docs.example.com/?ref=\"label\":ERR_TUNNEL_CONNECTION_FAILED"`}, want: false},
		{name: "quoted URL followed by compact colon diagnostic still retries", resp: adapter.ScrapeResponse{ErrorKind: "proxy_error", ErrorMessage: `ProxyError: "https://example.com/":net::ERR_TUNNEL_CONNECTION_FAILED`}, want: true},
		{name: "URL-only proxy error message does not default to retry", resp: adapter.ScrapeResponse{ErrorKind: "proxy_error", ErrorMessage: "https://docs.example.com/reference"}, want: false},
		{name: "unicode URL path containing proxy error code", resp: adapter.ScrapeResponse{ErrorKind: "proxy_error", ErrorMessage: "Error: custom policy refusal at https://docs.example.com/à/ERR_TUNNEL_CONNECTION_FAILED"}, want: false},
		{name: "em space separating URL from real proxy error code", resp: adapter.ScrapeResponse{ErrorKind: "proxy_error", ErrorMessage: "https://docs.example.com/\u2003ERR_TUNNEL_CONNECTION_FAILED"}, want: true},
		{name: "HTTP 407 auth failure", resp: adapter.ScrapeResponse{HTTPStatus: 407, ErrorKind: "proxy_error", ErrorMessage: "407 Proxy Authentication Required"}, want: false},
		{name: "proxy_auth error kind", resp: adapter.ScrapeResponse{ErrorKind: "proxy_auth", ErrorMessage: "proxy credentials rejected"}, want: false},
		{name: "invalid proxy_url config", resp: adapter.ScrapeResponse{ErrorKind: "proxy_error", ErrorMessage: "unsupported proxy_url scheme: ftp"}, want: false},
		{name: "obscura proxy_url path config", resp: adapter.ScrapeResponse{ErrorKind: "proxy_error", ErrorMessage: "proxy_url must not contain a path, query, or fragment"}, want: false},
		{name: "config error mentioning tunnel keyword", resp: adapter.ScrapeResponse{ErrorKind: "proxy_error", ErrorMessage: "proxy configuration failed: invalid tunnel configuration"}, want: false},
		{name: "unknown non-transient proxy message", resp: adapter.ScrapeResponse{ErrorKind: "proxy_error", ErrorMessage: "invalid configuration flag"}, want: false},
		{name: "firecrawl fail-closed config", resp: adapter.ScrapeResponse{ErrorKind: "proxy_error", ErrorMessage: "self-hosted firecrawl cannot guarantee per-request proxy_url routing"}, want: false},
	} {
		if got := isRetryableProxyError(&tc.resp); got != tc.want {
			t.Errorf("isRetryableProxyError(%s) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestRunnerNormalizesAndRetriesChromeProxyErrorPage(t *testing.T) {
	t.Run("normalizes chrome-error:// ERR_TUNNEL and ERR_PROXY error pages", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			status int
			text   string
			code   string
		}{
			{
				name:   "ERR_TUNNEL_CONNECTION_FAILED",
				status: 0,
				text:   "This site can\u2019t be reached The webpage at https://dest.example.net/listing might be temporarily down. ERR_TUNNEL_CONNECTION_FAILED",
				code:   "ERR_TUNNEL_CONNECTION_FAILED",
			},
			{
				name:   "ERR_PROXY_CONNECTION_FAILED with stale HTTP 200",
				status: 200,
				text:   "No internet There is something wrong with the proxy server, or the address is incorrect. ERR_PROXY_CONNECTION_FAILED",
				code:   "ERR_PROXY_CONNECTION_FAILED",
			},
			{
				name:   "ERR_TUNNEL_CONNECTION_FAILED after 1200-char reflected URL path",
				status: 0,
				text:   "This site can't be reached. The webpage at https://dest.example.net/" + strings.Repeat("a", 1200) + " might be temporarily down. ERR_TUNNEL_CONNECTION_FAILED",
				code:   "ERR_TUNNEL_CONNECTION_FAILED",
			},
		} {
			chromeErr := adapter.ScrapeResponse{
				HTTPStatus:            tc.status,
				FinalURL:              "chrome-error://chromewebdata/",
				Title:                 "dest.example.net",
				ContentType:           "text/html",
				BodyBytes:             252190,
				VisibleTextSample:     tc.text,
				VisibleTextChars:      len(tc.text),
				VisibleTextIsRendered: true,
			}
			normalizeChromeProxyErrorResponse(&chromeErr)
			if chromeErr.ErrorKind != "proxy_error" || !strings.Contains(chromeErr.ErrorMessage, tc.code) {
				t.Fatalf("%s: got (%q, %q), want proxy_error with %s", tc.name, chromeErr.ErrorKind, chromeErr.ErrorMessage, tc.code)
			}
			if chromeErr.HTTPStatus != 0 || chromeErr.BodyBytes != 0 || chromeErr.VisibleTextSample != "" {
				t.Fatalf("%s: stale payload not cleared: status=%d bytes=%d text=%q", tc.name, chromeErr.HTTPStatus, chromeErr.BodyBytes, chromeErr.VisibleTextSample)
			}
			if !isRetryableProxyError(&chromeErr) {
				t.Fatalf("%s: normalized chrome proxy error must be retryable", tc.name)
			}
		}
	})

	t.Run("non-proxy chrome-error:// page reflecting proxy code inside failed destination URL is NOT rewritten", func(t *testing.T) {
		for _, sample := range []string{
			"This site can't be reached. The webpage at https://docs.example.com/ERR_TUNNEL_CONNECTION_FAILED might be temporarily down. ERR_ADDRESS_UNREACHABLE",
			`This site can't be reached. The webpage at https://docs.example.com/"ERR_TUNNEL_CONNECTION_FAILED" might be temporarily down. ERR_ADDRESS_UNREACHABLE`,
		} {
			resp := adapter.ScrapeResponse{
				HTTPStatus:            0,
				FinalURL:              "chrome-error://chromewebdata/",
				Title:                 "docs.example.com",
				ContentType:           "text/html",
				BodyBytes:             1800,
				VisibleTextSample:     sample,
				VisibleTextChars:      len(sample),
				VisibleTextIsRendered: true,
			}
			normalizeChromeProxyErrorResponse(&resp)
			if resp.ErrorKind != "" {
				t.Fatalf("non-proxy chrome-error:// with reflected URL was rewritten as %q (%q)", resp.ErrorKind, resp.ErrorMessage)
			}
		}
	})

	t.Run("short HTTPS troubleshooting article quoting chrome error copy is NOT erased even when HTTP status is 0", func(t *testing.T) {
		for _, status := range []int{0, 200} {
			shortArticle := adapter.ScrapeResponse{
				HTTPStatus:            status,
				FinalURL:              "https://docs.example.org/troubleshooting/chrome-errors",
				Title:                 "Fixing Chrome Proxy Errors",
				ContentType:           "text/html",
				BodyBytes:             4200,
				VisibleTextSample:     "This site can't be reached The webpage at https://example.com might be temporarily down. ERR_TUNNEL_CONNECTION_FAILED means your proxy closed CONNECT.",
				VisibleTextChars:      150,
				VisibleTextIsRendered: true,
			}
			normalizeChromeProxyErrorResponse(&shortArticle)
			if shortArticle.ErrorKind != "" || shortArticle.HTTPStatus != status || shortArticle.BodyBytes != 4200 {
				t.Fatalf("status=%d short article was erroneously erased: error_kind=%q status=%d bytes=%d", status, shortArticle.ErrorKind, shortArticle.HTTPStatus, shortArticle.BodyBytes)
			}
		}
	})

	t.Run("HTTP 407 and server 403 error pages are never rewritten as chrome proxy errors", func(t *testing.T) {
		for _, code := range []int{403, 407} {
			resp := adapter.ScrapeResponse{
				HTTPStatus:        code,
				FinalURL:          "https://dest.example.net/",
				Title:             "dest.example.net",
				VisibleTextSample: "This site can't be reached The webpage at https://dest.example.net/ might be temporarily down. ERR_TUNNEL_CONNECTION_FAILED",
				VisibleTextChars:  130,
			}
			normalizeChromeProxyErrorResponse(&resp)
			if resp.ErrorKind != "" || resp.HTTPStatus != code {
				t.Fatalf("HTTP %d should not be normalized, got error_kind=%q status=%d", code, resp.ErrorKind, resp.HTTPStatus)
			}
		}
	})
}
