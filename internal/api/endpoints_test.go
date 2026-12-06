package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/proxierhq/open-scraping-benchmark/internal/blobstore"
	"github.com/proxierhq/open-scraping-benchmark/internal/db"
	"github.com/proxierhq/open-scraping-benchmark/internal/metrics"
	"github.com/proxierhq/open-scraping-benchmark/internal/runner"
	"github.com/proxierhq/open-scraping-benchmark/internal/ssrf"
)

type stubTurnstile struct {
	allow bool
	err   error
}

func (s stubTurnstile) Verify(_ context.Context, token, _ string) (bool, error) {
	if s.err != nil {
		return false, s.err
	}
	return s.allow && strings.TrimSpace(token) != "", nil
}

type staticResolver struct {
	ips map[string][]net.IPAddr
}

func (r staticResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	if addrs, ok := r.ips[strings.ToLower(host)]; ok {
		return addrs, nil
	}
	return nil, errors.New("host not found")
}

type fakeBenchStore struct {
	mu               sync.Mutex
	leaderboard      *db.DailyLeaderboard
	history          []db.DailyHistoryRun
	domainMatrix     map[string]*db.DomainMatrixResult
	runs             map[string]*db.Run
	publicAttempts   map[string][]db.PublicAttempt
	activeLiveCount  int
	recentLiveByHost map[string]*db.Run
	contenders       map[string]db.Contender
	targets          map[int64]db.Target
	nextTargetID     int64
	blocklist        map[string]db.BlocklistDomain
	flags            map[int64]db.AdminFlagItem
	nextFlagID       int64
	createdJobs      int
}

func newFakeBenchStore() *fakeBenchStore {
	return &fakeBenchStore{
		domainMatrix:     make(map[string]*db.DomainMatrixResult),
		runs:             make(map[string]*db.Run),
		publicAttempts:   make(map[string][]db.PublicAttempt),
		recentLiveByHost: make(map[string]*db.Run),
		contenders:       make(map[string]db.Contender),
		targets:          make(map[int64]db.Target),
		blocklist:        make(map[string]db.BlocklistDomain),
		flags:            make(map[int64]db.AdminFlagItem),
	}
}

func (f *fakeBenchStore) LatestDailyLeaderboard(_ context.Context, _, _ string) (*db.DailyLeaderboard, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.leaderboard, nil
}

func (f *fakeBenchStore) DailyHistory(_ context.Context, _ int, _, _ string) ([]db.DailyHistoryRun, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.history, nil
}

func (f *fakeBenchStore) DomainMatrix(_ context.Context, domain string) (*db.DomainMatrixResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	res, ok := f.domainMatrix[strings.ToLower(domain)]
	if !ok {
		return nil, db.ErrNotFound
	}
	return res, nil
}

func (f *fakeBenchStore) FindRecentLiveRun(_ context.Context, normalizedHost string, since time.Time) (*db.Run, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.recentLiveByHost[strings.ToLower(normalizedHost)]
	if !ok || r.CreatedAt.Before(since) {
		return nil, nil
	}
	cp := *r
	return &cp, nil
}

func (f *fakeBenchStore) CountActiveLiveRuns(_ context.Context) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.activeLiveCount, nil
}

func (f *fakeBenchStore) CreateRunAndEnqueueJob(_ context.Context, run db.Run, _ any) (*db.Run, *db.Job, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if run.ID == "" {
		id, _ := db.NewUUID()
		run.ID = id
	}
	run.CreatedAt = time.Now().UTC()
	cp := run
	f.runs[run.ID] = &cp
	f.createdJobs++
	job := &db.Job{ID: int64(f.createdJobs), JobType: run.RunType, RunID: run.ID, Status: "queued"}
	return &cp, job, nil
}

func (f *fakeBenchStore) GetRun(_ context.Context, runID string) (*db.Run, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.runs[runID]
	if !ok {
		return nil, db.ErrNotFound
	}
	cp := *r
	return &cp, nil
}

func (f *fakeBenchStore) ListRuns(_ context.Context, runType string, _ int) ([]db.Run, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]db.Run, 0, len(f.runs))
	for _, r := range f.runs {
		if runType != "" && r.RunType != runType {
			continue
		}
		out = append(out, *r)
	}
	return out, nil
}

func (f *fakeBenchStore) ListPublicAttemptsByRun(_ context.Context, runID string) ([]db.PublicAttempt, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	atts := f.publicAttempts[runID]
	cp := make([]db.PublicAttempt, len(atts))
	copy(cp, atts)
	return cp, nil
}

func (f *fakeBenchStore) CreateFlagAndPinScreenshot(_ context.Context, attemptID int64, reason string, note *string) (*db.FlaggedVerdict, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if attemptID == 9999 {
		return nil, db.ErrNotFound
	}
	f.nextFlagID++
	vis := "ADMIN_ONLY_VISIBLE_TEXT_EVIDENCE"
	verdictReason := "tier1_waf_signature"
	flag := db.FlaggedVerdict{
		ID:        f.nextFlagID,
		AttemptID: attemptID,
		Reason:    reason,
		Note:      note,
		Status:    "open",
		CreatedAt: time.Now().UTC(),
	}
	f.flags[flag.ID] = db.AdminFlagItem{
		FlaggedVerdict:    flag,
		RunID:             "11111111-1111-1111-1111-111111111111",
		RunType:           "daily",
		ContenderSlug:     "playwright",
		TargetURL:         "https://example.com",
		Verdict:           "blocked",
		VerdictSource:     "tier1",
		VerdictReason:     &verdictReason,
		VisibleTextSample: &vis,
		ScreenshotPinned:  true,
	}
	return &flag, nil
}

func (f *fakeBenchStore) ListFlagsForAdmin(_ context.Context, status string, _ int) ([]db.AdminFlagItem, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]db.AdminFlagItem, 0, len(f.flags))
	for _, item := range f.flags {
		if status != "" && item.Status != status {
			continue
		}
		out = append(out, item)
	}
	return out, nil
}

func (f *fakeBenchStore) ResolveFlag(_ context.Context, flagID int64, input db.ResolveFlagInput) (*db.FlaggedVerdict, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	item, ok := f.flags[flagID]
	if !ok {
		return nil, db.ErrNotFound
	}
	if input.Status != "resolved" && input.Status != "dismissed" {
		return nil, db.ErrInvalidInput
	}
	now := time.Now().UTC()
	item.Status = input.Status
	item.OverrideVerdict = input.OverrideVerdict
	if input.ResolvedBy != "" {
		rb := input.ResolvedBy
		item.ResolvedBy = &rb
	}
	item.ResolvedAt = &now
	if input.OverrideVerdict != nil {
		item.Verdict = *input.OverrideVerdict
		item.VerdictSource = "admin_override"
	}
	item.ScreenshotPinned = false
	f.flags[flagID] = item
	cp := item.FlaggedVerdict
	return &cp, nil
}

func (f *fakeBenchStore) ListContenders(_ context.Context, _ bool) ([]db.Contender, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]db.Contender, 0, len(f.contenders))
	for _, c := range f.contenders {
		out = append(out, c)
	}
	return out, nil
}

func (f *fakeBenchStore) UpdateContender(_ context.Context, slug string, patch db.ContenderPatch) (*db.Contender, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.contenders[slug]
	if !ok {
		return nil, db.ErrNotFound
	}
	if patch.Enabled != nil {
		c.Enabled = *patch.Enabled
	}
	if patch.DisplayName != nil {
		c.DisplayName = *patch.DisplayName
	}
	f.contenders[slug] = c
	return &c, nil
}

func (f *fakeBenchStore) ListTargets(_ context.Context, _ bool) ([]db.Target, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]db.Target, 0, len(f.targets))
	for _, t := range f.targets {
		out = append(out, t)
	}
	return out, nil
}

func (f *fakeBenchStore) CreateTarget(_ context.Context, t db.Target) (*db.Target, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, existing := range f.targets {
		if existing.Domain == t.Domain {
			return nil, db.ErrConflict
		}
	}
	f.nextTargetID++
	t.ID = f.nextTargetID
	f.targets[t.ID] = t
	return &t, nil
}

func (f *fakeBenchStore) BulkUpsertTargets(_ context.Context, targets []db.Target) ([]db.Target, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]db.Target, 0, len(targets))
	for _, t := range targets {
		f.nextTargetID++
		t.ID = f.nextTargetID
		f.targets[t.ID] = t
		out = append(out, t)
	}
	return out, nil
}

func (f *fakeBenchStore) UpdateTarget(_ context.Context, id int64, patch db.TargetPatch) (*db.Target, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	t, ok := f.targets[id]
	if !ok {
		return nil, db.ErrNotFound
	}
	if patch.Enabled != nil {
		t.Enabled = *patch.Enabled
	}
	if patch.Category != nil {
		t.Category = *patch.Category
	}
	f.targets[id] = t
	return &t, nil
}

func (f *fakeBenchStore) DeleteTarget(_ context.Context, id int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.targets[id]; !ok {
		return db.ErrNotFound
	}
	delete(f.targets, id)
	return nil
}

func (f *fakeBenchStore) ListBlocklist(_ context.Context) ([]db.BlocklistDomain, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]db.BlocklistDomain, 0, len(f.blocklist))
	for _, b := range f.blocklist {
		out = append(out, b)
	}
	return out, nil
}

func (f *fakeBenchStore) AddBlocklistDomain(_ context.Context, domain, reason string) (*db.BlocklistDomain, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	d := strings.ToLower(strings.TrimSpace(domain))
	if d == "" || strings.TrimSpace(reason) == "" {
		return nil, db.ErrInvalidInput
	}
	item := db.BlocklistDomain{Domain: d, Reason: reason, CreatedAt: time.Now().UTC()}
	f.blocklist[d] = item
	return &item, nil
}

func (f *fakeBenchStore) DeleteBlocklistDomain(_ context.Context, domain string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	d := strings.ToLower(strings.TrimSpace(domain))
	if _, ok := f.blocklist[d]; !ok {
		return db.ErrNotFound
	}
	delete(f.blocklist, d)
	return nil
}

func TestCloudflareTurnstileVerifier(t *testing.T) {
	t.Run("verifies valid token and never leaks secret on upstream errors", func(t *testing.T) {
		var gotSecret, gotResponse, gotRemoteIP string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if err := r.ParseForm(); err != nil {
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
			gotSecret = r.FormValue("secret")
			gotResponse = r.FormValue("response")
			gotRemoteIP = r.FormValue("remoteip")
			_ = json.NewEncoder(w).Encode(map[string]any{"success": gotResponse == "good-token"})
		}))
		defer srv.Close()

		v, err := NewCloudflareTurnstileVerifier("ts-secret-key-999", srv.URL, nil)
		if err != nil {
			t.Fatalf("NewCloudflareTurnstileVerifier: %v", err)
		}

		ok, err := v.Verify(context.Background(), "good-token", "203.0.113.10")
		if err != nil || !ok {
			t.Fatalf("Verify(good) = (%v, %v), want (true, nil)", ok, err)
		}
		if gotSecret != "ts-secret-key-999" || gotRemoteIP != "203.0.113.10" {
			t.Errorf("unexpected form values secret=%q ip=%q", gotSecret, gotRemoteIP)
		}

		ok, err = v.Verify(context.Background(), "bad-token", "203.0.113.10")
		if err != nil || ok {
			t.Fatalf("Verify(bad) = (%v, %v), want (false, nil)", ok, err)
		}

		// Empty token fails closed without HTTP call.
		ok, err = v.Verify(context.Background(), "", "203.0.113.10")
		if err != nil || ok {
			t.Fatalf("Verify(empty) = (%v, %v), want (false, nil)", ok, err)
		}
	})

	t.Run("rejects redirects and scrubs secrets", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://127.0.0.1/other", http.StatusFound)
		}))
		defer srv.Close()

		v, err := NewCloudflareTurnstileVerifier("top-secret-turnstile", srv.URL, nil)
		if err != nil {
			t.Fatalf("NewCloudflareTurnstileVerifier: %v", err)
		}
		ok, err := v.Verify(context.Background(), "tok", "203.0.113.10")
		if err == nil || ok {
			t.Fatalf("expected error on redirect, got (%v, %v)", ok, err)
		}
		if strings.Contains(err.Error(), "top-secret-turnstile") {
			t.Fatalf("turnstile error leaked secret: %q", err.Error())
		}
	})
}

func TestLiveTestSafetyPipeline(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	store := newFakeBenchStore()
	cachedURL := "https://cached.example.com"
	cachedHost := "cached.example.com"
	store.recentLiveByHost[cachedHost] = &db.Run{
		ID:             "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
		RunType:        "live",
		Status:         "completed",
		TargetURL:      &cachedURL,
		NormalizedHost: &cachedHost,
		CreatedAt:      now.Add(-2 * time.Hour),
	}

	validator := ssrf.NewValidator(ssrf.ValidatorOptions{
		Blocklist: ssrf.NewStaticBlocklist("opted-out.example.com"),
		Resolver: staticResolver{
			ips: map[string][]net.IPAddr{
				"public.example.com":     {{IP: net.ParseIP("93.184.216.34")}},
				"cached.example.com":     {{IP: net.ParseIP("93.184.216.34")}},
				"internal.example.com":   {{IP: net.ParseIP("127.0.0.1")}},
				"opted-out.example.com":  {{IP: net.ParseIP("93.184.216.34")}},
			},
		},
	})

	limiter := NewIPRateLimiter(2, time.Hour, 100, func() time.Time { return now })

	handler := NewHandler(ServerOptions{
		InternalAPISecret:      "admin-secret",
		RunnerLocation:         "EU (Helsinki)",
		JudgeMode:              "none",
		BenchStore:             store,
		Validator:              validator,
		Turnstile:              stubTurnstile{allow: true},
		RateLimiter:            limiter,
		LiveTestHostCacheHours: 24,
		LiveTestMaxConcurrent:  2,
		Now:                    func() time.Time { return now },
	})

	postLive := func(ip, targetURL, token string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{
			"url":             targetURL,
			"turnstile_token": token,
		})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/live-tests", bytes.NewReader(body))
		req.RemoteAddr = ip + ":12345"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// 1. Missing/invalid Turnstile token -> 403.
	if rec := postLive("203.0.113.1", "public.example.com", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("missing turnstile status = %d, want 403 (body=%s)", rec.Code, rec.Body.String())
	}

	// 2. SSRF & policy rejections: .gov, blocklisted domain, private IP.
	if rec := postLive("203.0.113.2", "https://agency.gov", "ok"); rec.Code != http.StatusForbidden {
		t.Fatalf(".gov status = %d, want 403", rec.Code)
	}
	if rec := postLive("203.0.113.3", "https://sub.opted-out.example.com", "ok"); rec.Code != http.StatusForbidden {
		t.Fatalf("blocklisted status = %d, want 403", rec.Code)
	}
	if rec := postLive("203.0.113.4", "https://internal.example.com", "ok"); rec.Code != http.StatusForbidden {
		t.Fatalf("private IP status = %d, want 403", rec.Code)
	}

	// 3. 24h normalized-host cache hit -> 200 OK with cached: true, no new job created.
	beforeJobs := store.createdJobs
	rec := postLive("203.0.113.5", "CACHED.EXAMPLE.COM", "ok")
	if rec.Code != http.StatusOK {
		t.Fatalf("cache hit status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	var cachedResp liveTestCreatedResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &cachedResp); err != nil {
		t.Fatalf("decode cache hit: %v", err)
	}
	if !cachedResp.Cached || cachedResp.RunID != "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa" {
		t.Fatalf("unexpected cache hit response: %+v", cachedResp)
	}
	if store.createdJobs != beforeJobs {
		t.Fatalf("cache hit unexpectedly enqueued a job")
	}

	// 4. Global concurrency cap -> 429 Too Many Requests.
	store.activeLiveCount = 2
	if rec := postLive("203.0.113.6", "public.example.com", "ok"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("concurrency cap status = %d, want 429", rec.Code)
	}
	store.activeLiveCount = 0

	// 5. Happy path -> 202 Accepted; third call from same IP within window -> 429 rate limit.
	rec1 := postLive("203.0.113.7", "https://public.example.com/page#frag", "ok")
	if rec1.Code != http.StatusAccepted {
		t.Fatalf("happy path #1 status = %d, want 202 (body=%s)", rec1.Code, rec1.Body.String())
	}
	var created liveTestCreatedResponse
	if err := json.Unmarshal(rec1.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created: %v", err)
	}
	if created.Cached || created.NormalizedHost != "public.example.com" || !strings.HasSuffix(created.EventsURL, "/events") {
		t.Fatalf("unexpected 202 payload: %+v", created)
	}

	rec2 := postLive("203.0.113.7", "https://public.example.com/other", "ok")
	if rec2.Code != http.StatusAccepted {
		t.Fatalf("happy path #2 status = %d, want 202", rec2.Code)
	}
	rec3 := postLive("203.0.113.7", "https://public.example.com/third", "ok")
	if rec3.Code != http.StatusTooManyRequests {
		t.Fatalf("rate limit status = %d, want 429", rec3.Code)
	}
	if rec3.Header().Get("Retry-After") == "" {
		t.Errorf("expected Retry-After header on 429 rate limit response")
	}
}

func TestLiveTestSSEStreamAndZeroLeakage(t *testing.T) {
	store := newFakeBenchStore()
	hub := runner.NewEventHub()

	runID := "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
	targetURL := "https://public.example.com"
	host := "public.example.com"
	store.runs[runID] = &db.Run{
		ID:             runID,
		RunType:        "live",
		Status:         "running",
		RunnerLocation: "EU (Helsinki)",
		JudgeMode:      "none",
		TargetURL:      &targetURL,
		NormalizedHost: &host,
	}
	store.publicAttempts[runID] = []db.PublicAttempt{
		{
			ID:            1,
			RunID:         runID,
			ContenderSlug: "curl-cffi",
			TargetURL:     targetURL,
			Verdict:       "pass",
			VerdictSource: "tier1",
			VerdictReason: "tier1_ok",
			TimingMS:      150,
			MemoryScope:   "container_cgroup",
		},
	}

	handler := NewHandler(ServerOptions{
		BenchStore:           store,
		Events:               hub,
		SSEHeartbeatInterval: 50 * time.Millisecond,
	})

	// Use a real httptest.Server (bound strictly to 127.0.0.1) to test real SSE streaming + flush.
	srv := httptest.NewServer(handler)
	defer srv.Close()

	go func() {
		time.Sleep(80 * time.Millisecond)
		hub.Publish(runID, runner.Event{
			Type:  runner.EventTypeAttempt,
			RunID: runID,
			Attempt: &db.PublicAttempt{
				ID:            2,
				RunID:         runID,
				ContenderSlug: "playwright",
				TargetURL:     targetURL,
				Verdict:       "pass",
				VerdictSource: "tier1",
				VerdictReason: "tier1_ok",
				TimingMS:      640,
				MemoryScope:   "container_cgroup",
			},
		})
		completedAt := time.Now().UTC()
		hub.Publish(runID, runner.Event{
			Type:  runner.EventTypeDone,
			RunID: runID,
			Done: &runner.DonePayload{
				RunID:       runID,
				Status:      "completed",
				CompletedAt: &completedAt,
			},
		})
	}()

	resp, err := http.Get(srv.URL + "/api/v1/live-tests/" + runID + "/events")
	if err != nil {
		t.Fatalf("GET SSE events: %v", err)
	}
	defer resp.Body.Close()

	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("Content-Type = %q, want text/event-stream", ct)
	}

	var allText strings.Builder
	scanner := bufio.NewScanner(resp.Body)
	attemptEvents := 0
	doneEvents := 0
	for scanner.Scan() {
		line := scanner.Text()
		allText.WriteString(line)
		allText.WriteByte('\n')
		if line == "event: attempt" {
			attemptEvents++
		}
		if line == "event: done" {
			doneEvents++
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("read SSE stream: %v", err)
	}
	if attemptEvents != 2 || doneEvents != 1 {
		t.Fatalf("SSE counts: attempts=%d done=%d, want 2 and 1\nstream:\n%s", attemptEvents, doneEvents, allText.String())
	}
	if strings.Contains(allText.String(), "visible_text_sample") || strings.Contains(allText.String(), "<html") {
		t.Fatalf("SSE stream leaked forbidden field/HTML:\n%s", allText.String())
	}
}

func TestFlagsAndAdminInternalAPI(t *testing.T) {
	store := newFakeBenchStore()
	store.contenders["playwright"] = db.Contender{Slug: "playwright", DisplayName: "Playwright", Kind: "browser", Enabled: true}
	now := time.Now().UTC()
	store.history = []db.DailyHistoryRun{
		{
			RunID:       "11111111-1111-1111-1111-111111111111",
			Date:        "2026-06-01",
			CompletedAt: now,
			Contenders:  []metrics.ContenderRollup{{ContenderSlug: "playwright", SuccessRate: 95}},
		},
	}
	store.domainMatrix["example.com"] = &db.DomainMatrixResult{
		Domain: "example.com",
		RunID:  "11111111-1111-1111-1111-111111111111",
		Attempts: []db.PublicAttempt{
			{ID: 10, ContenderSlug: "playwright", Verdict: "pass", TimingMS: 300, MemoryScope: "container_cgroup"},
		},
	}

	blobs, err := blobstore.NewLocalNVMeStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalNVMeStore: %v", err)
	}
	defer blobs.Close()
	payload := []byte("VP8 \x04\x00\x00\x00\x00\x00\x00\x00")
	webp := make([]byte, 12+len(payload))
	copy(webp[0:4], "RIFF")
	binary.LittleEndian.PutUint32(webp[4:8], uint32(4+len(payload)))
	copy(webp[8:12], "WEBP")
	copy(webp[12:], payload)
	blobID, err := blobs.PutWebP(context.Background(), webp)
	if err != nil {
		t.Fatalf("PutWebP: %v", err)
	}

	const adminSecret = "test-internal-admin-secret"
	handler := NewHandler(ServerOptions{
		InternalAPISecret: adminSecret,
		RunnerLocation:    "EU (Helsinki)",
		JudgeMode:         "none",
		BenchStore:        store,
		Blobs:             blobs,
		Turnstile:         stubTurnstile{allow: true},
	})

	// Public screenshot serves image/webp with X-Robots-Tag: noindex.
	ssReq := httptest.NewRequest(http.MethodGet, "/api/v1/screenshots/"+blobID+".webp", nil)
	ssRec := httptest.NewRecorder()
	handler.ServeHTTP(ssRec, ssReq)
	if ssRec.Code != http.StatusOK || ssRec.Header().Get("X-Robots-Tag") != "noindex" {
		t.Fatalf("screenshot response code=%d X-Robots-Tag=%q", ssRec.Code, ssRec.Header().Get("X-Robots-Tag"))
	}

	// Public history & domain matrix work cleanly.
	histRec := httptest.NewRecorder()
	handler.ServeHTTP(histRec, httptest.NewRequest(http.MethodGet, "/api/v1/history?days=30", nil))
	if histRec.Code != http.StatusOK {
		t.Fatalf("history status = %d, want 200", histRec.Code)
	}
	domRec := httptest.NewRecorder()
	handler.ServeHTTP(domRec, httptest.NewRequest(http.MethodGet, "/api/v1/domains/example.com", nil))
	if domRec.Code != http.StatusOK || strings.Contains(domRec.Body.String(), "visible_text_sample") {
		t.Fatalf("domain matrix status=%d body=%s", domRec.Code, domRec.Body.String())
	}

	// Public flag creation validates reason, note length, and Turnstile.
	longNote := strings.Repeat("a", 1001)
	badNoteBody, _ := json.Marshal(map[string]any{
		"attempt_id":      10,
		"reason":          "false_positive",
		"note":            longNote,
		"turnstile_token": "ok",
	})
	badNoteRec := httptest.NewRecorder()
	handler.ServeHTTP(badNoteRec, httptest.NewRequest(http.MethodPost, "/api/v1/flags", bytes.NewReader(badNoteBody)))
	if badNoteRec.Code != http.StatusBadRequest {
		t.Fatalf("long note flag status = %d, want 400", badNoteRec.Code)
	}

	goodFlagBody, _ := json.Marshal(map[string]any{
		"attempt_id":      10,
		"reason":          "false_negative",
		"note":            "Page actually loaded cleanly.",
		"turnstile_token": "ok",
	})
	goodFlagRec := httptest.NewRecorder()
	handler.ServeHTTP(goodFlagRec, httptest.NewRequest(http.MethodPost, "/api/v1/flags", bytes.NewReader(goodFlagBody)))
	if goodFlagRec.Code != http.StatusCreated {
		t.Fatalf("create flag status = %d, want 201 (body=%s)", goodFlagRec.Code, goodFlagRec.Body.String())
	}

	// Verify ALL admin routes reject missing token with 401.
	adminProbes := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/internal/v1/contenders"},
		{http.MethodGet, "/internal/v1/targets"},
		{http.MethodGet, "/internal/v1/blocklist"},
		{http.MethodGet, "/internal/v1/runs"},
		{http.MethodPost, "/internal/v1/runs/daily"},
		{http.MethodGet, "/internal/v1/flags"},
	}
	for _, probe := range adminProbes {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(probe.method, probe.path, nil))
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s %s without token = %d, want 401", probe.method, probe.path, rec.Code)
		}
	}

	doAdmin := func(method, path string, body any) *httptest.ResponseRecorder {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, rdr)
		req.Header.Set(InternalTokenHeader, adminSecret)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// Admin GET /internal/v1/flags MUST include visible_text_sample for audit!
	flagsRec := doAdmin(http.MethodGet, "/internal/v1/flags?status=open", nil)
	if flagsRec.Code != http.StatusOK {
		t.Fatalf("admin list flags status = %d, want 200", flagsRec.Code)
	}
	if !strings.Contains(flagsRec.Body.String(), "ADMIN_ONLY_VISIBLE_TEXT_EVIDENCE") {
		t.Fatalf("admin flags missing visible_text_sample evidence: %s", flagsRec.Body.String())
	}

	// Admin PATCH /internal/v1/flags/1 resolves and overrides verdict.
	override := "pass"
	resolveRec := doAdmin(http.MethodPatch, "/internal/v1/flags/1", map[string]any{
		"status":           "resolved",
		"override_verdict": override,
		"resolved_by":      "admin@proxier.com",
	})
	if resolveRec.Code != http.StatusOK {
		t.Fatalf("admin resolve flag status = %d, want 200 (body=%s)", resolveRec.Code, resolveRec.Body.String())
	}

	// Admin manual daily run trigger -> 202 Accepted.
	dailyRec := doAdmin(http.MethodPost, "/internal/v1/runs/daily", nil)
	if dailyRec.Code != http.StatusAccepted {
		t.Fatalf("admin trigger daily run status = %d, want 202 (body=%s)", dailyRec.Code, dailyRec.Body.String())
	}

	// Admin target create + delete + blocklist add + delete.
	tgtRec := doAdmin(http.MethodPost, "/internal/v1/targets", map[string]any{
		"domain":   "shop.example.com",
		"url":      "https://shop.example.com",
		"category": "ecommerce",
		"anti_bot": "cloudflare",
	})
	if tgtRec.Code != http.StatusCreated {
		t.Fatalf("admin create target status = %d, want 201 (body=%s)", tgtRec.Code, tgtRec.Body.String())
	}
	if delRec := doAdmin(http.MethodDelete, "/internal/v1/targets/1", nil); delRec.Code != http.StatusNoContent {
		t.Fatalf("admin delete target status = %d, want 204", delRec.Code)
	}
	blRec := doAdmin(http.MethodPost, "/internal/v1/blocklist", map[string]string{
		"domain": "optout.example.com",
		"reason": "owner opt-out request",
	})
	if blRec.Code != http.StatusCreated {
		t.Fatalf("admin add blocklist status = %d, want 201", blRec.Code)
	}
	if delBL := doAdmin(http.MethodDelete, "/internal/v1/blocklist/optout.example.com", nil); delBL.Code != http.StatusNoContent {
		t.Fatalf("admin delete blocklist status = %d, want 204", delBL.Code)
	}
}

func TestIPRateLimiterBoundedEviction(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	limiter := NewIPRateLimiter(2, time.Hour, 3, func() time.Time { return now })

	for _, ip := range []string{"198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4", "198.51.100.5"} {
		now = now.Add(time.Minute)
		if allowed, _ := limiter.Allow(ip); !allowed {
			t.Fatalf("expected first request for %s to be allowed", ip)
		}
		if limiter.Len() > 3 {
			t.Fatalf("limiter map size = %d, exceeded maxEntries=3", limiter.Len())
		}
	}
}
