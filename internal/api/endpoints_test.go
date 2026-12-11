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
	"net/netip"
	"slices"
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
	mu                 sync.Mutex
	leaderboard        *db.DailyLeaderboard
	history            []db.DailyHistoryRun
	publicDomains      *db.PublicDomainsCatalog
	publicDomainsErr   error
	dailyMatrix        *db.DailyMatrix
	dailyMatrixErr     error
	dailyMatrixFn      func(category, antiBot string) (*db.DailyMatrix, error)
	lastMatrixCategory string
	lastMatrixAntiBot  string
	domainMatrix       map[string]*db.DomainMatrixResult
	runs               map[string]*db.Run
	publicAttempts     map[string][]db.PublicAttempt
	activeLiveCount    int
	recentLiveByHost   map[string]*db.Run
	contenders         map[string]db.Contender
	targets            map[int64]db.Target
	nextTargetID       int64
	blocklist          map[string]db.BlocklistDomain
	flags              map[int64]db.AdminFlagItem
	nextFlagID         int64
	evidenceMismatches []db.AdminEvidenceMismatchItem
	createdJobs        int
	onAfterFirstList   func()
	listCalls          int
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

func (f *fakeBenchStore) ListPublicDomains(_ context.Context) (*db.PublicDomainsCatalog, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.publicDomainsErr != nil {
		return nil, f.publicDomainsErr
	}
	if f.publicDomains != nil {
		return f.publicDomains, nil
	}
	domains := make([]db.PublicDomain, 0, len(f.targets))
	catSet := make(map[string]struct{})
	vendorSet := make(map[string]struct{})
	for _, t := range f.targets {
		if !t.Enabled {
			continue
		}
		domains = append(domains, db.PublicDomain{
			Domain:   t.Domain,
			URL:      t.URL,
			Category: t.Category,
			AntiBot:  t.AntiBot,
		})
		if cat := strings.TrimSpace(t.Category); cat != "" {
			catSet[cat] = struct{}{}
		}
		if vendor := strings.TrimSpace(t.AntiBot); vendor != "" {
			vendorSet[vendor] = struct{}{}
		}
	}
	slices.SortFunc(domains, func(a, b db.PublicDomain) int {
		return strings.Compare(a.Domain, b.Domain)
	})
	categories := make([]string, 0, len(catSet))
	for cat := range catSet {
		categories = append(categories, cat)
	}
	slices.Sort(categories)
	vendors := make([]string, 0, len(vendorSet))
	for vendor := range vendorSet {
		vendors = append(vendors, vendor)
	}
	slices.Sort(vendors)
	return &db.PublicDomainsCatalog{
		Domains:        domains,
		Categories:     categories,
		AntiBotVendors: vendors,
	}, nil
}

func (f *fakeBenchStore) LatestDailyMatrix(_ context.Context, category, antiBot string) (*db.DailyMatrix, error) {
	f.mu.Lock()
	f.lastMatrixCategory = category
	f.lastMatrixAntiBot = antiBot
	err := f.dailyMatrixErr
	fn := f.dailyMatrixFn
	mat := f.dailyMatrix
	f.mu.Unlock()

	if err != nil {
		return nil, err
	}
	if fn != nil {
		return fn(category, antiBot)
	}
	return mat, nil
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

func (f *fakeBenchStore) AdmitLiveTest(_ context.Context, params db.AdmitLiveTestParams) (*db.AdmitLiveTestResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.contenders) > 0 {
		roster := make([]string, 0, len(f.contenders))
		for _, c := range f.contenders {
			if c.Enabled && c.LiveTestEnabled {
				roster = append(roster, c.Slug)
			}
		}
		if len(roster) == 0 {
			return nil, db.ErrLiveTestUnavailable
		}
	}
	host := strings.ToLower(strings.TrimSpace(params.NormalizedHost))
	if r, ok := f.recentLiveByHost[host]; ok && !r.CreatedAt.Before(params.CacheSince) {
		cp := *r
		return &db.AdmitLiveTestResult{Run: &cp, Cached: true}, nil
	}
	if f.activeLiveCount >= params.MaxConcurrent {
		return nil, db.ErrLiveTestCapacityExceeded
	}
	run := params.Run
	run.RunType = "live"
	run.Status = "queued"
	if run.ID == "" {
		id, _ := db.NewUUID()
		run.ID = id
	}
	run.CreatedAt = time.Now().UTC()
	cp := run
	f.runs[run.ID] = &cp
	f.createdJobs++
	job := &db.Job{ID: int64(f.createdJobs), JobType: "live", RunID: run.ID, Status: "queued"}
	return &db.AdmitLiveTestResult{Run: &cp, Job: job, Cached: false}, nil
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
	atts := f.publicAttempts[runID]
	cp := make([]db.PublicAttempt, len(atts))
	copy(cp, atts)
	f.listCalls++
	callNum := f.listCalls
	hook := f.onAfterFirstList
	f.mu.Unlock()

	if callNum == 1 && hook != nil {
		hook()
	}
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
	judgeModel := "jev-1.14.0"
	confidence := 0.91
	peakMem := 184.25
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
		VerdictSource:     "tier2_jev",
		VerdictReason:     &verdictReason,
		VisibleTextSample: &vis,
		JudgeModel:        &judgeModel,
		Confidence:        &confidence,
		TimingMS:          412,
		PeakMemoryMB:      &peakMem,
		MemoryScope:       "container_cgroup",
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

func (f *fakeBenchStore) ResolveFlag(_ context.Context, flagID int64, input db.ResolveFlagInput) (*db.AdminFlagItem, error) {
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
	if input.SetReviewerNote || input.ReviewerNote != nil {
		if input.ReviewerNote != nil {
			trimmed := strings.TrimSpace(*input.ReviewerNote)
			if trimmed != "" {
				item.ReviewerNote = &trimmed
			} else {
				item.ReviewerNote = nil
			}
		} else {
			item.ReviewerNote = nil
		}
	}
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
	cp := item
	return &cp, nil
}

func (f *fakeBenchStore) ListEvidenceMismatchesForAdmin(_ context.Context, runID string, limit int) ([]db.AdminEvidenceMismatchItem, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if runID != "" && !db.IsValidUUID(runID) {
		return nil, db.ErrInvalidInput
	}
	if limit <= 0 {
		limit = 100
	}
	out := make([]db.AdminEvidenceMismatchItem, 0, len(f.evidenceMismatches))
	for _, item := range f.evidenceMismatches {
		if runID != "" && item.RunID != runID {
			continue
		}
		out = append(out, item)
		if len(out) >= limit {
			break
		}
	}
	return out, nil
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
	if patch.LiveTestEnabled != nil {
		c.LiveTestEnabled = *patch.LiveTestEnabled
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
				"public.example.com":    {{IP: net.ParseIP("93.184.216.34")}},
				"cached.example.com":    {{IP: net.ParseIP("93.184.216.34")}},
				"internal.example.com":  {{IP: net.ParseIP("127.0.0.1")}},
				"opted-out.example.com": {{IP: net.ParseIP("93.184.216.34")}},
			},
		},
	})

	limiter := NewIPRateLimiter(2, time.Hour, 100, func() time.Time { return now })

	// 0. Fail closed with 503 when LiveTestEgressProtected is false (default).
	unprotectedHandler := NewHandler(ServerOptions{
		BenchStore: store,
		Validator:  validator,
		Turnstile:  stubTurnstile{allow: true},
	})
	unprotBody, _ := json.Marshal(map[string]string{"url": "public.example.com", "turnstile_token": "ok"})
	unprotRec := httptest.NewRecorder()
	unprotectedHandler.ServeHTTP(unprotRec, httptest.NewRequest(http.MethodPost, "/api/v1/live-tests", bytes.NewReader(unprotBody)))
	if unprotRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("unprotected live test status = %d, want 503 (body=%s)", unprotRec.Code, unprotRec.Body.String())
	}

	handler := NewHandler(ServerOptions{
		InternalAPISecret:       "admin-secret",
		RunnerLocation:          "EU (Helsinki)",
		JudgeMode:               "none",
		BenchStore:              store,
		Validator:               validator,
		Turnstile:               stubTurnstile{allow: true},
		RateLimiter:             limiter,
		LiveTestHostCacheHours:  24,
		LiveTestMaxConcurrent:   2,
		LiveTestEgressProtected: true,
		Now:                     func() time.Time { return now },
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

func TestLiveTestEventsStreamEmitsRunningStatus(t *testing.T) {
	store := newFakeBenchStore()
	hub := runner.NewEventHub()

	runID := "77777777-8888-9999-aaaa-bbbbbbbbbbbb"
	host := "example.org"
	targetURL := "https://example.org"
	store.runs[runID] = &db.Run{
		ID:             runID,
		RunType:        "live",
		Status:         "queued",
		TargetURL:      &targetURL,
		NormalizedHost: &host,
	}

	handler := NewHandler(ServerOptions{
		BenchStore:           store,
		Events:               hub,
		SSEHeartbeatInterval: 50 * time.Millisecond,
	})
	srv := httptest.NewServer(handler)
	defer srv.Close()

	go func() {
		time.Sleep(40 * time.Millisecond)
		startedAt := time.Now().UTC()
		hub.Publish(runID, runner.Event{
			Type:  runner.EventTypeStatus,
			RunID: runID,
			Status: &runner.StatusPayload{
				RunID:     runID,
				Status:    "running",
				StartedAt: &startedAt,
			},
		})
		time.Sleep(20 * time.Millisecond)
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

	var body strings.Builder
	scanner := bufio.NewScanner(resp.Body)
	for scanner.Scan() {
		body.WriteString(scanner.Text())
		body.WriteByte('\n')
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("read SSE stream: %v", err)
	}
	text := body.String()
	if !strings.Contains(text, "event: status\n") || !strings.Contains(text, `"status":"running"`) {
		t.Fatalf("expected running status event in SSE stream, got:\n%s", text)
	}
	if !strings.Contains(text, "event: done\n") {
		t.Fatalf("expected done event in SSE stream, got:\n%s", text)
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
	// Public POST /api/v1/flags must NEVER expose internal admin fields.
	for _, forbidden := range []string{"reviewer_note", "visible_text_sample", "override_verdict", "resolved_by"} {
		if strings.Contains(goodFlagRec.Body.String(), forbidden) {
			t.Fatalf("public POST /api/v1/flags leaked internal field %q: %s", forbidden, goodFlagRec.Body.String())
		}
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

	// Admin GET /internal/v1/flags MUST include full internal attempt evidence (including visible_text_sample,
	// judge_model, confidence, timing_ms, peak_memory_mb, memory_scope, reviewer_note).
	flagsRec := doAdmin(http.MethodGet, "/internal/v1/flags?status=open", nil)
	if flagsRec.Code != http.StatusOK {
		t.Fatalf("admin list flags status = %d, want 200", flagsRec.Code)
	}
	flagsBody := flagsRec.Body.String()
	for _, want := range []string{
		"ADMIN_ONLY_VISIBLE_TEXT_EVIDENCE",
		`"judge_model":"jev-1.14.0"`,
		`"confidence":0.91`,
		`"timing_ms":412`,
		`"peak_memory_mb":184.25`,
		`"memory_scope":"container_cgroup"`,
		`"reviewer_note":null`,
	} {
		if !strings.Contains(flagsBody, want) {
			t.Fatalf("admin flags missing %s: %s", want, flagsBody)
		}
	}

	// Admin PATCH /internal/v1/flags/1 rejects reviewer_note > 1000 runes with 400.
	overlongReviewerNote := strings.Repeat("é", 1001)
	badResolveRec := doAdmin(http.MethodPatch, "/internal/v1/flags/1", map[string]any{
		"status":        "resolved",
		"reviewer_note": overlongReviewerNote,
		"resolved_by":   "admin@proxier.com",
	})
	if badResolveRec.Code != http.StatusBadRequest {
		t.Fatalf("overlong reviewer_note status = %d, want 400 (body=%s)", badResolveRec.Code, badResolveRec.Body.String())
	}

	// Admin PATCH /internal/v1/flags/1 resolves, overrides verdict, trims reviewer_note,
	// and returns the full AdminFlagItem evidence projection.
	override := "pass"
	resolveRec := doAdmin(http.MethodPatch, "/internal/v1/flags/1", map[string]any{
		"status":           "resolved",
		"override_verdict": override,
		"reviewer_note":    "  Verified real article rendered cleanly in screenshot.  ",
		"resolved_by":      "admin@proxier.com",
	})
	if resolveRec.Code != http.StatusOK {
		t.Fatalf("admin resolve flag status = %d, want 200 (body=%s)", resolveRec.Code, resolveRec.Body.String())
	}
	var resolvedFlag db.AdminFlagItem
	if err := json.Unmarshal(resolveRec.Body.Bytes(), &resolvedFlag); err != nil {
		t.Fatalf("decode resolved flag: %v", err)
	}
	if resolvedFlag.ReviewerNote == nil || *resolvedFlag.ReviewerNote != "Verified real article rendered cleanly in screenshot." {
		t.Fatalf("PATCH reviewer_note = %v, want trimmed note", resolvedFlag.ReviewerNote)
	}
	if resolvedFlag.JudgeModel == nil || *resolvedFlag.JudgeModel != "jev-1.14.0" {
		t.Fatalf("PATCH judge_model = %v, want jev-1.14.0", resolvedFlag.JudgeModel)
	}
	if resolvedFlag.Confidence == nil || *resolvedFlag.Confidence != 0.91 {
		t.Fatalf("PATCH confidence = %v, want 0.91", resolvedFlag.Confidence)
	}
	if resolvedFlag.TimingMS != 412 {
		t.Fatalf("PATCH timing_ms = %d, want 412", resolvedFlag.TimingMS)
	}
	if resolvedFlag.PeakMemoryMB == nil || *resolvedFlag.PeakMemoryMB != 184.25 {
		t.Fatalf("PATCH peak_memory_mb = %v, want 184.25", resolvedFlag.PeakMemoryMB)
	}
	if resolvedFlag.MemoryScope != "container_cgroup" {
		t.Fatalf("PATCH memory_scope = %q, want container_cgroup", resolvedFlag.MemoryScope)
	}
	if resolvedFlag.VisibleTextSample == nil || *resolvedFlag.VisibleTextSample != "ADMIN_ONLY_VISIBLE_TEXT_EVIDENCE" {
		t.Fatalf("PATCH visible_text_sample = %v, want ADMIN_ONLY_VISIBLE_TEXT_EVIDENCE", resolvedFlag.VisibleTextSample)
	}
	if resolvedFlag.Verdict != "pass" || resolvedFlag.VerdictSource != "admin_override" {
		t.Fatalf("PATCH verdict/source = (%q, %q), want (pass, admin_override)", resolvedFlag.Verdict, resolvedFlag.VerdictSource)
	}

	// Second PATCH omitting reviewer_note MUST preserve the existing reviewer_note.
	omitNoteRec := doAdmin(http.MethodPatch, "/internal/v1/flags/1", map[string]any{
		"status":      "resolved",
		"resolved_by": "admin@proxier.com",
	})
	if omitNoteRec.Code != http.StatusOK {
		t.Fatalf("PATCH omitting reviewer_note status = %d, want 200 (body=%s)", omitNoteRec.Code, omitNoteRec.Body.String())
	}
	var preservedFlag db.AdminFlagItem
	if err := json.Unmarshal(omitNoteRec.Body.Bytes(), &preservedFlag); err != nil {
		t.Fatalf("decode preserved flag: %v", err)
	}
	if preservedFlag.ReviewerNote == nil || *preservedFlag.ReviewerNote != "Verified real article rendered cleanly in screenshot." {
		t.Fatalf("PATCH omitting reviewer_note cleared/changed note: got %v", preservedFlag.ReviewerNote)
	}

	// Subsequent GET /internal/v1/flags?status=resolved returns persisted reviewer_note + full evidence.
	resolvedListRec := doAdmin(http.MethodGet, "/internal/v1/flags?status=resolved", nil)
	if resolvedListRec.Code != http.StatusOK {
		t.Fatalf("admin list resolved flags status = %d, want 200", resolvedListRec.Code)
	}
	if !strings.Contains(resolvedListRec.Body.String(), `"reviewer_note":"Verified real article rendered cleanly in screenshot."`) {
		t.Fatalf("GET resolved flags missing reviewer_note: %s", resolvedListRec.Body.String())
	}

	// Explicit whitespace-only reviewer_note clears to NULL (serialized as null).
	clearNoteRec := doAdmin(http.MethodPatch, "/internal/v1/flags/1", map[string]any{
		"status":        "dismissed",
		"reviewer_note": "   \t\n  ",
		"resolved_by":   "admin@proxier.com",
	})
	if clearNoteRec.Code != http.StatusOK {
		t.Fatalf("clear reviewer_note status = %d, want 200 (body=%s)", clearNoteRec.Code, clearNoteRec.Body.String())
	}
	if !strings.Contains(clearNoteRec.Body.String(), `"reviewer_note":null`) {
		t.Fatalf("whitespace reviewer_note did not store null: %s", clearNoteRec.Body.String())
	}

	// Set note again, then explicit JSON null clears it to NULL.
	setAgainRec := doAdmin(http.MethodPatch, "/internal/v1/flags/1", map[string]any{
		"status":        "resolved",
		"reviewer_note": "Temporary reviewer note",
		"resolved_by":   "admin@proxier.com",
	})
	if setAgainRec.Code != http.StatusOK || !strings.Contains(setAgainRec.Body.String(), `"reviewer_note":"Temporary reviewer note"`) {
		t.Fatalf("re-set reviewer_note failed: code=%d body=%s", setAgainRec.Code, setAgainRec.Body.String())
	}
	clearNullRec := doAdmin(http.MethodPatch, "/internal/v1/flags/1", map[string]any{
		"status":        "dismissed",
		"reviewer_note": nil,
		"resolved_by":   "admin@proxier.com",
	})
	if clearNullRec.Code != http.StatusOK {
		t.Fatalf("clear reviewer_note with null status = %d, want 200 (body=%s)", clearNullRec.Code, clearNullRec.Body.String())
	}
	if !strings.Contains(clearNullRec.Body.String(), `"reviewer_note":null`) {
		t.Fatalf("explicit null reviewer_note did not clear to null: %s", clearNullRec.Body.String())
	}

	// Admin GET /internal/v1/runs exposes persisted attempt_count for both daily and live runs.
	store.runs["11111111-1111-1111-1111-111111111111"] = &db.Run{
		ID:           "11111111-1111-1111-1111-111111111111",
		RunType:      "daily",
		Status:       "completed",
		AttemptCount: 120,
	}
	runsRec := doAdmin(http.MethodGet, "/internal/v1/runs?type=daily", nil)
	if runsRec.Code != http.StatusOK {
		t.Fatalf("admin list runs status = %d, want 200 (body=%s)", runsRec.Code, runsRec.Body.String())
	}
	if !strings.Contains(runsRec.Body.String(), `"attempt_count":120`) {
		t.Fatalf("admin list runs missing attempt_count: %s", runsRec.Body.String())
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

func TestExtractClientIPTrustedProxyCIDRs(t *testing.T) {
	trusted := []netip.Prefix{
		netip.MustParsePrefix("127.0.0.1/32"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("::1/128"),
	}

	t.Run("untrusted peer cannot spoof CF-Connecting-IP or X-Forwarded-For", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/live-tests", nil)
		req.RemoteAddr = "203.0.113.77:54321"
		req.Header.Set("CF-Connecting-IP", "1.2.3.4")
		req.Header.Set("X-Forwarded-For", "5.6.7.8, 9.10.11.12")

		if got := ExtractClientIP(req, trusted, true); got != "203.0.113.77" {
			t.Fatalf("ExtractClientIP(untrusted peer) = %q, want 203.0.113.77", got)
		}
	})

	t.Run("trusted peer walks X-Forwarded-For from rightmost end skipping trusted CIDRs", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/live-tests", nil)
		req.RemoteAddr = "10.0.0.1:44321"
		req.Header.Set("X-Forwarded-For", "198.51.100.99, 203.0.113.50, 10.0.0.2")

		if got := ExtractClientIP(req, trusted, false); got != "203.0.113.50" {
			t.Fatalf("ExtractClientIP(multi-hop XFF) = %q, want 203.0.113.50 (must ignore spoofed leftmost)", got)
		}
	})

	t.Run("trusted non-Cloudflare peer ignores spoofed CF-Connecting-IP when TrustCloudflareHeader is false", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/live-tests", nil)
		req.RemoteAddr = "127.0.0.1:44321"
		req.Header.Set("CF-Connecting-IP", "203.0.113.88")
		req.Header.Set("X-Forwarded-For", "198.51.100.1")

		if got := ExtractClientIP(req, trusted, false); got != "198.51.100.1" {
			t.Fatalf("ExtractClientIP(trustCF=false) = %q, want 198.51.100.1 from XFF", got)
		}
	})

	t.Run("trusted peer honors CF-Connecting-IP when TrustCloudflareHeader is true", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/live-tests", nil)
		req.RemoteAddr = "127.0.0.1:44321"
		req.Header.Set("CF-Connecting-IP", "203.0.113.88")
		req.Header.Set("X-Forwarded-For", "198.51.100.1")

		if got := ExtractClientIP(req, trusted, true); got != "203.0.113.88" {
			t.Fatalf("ExtractClientIP(CF-Connecting-IP) = %q, want 203.0.113.88", got)
		}
	})

	t.Run("empty trusted CIDRs always uses socket peer IP", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/live-tests", nil)
		req.RemoteAddr = "127.0.0.1:44321"
		req.Header.Set("CF-Connecting-IP", "203.0.113.88")
		req.Header.Set("X-Forwarded-For", "203.0.113.88")

		if got := ExtractClientIP(req, nil, true); got != "127.0.0.1" {
			t.Fatalf("ExtractClientIP(no trusted CIDRs) = %q, want 127.0.0.1", got)
		}
	})
}

func TestCreateLiveTestRejectsOverlongURL(t *testing.T) {
	store := newFakeBenchStore()
	handler := NewHandler(ServerOptions{
		BenchStore:              store,
		Turnstile:               stubTurnstile{allow: true},
		LiveTestEgressProtected: true,
	})
	overlong := "https://example.com/" + strings.Repeat("a", maxLiveTestURLBytes)
	body, _ := json.Marshal(map[string]string{
		"url":             overlong,
		"turnstile_token": "ok",
	})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/live-tests", bytes.NewReader(body)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("overlong URL status = %d, want 400 (body=%s)", rec.Code, rec.Body.String())
	}
}

func TestLiveTestOriginOnlyPrivacyAcrossPostCacheGetAndSSE(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	store := newFakeBenchStore()
	validator := ssrf.NewValidator(ssrf.ValidatorOptions{
		Resolver: staticResolver{
			ips: map[string][]net.IPAddr{
				"example.com": {{IP: net.ParseIP("93.184.216.34")}},
			},
		},
	})

	handler := NewHandler(ServerOptions{
		BenchStore:              store,
		Validator:               validator,
		Turnstile:               stubTurnstile{allow: true},
		LiveTestHostCacheHours:  24,
		LiveTestMaxConcurrent:   2,
		LiveTestEgressProtected: true,
		Now:                     func() time.Time { return now },
	})

	// Visitor A submits a URL with a private path & query token.
	bodyA, _ := json.Marshal(map[string]string{
		"url":             "https://example.com/private/path?token=secret",
		"turnstile_token": "ok",
	})
	recA := httptest.NewRecorder()
	handler.ServeHTTP(recA, httptest.NewRequest(http.MethodPost, "/api/v1/live-tests", bytes.NewReader(bodyA)))
	if recA.Code != http.StatusAccepted {
		t.Fatalf("POST #1 status = %d, want 202 (body=%s)", recA.Code, recA.Body.String())
	}
	var respA liveTestCreatedResponse
	if err := json.Unmarshal(recA.Body.Bytes(), &respA); err != nil {
		t.Fatalf("decode POST #1: %v", err)
	}
	if respA.TargetURL != "https://example.com" || strings.Contains(recA.Body.String(), "secret") || strings.Contains(recA.Body.String(), "/private/path") {
		t.Fatalf("POST #1 leaked private path/query: %s", recA.Body.String())
	}

	// Mark the run cached in recentLiveByHost and attach an attempt with full target_url + final_url.
	run := store.runs[respA.RunID]
	run.Status = "completed"
	store.recentLiveByHost["example.com"] = run
	finalWithSecret := "https://www.example.com/redirected/private?session=topsecret"
	store.publicAttempts[respA.RunID] = []db.PublicAttempt{
		{
			ID:            101,
			RunID:         respA.RunID,
			ContenderSlug: "playwright",
			TargetURL:     "https://example.com/private/path?token=secret",
			FinalURL:      &finalWithSecret,
			Verdict:       "pass",
			VerdictSource: "tier1",
			TimingMS:      200,
			MemoryScope:   "container_cgroup",
		},
	}

	// Visitor B submits example.com and gets a cache hit -> MUST NOT see Visitor A's path/query!
	bodyB, _ := json.Marshal(map[string]string{
		"url":             "https://example.com",
		"turnstile_token": "ok",
	})
	recB := httptest.NewRecorder()
	handler.ServeHTTP(recB, httptest.NewRequest(http.MethodPost, "/api/v1/live-tests", bytes.NewReader(bodyB)))
	if recB.Code != http.StatusOK {
		t.Fatalf("POST cache hit status = %d, want 200 (body=%s)", recB.Code, recB.Body.String())
	}
	if strings.Contains(recB.Body.String(), "secret") || strings.Contains(recB.Body.String(), "/private/path") {
		t.Fatalf("POST cache hit leaked private path/query: %s", recB.Body.String())
	}
	var respB liveTestCreatedResponse
	_ = json.Unmarshal(recB.Body.Bytes(), &respB)
	if !respB.Cached || respB.TargetURL != "https://example.com" {
		t.Fatalf("unexpected cache hit payload: %+v", respB)
	}

	// GET /api/v1/live-tests/{id} MUST return origin-only for run target_url, attempt target_url, and final_url.
	getRec := httptest.NewRecorder()
	handler.ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "/api/v1/live-tests/"+respA.RunID, nil))
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET live test status = %d, want 200", getRec.Code)
	}
	getBody := getRec.Body.String()
	for _, forbidden := range []string{"/private/path", "token=secret", "/redirected/private", "topsecret"} {
		if strings.Contains(getBody, forbidden) {
			t.Fatalf("GET live test leaked %q: %s", forbidden, getBody)
		}
	}
	if !strings.Contains(getBody, `"target_url":"https://example.com"`) || !strings.Contains(getBody, `"final_url":"https://www.example.com"`) {
		t.Fatalf("GET live test missing expected origin-only URLs: %s", getBody)
	}

	// SSE stream MUST also emit origin-only target_url and final_url.
	srv := httptest.NewServer(handler)
	defer srv.Close()
	sseResp, err := http.Get(srv.URL + "/api/v1/live-tests/" + respA.RunID + "/events")
	if err != nil {
		t.Fatalf("GET SSE: %v", err)
	}
	defer sseResp.Body.Close()
	var sseBody strings.Builder
	sc := bufio.NewScanner(sseResp.Body)
	for sc.Scan() {
		sseBody.WriteString(sc.Text())
		sseBody.WriteByte('\n')
	}
	for _, forbidden := range []string{"/private/path", "token=secret", "/redirected/private", "topsecret"} {
		if strings.Contains(sseBody.String(), forbidden) {
			t.Fatalf("SSE stream leaked %q:\n%s", forbidden, sseBody.String())
		}
	}
	if !strings.Contains(sseBody.String(), `"target_url":"https://example.com"`) || !strings.Contains(sseBody.String(), `"final_url":"https://www.example.com"`) {
		t.Fatalf("SSE stream missing expected origin-only URLs:\n%s", sseBody.String())
	}
}

func TestSSEReconcilesFinalAttemptCommittedBetweenReplayAndStatusCheck(t *testing.T) {
	store := newFakeBenchStore()
	hub := runner.NewEventHub()

	runID := "cccccccc-cccc-cccc-cccc-cccccccccccc"
	targetURL := "https://race.example.com"
	host := "race.example.com"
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
		{ID: 1, RunID: runID, ContenderSlug: "curl-cffi", TargetURL: targetURL, Verdict: "pass", VerdictSource: "tier1", TimingMS: 100, MemoryScope: "container_cgroup"},
	}

	// Simulate the exact race: immediately after the initial ListPublicAttemptsByRun
	// returns [attempt 1], attempt 2 commits AND the run transitions to "completed"
	// BEFORE the handler's GetRun status recheck (without publishing to hub).
	store.onAfterFirstList = func() {
		store.mu.Lock()
		defer store.mu.Unlock()
		store.publicAttempts[runID] = append(store.publicAttempts[runID], db.PublicAttempt{
			ID: 2, RunID: runID, ContenderSlug: "playwright", TargetURL: targetURL, Verdict: "pass", VerdictSource: "tier1", TimingMS: 300, MemoryScope: "container_cgroup",
		})
		now := time.Now().UTC()
		store.runs[runID].Status = "completed"
		store.runs[runID].CompletedAt = &now
	}

	handler := NewHandler(ServerOptions{
		BenchStore: store,
		Events:     hub,
	})
	srv := httptest.NewServer(handler)
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/api/v1/live-tests/" + runID + "/events")
	if err != nil {
		t.Fatalf("GET SSE: %v", err)
	}
	defer resp.Body.Close()

	var (
		events []string
		ids    []int64
	)
	sc := bufio.NewScanner(resp.Body)
	var curEvent string
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "event: ") {
			curEvent = strings.TrimPrefix(line, "event: ")
			events = append(events, curEvent)
		} else if strings.HasPrefix(line, "data: ") && curEvent == runner.EventTypeAttempt {
			var att db.PublicAttempt
			if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &att); err == nil {
				ids = append(ids, att.ID)
			}
		}
	}

	if len(events) != 3 || events[0] != "attempt" || events[1] != "attempt" || events[2] != "done" {
		t.Fatalf("SSE event order = %v, want [attempt attempt done]", events)
	}
	if len(ids) != 2 || ids[0] != 1 || ids[1] != 2 {
		t.Fatalf("SSE attempt IDs = %v, want [1 2] with zero duplicates", ids)
	}
}

func TestSSEShutdownCtxCancelsOpenStreamPromptly(t *testing.T) {
	store := newFakeBenchStore()
	hub := runner.NewEventHub()

	runID := "dddddddd-dddd-dddd-dddd-dddddddddddd"
	targetURL := "https://shutdown.example.com"
	host := "shutdown.example.com"
	store.runs[runID] = &db.Run{
		ID:             runID,
		RunType:        "live",
		Status:         "running",
		RunnerLocation: "EU (Helsinki)",
		JudgeMode:      "none",
		TargetURL:      &targetURL,
		NormalizedHost: &host,
	}

	shutdownCtx, cancelShutdown := context.WithCancel(context.Background())
	handler := NewHandler(ServerOptions{
		BenchStore:           store,
		Events:               hub,
		ShutdownCtx:          shutdownCtx,
		SSEHeartbeatInterval: 10 * time.Second,
	})
	srv := httptest.NewServer(handler)
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/api/v1/live-tests/" + runID + "/events")
	if err != nil {
		t.Fatalf("GET SSE: %v", err)
	}
	defer resp.Body.Close()

	doneCh := make(chan struct{})
	go func() {
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
		}
		close(doneCh)
	}()

	// Cancel ShutdownCtx -> open SSE handler must exit promptly!
	cancelShutdown()
	select {
	case <-doneCh:
	case <-time.After(2 * time.Second):
		t.Fatal("open SSE stream did not terminate promptly on ShutdownCtx cancellation")
	}
}

func TestPublicDomainsEndpoint(t *testing.T) {
	t.Run("empty state serializes empty arrays never null", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			store BenchStore
		}{
			{name: "nil store", store: nil},
			{name: "empty store", store: newFakeBenchStore()},
		} {
			t.Run(tc.name, func(t *testing.T) {
				handler := NewHandler(ServerOptions{BenchStore: tc.store})
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/domains", nil))

				if rec.Code != http.StatusOK {
					t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
				}
				body := rec.Body.String()
				for _, want := range []string{`"domains":[]`, `"categories":[]`, `"anti_bot_vendors":[]`} {
					if !strings.Contains(body, want) {
						t.Errorf("response body missing %s: %s", want, body)
					}
				}
				if strings.Contains(body, "null") {
					t.Errorf("empty domains response unexpectedly contained null: %s", body)
				}
			})
		}
	})

	t.Run("active targets ordered deterministically with sorted distinct facets and public fields only", func(t *testing.T) {
		store := newFakeBenchStore()
		store.targets[1] = db.Target{ID: 1, Domain: "walgreens.com", URL: "https://www.walgreens.com/", Category: "retail", AntiBot: "Akamai", Enabled: true}
		store.targets[2] = db.Target{ID: 2, Domain: "aa.com", URL: "https://www.aa.com/", Category: "travel", AntiBot: "Cloudflare", Enabled: true}
		store.targets[3] = db.Target{ID: 3, Domain: "kohls.com", URL: "https://www.kohls.com/", Category: "retail", AntiBot: "Akamai", Enabled: true}
		store.targets[4] = db.Target{ID: 4, Domain: "disabled.example.com", URL: "https://disabled.example.com/", Category: "finance", AntiBot: "DataDome", Enabled: false}
		store.targets[5] = db.Target{ID: 5, Domain: "blank-facets.example.com", URL: "https://blank-facets.example.com/", Category: "  ", AntiBot: "", Enabled: true}

		handler := NewHandler(ServerOptions{BenchStore: store})
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/domains", nil))

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
		}

		// Verify only public fields are serialized on domain items.
		var raw struct {
			Domains        []map[string]any `json:"domains"`
			Categories     []string         `json:"categories"`
			AntiBotVendors []string         `json:"anti_bot_vendors"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
			t.Fatalf("decode domains response: %v", err)
		}
		if len(raw.Domains) != 4 {
			t.Fatalf("len(domains) = %d, want 4 (%+v)", len(raw.Domains), raw.Domains)
		}

		wantDomains := []string{"aa.com", "blank-facets.example.com", "kohls.com", "walgreens.com"}
		for i, want := range wantDomains {
			if got := raw.Domains[i]["domain"]; got != want {
				t.Errorf("domains[%d].domain = %v, want %q", i, got, want)
			}
			if len(raw.Domains[i]) != 4 {
				t.Errorf("domains[%d] has %d keys (%v), want strictly 4 (domain, url, category, anti_bot)", i, len(raw.Domains[i]), raw.Domains[i])
			}
			for _, forbidden := range []string{"id", "enabled", "created_at", "updated_at"} {
				if _, exists := raw.Domains[i][forbidden]; exists {
					t.Errorf("domains[%d] unexpectedly exposed internal field %q", i, forbidden)
				}
			}
		}

		wantCategories := []string{"retail", "travel"}
		if !slices.Equal(raw.Categories, wantCategories) {
			t.Errorf("categories = %v, want %v", raw.Categories, wantCategories)
		}
		wantVendors := []string{"Akamai", "Cloudflare"}
		if !slices.Equal(raw.AntiBotVendors, wantVendors) {
			t.Errorf("anti_bot_vendors = %v, want %v", raw.AntiBotVendors, wantVendors)
		}
	})

	t.Run("store error returns 500", func(t *testing.T) {
		store := newFakeBenchStore()
		store.publicDomainsErr = errors.New("db unavailable")
		handler := NewHandler(ServerOptions{BenchStore: store})
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/domains", nil))
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500", rec.Code)
		}
	})
}

func TestPublicMatrixEndpoint(t *testing.T) {
	t.Run("no completed daily run returns 200 with null run_id, empty contenders/cells, and active filtered domains", func(t *testing.T) {
		store := newFakeBenchStore()
		store.dailyMatrix = &db.DailyMatrix{
			RunID:      nil,
			Contenders: []db.DailyLeaderboardRow{},
			Domains: []db.PublicDomain{
				{Domain: "aa.com", URL: "https://www.aa.com/", Category: "travel", AntiBot: "Akamai"},
			},
			Cells: []db.MatrixCell{},
		}

		handler := NewHandler(ServerOptions{
			RunnerLocation: "EU (Helsinki)",
			JudgeMode:      "none",
			BenchStore:     store,
		})
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/matrix", nil))

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
		}
		body := rec.Body.String()
		for _, want := range []string{`"run_id":null`, `"completed_at":null`, `"contenders":[]`, `"cells":[]`} {
			if !strings.Contains(body, want) {
				t.Errorf("body missing %s: %s", want, body)
			}
		}

		var top map[string]json.RawMessage
		if err := json.Unmarshal(rec.Body.Bytes(), &top); err != nil {
			t.Fatalf("decode top-level matrix JSON: %v", err)
		}
		if _, hasCat := top["category"]; hasCat {
			t.Errorf("expected top-level category to be omitted when empty, got %s", string(top["category"]))
		}
		if _, hasAB := top["anti_bot"]; hasAB {
			t.Errorf("expected top-level anti_bot to be omitted when empty, got %s", string(top["anti_bot"]))
		}

		var resp MatrixResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode MatrixResponse: %v", err)
		}
		if resp.RunID != nil || resp.CompletedAt != nil {
			t.Errorf("expected nil RunID and CompletedAt, got %v / %v", resp.RunID, resp.CompletedAt)
		}
		if resp.RunnerLocation != "EU (Helsinki)" || resp.JudgeMode != "none" {
			t.Errorf("metadata = (%q, %q), want (EU (Helsinki), none)", resp.RunnerLocation, resp.JudgeMode)
		}
		if len(resp.Domains) != 1 || resp.Domains[0].Domain != "aa.com" {
			t.Errorf("domains = %+v, want [aa.com]", resp.Domains)
		}
	})

	t.Run("populated matrix enforces 3-tier ranking, trims filters, formats screenshots, and omits private fields", func(t *testing.T) {
		now := time.Date(2026, 12, 7, 3, 0, 0, 0, time.UTC)
		runID := "22222222-2222-2222-2222-222222222222"
		memLow := 110.5
		memHigh := 285.0
		status200 := 200
		status403 := 403
		ssID := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

		store := newFakeBenchStore()
		store.dailyMatrix = &db.DailyMatrix{
			RunID:          &runID,
			RunnerLocation: "EU (Helsinki)",
			JudgeMode:      "jev",
			CompletedAt:    &now,
			// Intentionally unsorted to verify 3-tier CompareRollups sorting.
			Contenders: []db.DailyLeaderboardRow{
				{
					ContenderRollup: metrics.ContenderRollup{
						ContenderSlug: "tie-high-mem",
						TotalAttempts: 2,
						PassCount:     1,
						BlockedCount:  1,
						SuccessRate:   50.0,
						LatencyP50MS:  floatPtr(400),
						MemoryP50MB:   &memHigh,
					},
					DisplayName: "Tie High Mem",
					Kind:        "browser",
					MemoryScope: "container_cgroup",
				},
				{
					ContenderRollup: metrics.ContenderRollup{
						ContenderSlug: "tie-low-mem",
						TotalAttempts: 2,
						PassCount:     1,
						BlockedCount:  1,
						SuccessRate:   50.0,
						LatencyP50MS:  floatPtr(400),
						MemoryP50MB:   &memLow,
					},
					DisplayName: "Tie Low Mem",
					Kind:        "browser",
					MemoryScope: "container_cgroup",
				},
				{
					ContenderRollup: metrics.ContenderRollup{
						ContenderSlug: "top-contender",
						TotalAttempts: 2,
						PassCount:     2,
						SuccessRate:   100.0,
						LatencyP50MS:  floatPtr(900),
						MemoryP50MB:   &memHigh,
					},
					DisplayName: "Top Contender",
					Kind:        "browser",
					MemoryScope: "container_cgroup",
				},
			},
			Domains: []db.PublicDomain{
				{Domain: "kohls.com", URL: "https://www.kohls.com/", Category: "retail", AntiBot: "Akamai"},
				{Domain: "walgreens.com", URL: "https://www.walgreens.com/", Category: "retail", AntiBot: "Akamai"},
			},
			Cells: []db.MatrixCell{
				{
					AttemptID:     101,
					Domain:        "kohls.com",
					ContenderSlug: "top-contender",
					Verdict:       "pass",
					VerdictSource: "tier1",
					VerdictReason: "tier1_ok",
					HTTPStatus:    &status200,
					TimingMS:      880,
					PeakMemoryMB:  &memHigh,
					MemoryScope:   "container_cgroup",
					ScreenshotID:  &ssID,
				},
				{
					AttemptID:     102,
					Domain:        "walgreens.com",
					ContenderSlug: "tie-low-mem",
					Verdict:       "blocked",
					VerdictSource: "tier1",
					VerdictReason: "tier1_waf",
					HTTPStatus:    &status403,
					TimingMS:      390,
					PeakMemoryMB:  &memLow,
					MemoryScope:   "container_cgroup",
				},
			},
		}

		handler := NewHandler(ServerOptions{
			RunnerLocation: "fallback",
			JudgeMode:      "none",
			BenchStore:     store,
		})

		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/matrix?category=%20retail%20&anti_bot=%20Akamai%20", nil))

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
		}
		if store.lastMatrixCategory != "retail" || store.lastMatrixAntiBot != "Akamai" {
			t.Errorf("trimmed query filters passed to store = (%q, %q), want (retail, Akamai)", store.lastMatrixCategory, store.lastMatrixAntiBot)
		}

		body := rec.Body.String()
		for _, forbidden := range []string{"visible_text_sample", "error_message", "screenshot_id", "<html"} {
			if strings.Contains(body, forbidden) {
				t.Errorf("matrix JSON unexpectedly contained forbidden field/token %q: %s", forbidden, body)
			}
		}

		var resp MatrixResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode MatrixResponse: %v", err)
		}
		if resp.RunID == nil || *resp.RunID != runID {
			t.Fatalf("run_id = %v, want %q", resp.RunID, runID)
		}
		if resp.Category != "retail" || resp.AntiBot != "Akamai" {
			t.Errorf("filters in response = (%q, %q), want (retail, Akamai)", resp.Category, resp.AntiBot)
		}
		if resp.RunnerLocation != "EU (Helsinki)" || resp.JudgeMode != "jev" {
			t.Errorf("run metadata = (%q, %q), want (EU (Helsinki), jev)", resp.RunnerLocation, resp.JudgeMode)
		}

		gotOrder := make([]string, len(resp.Contenders))
		for i, c := range resp.Contenders {
			gotOrder[i] = c.ContenderSlug
		}
		wantOrder := []string{"top-contender", "tie-low-mem", "tie-high-mem"}
		if !slices.Equal(gotOrder, wantOrder) {
			t.Fatalf("contender order = %v, want %v", gotOrder, wantOrder)
		}

		if len(resp.Cells) != 2 {
			t.Fatalf("len(cells) = %d, want 2", len(resp.Cells))
		}
		wantSSURL := "/api/v1/screenshots/" + ssID + ".webp"
		if resp.Cells[0].ScreenshotURL == nil || *resp.Cells[0].ScreenshotURL != wantSSURL {
			t.Errorf("cells[0].screenshot_url = %v, want %q", resp.Cells[0].ScreenshotURL, wantSSURL)
		}
		if resp.Cells[1].ScreenshotURL != nil {
			t.Errorf("cells[1].screenshot_url = %v, want nil", *resp.Cells[1].ScreenshotURL)
		}
	})

	t.Run("store error returns 500", func(t *testing.T) {
		store := newFakeBenchStore()
		store.dailyMatrixErr = errors.New("query failed")
		handler := NewHandler(ServerOptions{BenchStore: store})
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/matrix", nil))
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500", rec.Code)
		}
	})

	t.Run("sanitizes stored credentials from public domain URLs while preserving canonical query params", func(t *testing.T) {
		store := newFakeBenchStore()
		store.targets[1] = db.Target{
			ID:       1,
			Domain:   "shop.example.com",
			URL:      "https://admin:hunter2@shop.example.com/p?intl=nosplash&api_key=secret123&lang=en-us#section",
			Category: "retail",
			AntiBot:  "Akamai",
			Enabled:  true,
		}
		store.dailyMatrix = &db.DailyMatrix{
			Contenders: []db.DailyLeaderboardRow{},
			Domains: []db.PublicDomain{
				{
					Domain:   "shop.example.com",
					URL:      "https://admin:hunter2@shop.example.com/p?intl=nosplash&api_key=secret123&lang=en-us#section",
					Category: "retail",
					AntiBot:  "Akamai",
				},
			},
			Cells: []db.MatrixCell{},
		}

		handler := NewHandler(ServerOptions{BenchStore: store})
		wantClean := "https://shop.example.com/p?intl=nosplash&lang=en-us"

		domRec := httptest.NewRecorder()
		handler.ServeHTTP(domRec, httptest.NewRequest(http.MethodGet, "/api/v1/domains", nil))
		if domRec.Code != http.StatusOK {
			t.Fatalf("GET /api/v1/domains status = %d, want 200", domRec.Code)
		}
		for _, leaked := range []string{"hunter2", "secret123", "api_key"} {
			if strings.Contains(domRec.Body.String(), leaked) {
				t.Fatalf("GET /api/v1/domains leaked %q: %s", leaked, domRec.Body.String())
			}
		}
		var domResp DomainsResponse
		if err := json.Unmarshal(domRec.Body.Bytes(), &domResp); err != nil {
			t.Fatalf("decode domains: %v", err)
		}
		if len(domResp.Domains) != 1 || domResp.Domains[0].URL != wantClean {
			t.Fatalf("domains[0].url = %+v, want %q", domResp.Domains, wantClean)
		}

		matRec := httptest.NewRecorder()
		handler.ServeHTTP(matRec, httptest.NewRequest(http.MethodGet, "/api/v1/matrix", nil))
		if matRec.Code != http.StatusOK {
			t.Fatalf("GET /api/v1/matrix status = %d, want 200", matRec.Code)
		}
		for _, leaked := range []string{"hunter2", "secret123", "api_key"} {
			if strings.Contains(matRec.Body.String(), leaked) {
				t.Fatalf("GET /api/v1/matrix leaked %q: %s", leaked, matRec.Body.String())
			}
		}
		var matResp MatrixResponse
		if err := json.Unmarshal(matRec.Body.Bytes(), &matResp); err != nil {
			t.Fatalf("decode matrix: %v", err)
		}
		if len(matResp.Domains) != 1 || matResp.Domains[0].URL != wantClean {
			t.Fatalf("matrix domains[0].url = %+v, want %q", matResp.Domains, wantClean)
		}
	})
}

func TestAdminTargetWritesRejectEmbeddedCredentials(t *testing.T) {
	store := newFakeBenchStore()
	const secret = "test-internal-secret"
	handler := NewHandler(ServerOptions{
		InternalAPISecret: secret,
		BenchStore:        store,
	})

	cases := []struct {
		name   string
		method string
		path   string
		body   string
	}{
		{
			name:   "create userinfo",
			method: http.MethodPost,
			path:   "/internal/v1/targets",
			body:   `{"domain":"cred.example.com","url":"https://user:pass@cred.example.com/","category":"retail","anti_bot":"Akamai"}`,
		},
		{
			name:   "create query credential",
			method: http.MethodPost,
			path:   "/internal/v1/targets",
			body:   `{"domain":"cred.example.com","url":"https://cred.example.com/?api_key=secret","category":"retail","anti_bot":"Akamai"}`,
		},
		{
			name:   "bulk upsert userinfo",
			method: http.MethodPost,
			path:   "/internal/v1/targets/bulk",
			body:   `{"targets":[{"domain":"cred.example.com","url":"https://user:pass@cred.example.com/","category":"retail","anti_bot":"Akamai"}]}`,
		},
		{
			name:   "patch query credential",
			method: http.MethodPatch,
			path:   "/internal/v1/targets/1",
			body:   `{"url":"https://cred.example.com/?token=supersecret"}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			req.Header.Set("X-Internal-Token", secret)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("%s status = %d, want 400 (body=%s)", tc.name, rec.Code, rec.Body.String())
			}
		})
	}
}

func TestLeaderboardLiveTestContendersAndAdminToggle(t *testing.T) {
	store := newFakeBenchStore()
	store.contenders["playwright"] = db.Contender{
		Slug:                "playwright",
		DisplayName:         "Playwright",
		Kind:                "browser",
		SupportsScreenshots: true,
		Enabled:             true,
		LiveTestEnabled:     true,
	}
	store.contenders["cloakbrowser"] = db.Contender{
		Slug:            "cloakbrowser",
		DisplayName:     "CloakBrowser (0.6.5)",
		Kind:            "browser",
		Enabled:         true,
		LiveTestEnabled: false,
	}
	store.contenders["disabled-engine"] = db.Contender{
		Slug:            "disabled-engine",
		DisplayName:     "Disabled Engine",
		Kind:            "http",
		Enabled:         false,
		LiveTestEnabled: true,
	}

	const secret = "test-internal-secret"
	handler := NewHandler(ServerOptions{
		BenchStore:        store,
		InternalAPISecret: secret,
	})

	// 1. Public leaderboard exposes only enabled && live_test_enabled contenders in live_test_contenders.
	getRec := httptest.NewRecorder()
	handler.ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "/api/v1/leaderboard", nil))
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/leaderboard status = %d, want 200", getRec.Code)
	}
	var resp LeaderboardResponse
	if err := json.Unmarshal(getRec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode leaderboard response: %v", err)
	}
	if resp.LiveTestContenders == nil || len(*resp.LiveTestContenders) != 1 || (*resp.LiveTestContenders)[0].Slug != "playwright" || !(*resp.LiveTestContenders)[0].SupportsScreenshots {
		t.Fatalf("live_test_contenders = %+v, want strictly [playwright supports_screenshots=true]", resp.LiveTestContenders)
	}

	// 2. Admin PATCH toggles live_test_enabled independently of enabled.
	patchReq := httptest.NewRequest(http.MethodPatch, "/internal/v1/contenders/cloakbrowser", strings.NewReader(`{"live_test_enabled":true}`))
	patchReq.Header.Set("X-Internal-Token", secret)
	patchRec := httptest.NewRecorder()
	handler.ServeHTTP(patchRec, patchReq)
	if patchRec.Code != http.StatusOK {
		t.Fatalf("PATCH /internal/v1/contenders/cloakbrowser status = %d, want 200 (body=%s)", patchRec.Code, patchRec.Body.String())
	}
	var updated db.Contender
	if err := json.Unmarshal(patchRec.Body.Bytes(), &updated); err != nil {
		t.Fatalf("decode patched contender: %v", err)
	}
	if !updated.LiveTestEnabled || !updated.Enabled {
		t.Fatalf("updated contender = %+v, want enabled=true live_test_enabled=true", updated)
	}

	// 3. Disabling live_test_enabled on all contenders still serializes explicit empty array [].
	for _, slug := range []string{"playwright", "cloakbrowser"} {
		req := httptest.NewRequest(http.MethodPatch, "/internal/v1/contenders/"+slug, strings.NewReader(`{"live_test_enabled":false}`))
		req.Header.Set("X-Internal-Token", secret)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("disable live_test_enabled for %s failed: %d", slug, rec.Code)
		}
	}
	emptyRec := httptest.NewRecorder()
	handler.ServeHTTP(emptyRec, httptest.NewRequest(http.MethodGet, "/api/v1/leaderboard", nil))
	if !strings.Contains(emptyRec.Body.String(), `"live_test_contenders":[]`) {
		t.Fatalf("expected explicit empty live_test_contenders array, got: %s", emptyRec.Body.String())
	}

	// 4. POST /api/v1/live-tests returns 503 when zero contenders are live-test enabled.
	liveHandler := NewHandler(ServerOptions{
		BenchStore:              store,
		InternalAPISecret:       secret,
		LiveTestEgressProtected: true,
		Turnstile:               stubTurnstile{allow: true},
		Validator: ssrf.NewValidator(ssrf.ValidatorOptions{
			Resolver: staticResolver{
				ips: map[string][]net.IPAddr{
					"example.com": {{IP: net.ParseIP("93.184.216.34")}},
				},
			},
		}),
	})
	zeroLiveReq := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/live-tests",
		strings.NewReader(`{"url":"https://example.com","turnstile_token":"ok-token"}`),
	)
	zeroLiveRec := httptest.NewRecorder()
	liveHandler.ServeHTTP(zeroLiveRec, zeroLiveReq)
	if zeroLiveRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("POST /api/v1/live-tests with 0 live contenders status = %d, want 503 (body=%s)", zeroLiveRec.Code, zeroLiveRec.Body.String())
	}
}

func TestAdminEvidenceMismatchesEndpointAndPublicEvidenceQuality(t *testing.T) {
	const secret = "internal-secret-evidence-test"
	run1 := "11111111-1111-1111-1111-111111111111"
	run2 := "22222222-2222-2222-2222-222222222222"

	store := newFakeBenchStore()
	conf := 0.78
	reason1 := "ok_content_threshold"
	reason2 := "jev_classified_pass"
	title1 := "Amazon.com"
	vis1 := "ADMIN_ONLY_EVIDENCE_SAMPLE"
	shotURL := "/api/v1/screenshots/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.webp"
	now := time.Now().UTC().Truncate(time.Second)

	store.evidenceMismatches = []db.AdminEvidenceMismatchItem{
		{
			AttemptID:         101,
			RunID:             run1,
			ContenderSlug:     "playwright",
			Domain:            "amazon.com",
			TargetURL:         "https://www.amazon.com/dp/B09V3KXJPB",
			Verdict:           "pass",
			VerdictSource:     "tier1",
			VerdictReason:     &reason1,
			Confidence:        nil,
			EvidenceQuality:   "degraded_empty_body",
			Title:             &title1,
			VisibleTextSample: &vis1,
			ScreenshotURL:     &shotURL,
			CreatedAt:         now,
		},
		{
			AttemptID:       102,
			RunID:           run2,
			ContenderSlug:   "camoufox",
			Domain:          "cargurus.com",
			TargetURL:       "https://www.cargurus.com/",
			Verdict:         "pass",
			VerdictSource:   "tier2_jev",
			VerdictReason:   &reason2,
			Confidence:      &conf,
			EvidenceQuality: "degraded_sparse",
			CreatedAt:       now,
		},
	}

	store.dailyMatrix = &db.DailyMatrix{
		RunID:          &run1,
		RunnerLocation: "EU (London)",
		JudgeMode:      "jev",
		Domains: []db.PublicDomain{
			{Domain: "example.com", URL: "https://example.com/", Category: "general", AntiBot: "none"},
		},
		Cells: []db.MatrixCell{
			{
				AttemptID:       1,
				Domain:          "example.com",
				ContenderSlug:   "playwright",
				Verdict:         "pass",
				VerdictSource:   "tier1",
				VerdictReason:   "ok_content_threshold",
				EvidenceQuality: "verified",
				TimingMS:        450,
				MemoryScope:     "container_cgroup",
			},
		},
	}

	handler := NewHandler(ServerOptions{
		InternalAPISecret: secret,
		BenchStore:        store,
	})

	// 1. Unauthenticated request is rejected with 401.
	unauthRec := httptest.NewRecorder()
	handler.ServeHTTP(unauthRec, httptest.NewRequest(http.MethodGet, "/internal/v1/evidence-mismatches", nil))
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d, want 401", unauthRec.Code)
	}

	// 2. Invalid run_id or limit returns 400.
	badRunReq := httptest.NewRequest(http.MethodGet, "/internal/v1/evidence-mismatches?run_id=not-a-uuid", nil)
	badRunReq.Header.Set(InternalTokenHeader, secret)
	badRunRec := httptest.NewRecorder()
	handler.ServeHTTP(badRunRec, badRunReq)
	if badRunRec.Code != http.StatusBadRequest {
		t.Fatalf("invalid run_id status = %d, want 400", badRunRec.Code)
	}

	badLimitReq := httptest.NewRequest(http.MethodGet, "/internal/v1/evidence-mismatches?limit=999", nil)
	badLimitReq.Header.Set(InternalTokenHeader, secret)
	badLimitRec := httptest.NewRecorder()
	handler.ServeHTTP(badLimitRec, badLimitReq)
	if badLimitRec.Code != http.StatusBadRequest {
		t.Fatalf("invalid limit status = %d, want 400", badLimitRec.Code)
	}

	// 3. Authenticated list returns all mismatches with full admin evidence fields.
	req := httptest.NewRequest(http.MethodGet, "/internal/v1/evidence-mismatches", nil)
	req.Header.Set(InternalTokenHeader, secret)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /internal/v1/evidence-mismatches status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	var payload struct {
		Count      int                            `json:"count"`
		Mismatches []db.AdminEvidenceMismatchItem `json:"mismatches"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode mismatches response: %v", err)
	}
	if payload.Count != 2 || len(payload.Mismatches) != 2 {
		t.Fatalf("got count=%d len=%d, want 2", payload.Count, len(payload.Mismatches))
	}
	if payload.Mismatches[0].AttemptID != 101 || payload.Mismatches[0].EvidenceQuality != "degraded_empty_body" {
		t.Errorf("unexpected first mismatch: %+v", payload.Mismatches[0])
	}
	if payload.Mismatches[0].VisibleTextSample == nil || *payload.Mismatches[0].VisibleTextSample != vis1 {
		t.Errorf("admin mismatch missing visible_text_sample: %+v", payload.Mismatches[0])
	}
	if payload.Mismatches[0].ScreenshotURL == nil || *payload.Mismatches[0].ScreenshotURL != shotURL {
		t.Errorf("admin mismatch missing screenshot_url: %+v", payload.Mismatches[0])
	}

	// 4. Filter by run_id and limit.
	filteredReq := httptest.NewRequest(http.MethodGet, "/internal/v1/evidence-mismatches?run_id="+run2+"&limit=1", nil)
	filteredReq.Header.Set(InternalTokenHeader, secret)
	filteredRec := httptest.NewRecorder()
	handler.ServeHTTP(filteredRec, filteredReq)
	if filteredRec.Code != http.StatusOK {
		t.Fatalf("filtered status = %d, want 200", filteredRec.Code)
	}
	var filteredPayload struct {
		Count      int                            `json:"count"`
		Mismatches []db.AdminEvidenceMismatchItem `json:"mismatches"`
	}
	if err := json.Unmarshal(filteredRec.Body.Bytes(), &filteredPayload); err != nil {
		t.Fatalf("decode filtered response: %v", err)
	}
	if filteredPayload.Count != 1 || len(filteredPayload.Mismatches) != 1 || filteredPayload.Mismatches[0].AttemptID != 102 {
		t.Fatalf("unexpected filtered payload: %+v", filteredPayload)
	}

	// 5. Public matrix response exposes evidence_quality while never leaking visible_text_sample.
	matRec := httptest.NewRecorder()
	handler.ServeHTTP(matRec, httptest.NewRequest(http.MethodGet, "/api/v1/matrix", nil))
	if matRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/matrix status = %d, want 200", matRec.Code)
	}
	body := matRec.Body.String()
	if !strings.Contains(body, `"evidence_quality":"verified"`) {
		t.Errorf("GET /api/v1/matrix missing evidence_quality: %s", body)
	}
	if strings.Contains(body, "visible_text_sample") {
		t.Errorf("GET /api/v1/matrix leaked visible_text_sample: %s", body)
	}
}
