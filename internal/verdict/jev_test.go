package verdict

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestNewJevJudgeValidation(t *testing.T) {
	tests := []struct {
		name string
		cfg  JevConfig
	}{
		{
			name: "missing api key",
			cfg:  JevConfig{Model: "jev-1.14.0"},
		},
		{
			name: "api key with newline",
			cfg:  JevConfig{APIKey: "secret\r\nInjected: yes", Model: "jev-1.14.0"},
		},
		{
			name: "empty model",
			cfg:  JevConfig{APIKey: "ts_test_key", Model: ""},
		},
		{
			name: "rejects jev-latest",
			cfg:  JevConfig{APIKey: "ts_test_key", Model: "jev-latest"},
		},
		{
			name: "rejects uppercase JEV-LATEST",
			cfg:  JevConfig{APIKey: "ts_test_key", Model: "JEV-LATEST"},
		},
		{
			name: "rejects bare latest",
			cfg:  JevConfig{APIKey: "ts_test_key", Model: "latest"},
		},
		{
			name: "rejects unsupported scheme",
			cfg:  JevConfig{APIKey: "ts_test_key", Model: "jev-1.14.0", BaseURL: "file:///etc/passwd"},
		},
		{
			name: "rejects negative timeout",
			cfg:  JevConfig{APIKey: "ts_test_key", Model: "jev-1.14.0", Timeout: -time.Second},
		},
		{
			name: "rejects timeout exceeding 3s max",
			cfg:  JevConfig{APIKey: "ts_test_key", Model: "jev-1.14.0", Timeout: 4 * time.Second},
		},
		{
			name: "rejects negative daily cap",
			cfg:  JevConfig{APIKey: "ts_test_key", Model: "jev-1.14.0", DailyCap: -1},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewJevJudge(tc.cfg); err == nil {
				t.Fatalf("NewJevJudge(%+v) expected error, got nil", tc.cfg)
			}
		})
	}

	t.Run("accepts shorter timeout under 3s max", func(t *testing.T) {
		j, err := NewJevJudge(JevConfig{APIKey: "ts_test_key", Model: "jev-1.14.0", Timeout: 500 * time.Millisecond})
		if err != nil {
			t.Fatalf("expected shorter timeout to be accepted, got: %v", err)
		}
		if j.timeout != 500*time.Millisecond {
			t.Fatalf("timeout = %s, want 500ms", j.timeout)
		}
	})
}

func TestJevJudgeRequestContractAndResponseParsing(t *testing.T) {
	const testAPIKey = "ts_secret_test_token_12345"
	const testModel = "jev-1.14.0"

	var capturedAuth string
	var capturedBody jevRequest

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		capturedAuth = r.Header.Get("Authorization")
		if err := json.NewDecoder(r.Body).Decode(&capturedBody); err != nil {
			t.Errorf("decode request body: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"model": "jev-1.14.0",
			"answers": {
				"verdict": {
					"type": "choice",
					"choice": "blocked",
					"confidence": 0.94,
					"probabilities": {"pass": 0.04, "blocked": 0.94, "error": 0.02}
				},
				"is_blocked_or_challenge": {
					"type": "noul",
					"noul": 0.98
				}
			}
		}`))
	}))
	defer srv.Close()

	judge, err := NewJevJudge(JevConfig{
		APIKey:   testAPIKey,
		Model:    testModel,
		BaseURL:  srv.URL,
		Timeout:  2 * time.Second,
		DailyCap: 100,
	})
	if err != nil {
		t.Fatalf("NewJevJudge error: %v", err)
	}

	decision, err := judge.Judge(context.Background(), Input{
		TargetURL:         "https://user:pass@example.com/page?token=signed_secret#frag_secret",
		FinalURL:          "https://example.com/final?session=leakme#hash",
		HTTPStatus:        200,
		Title:             "Hold on",
		ContentType:       "text/html",
		BodyBytes:         800,
		VisibleTextSample: "Short page text",
		HeadersSubset: map[string]string{
			"server":        "cloudflare",
			"Location":      "https://login.example.com/auth?code=secretcode#tok",
			"Cookie":        "session=supersecret",
			"Authorization": "Bearer leakme",
			"Set-Cookie":    "sid=secret",
		},
	}, "Short page text")
	if err != nil {
		t.Fatalf("Judge error: %v", err)
	}

	if capturedAuth != "Bearer "+testAPIKey {
		t.Fatalf("Authorization header = %q, want %q", capturedAuth, "Bearer "+testAPIKey)
	}
	if capturedBody.Model != testModel {
		t.Errorf("request model = %q, want %q", capturedBody.Model, testModel)
	}
	if capturedBody.State.TargetURL != "https://example.com/page" {
		t.Errorf("request state target_url = %q, want %q (userinfo/query/fragment stripped)", capturedBody.State.TargetURL, "https://example.com/page")
	}
	if capturedBody.State.FinalURL != "https://example.com/final" {
		t.Errorf("request state final_url = %q, want %q", capturedBody.State.FinalURL, "https://example.com/final")
	}
	if capturedBody.State.HeadersSubset["location"] != "https://login.example.com/auth" {
		t.Errorf("location header = %q, want %q", capturedBody.State.HeadersSubset["location"], "https://login.example.com/auth")
	}
	if _, leaked := capturedBody.State.HeadersSubset["cookie"]; leaked {
		t.Errorf("sensitive cookie header was forwarded to judge")
	}
	if _, leaked := capturedBody.State.HeadersSubset["authorization"]; leaked {
		t.Errorf("sensitive authorization header was forwarded to judge")
	}
	if _, leaked := capturedBody.State.HeadersSubset["set-cookie"]; leaked {
		t.Errorf("sensitive set-cookie header was forwarded to judge")
	}
	if capturedBody.State.HeadersSubset["server"] != "cloudflare" {
		t.Errorf("safe server header = %q, want cloudflare", capturedBody.State.HeadersSubset["server"])
	}
	if q, ok := capturedBody.Questions["verdict"]; !ok || q.Type != "choice" || q.Instructions == "" || len(q.Criteria) != 3 {
		t.Errorf("verdict question malformed: %+v", q)
	}
	if q, ok := capturedBody.Questions["is_blocked_or_challenge"]; !ok || q.Type != "noul" || q.Instructions == "" {
		t.Errorf("is_blocked_or_challenge question malformed: %+v", q)
	}

	if decision.Verdict != VerdictBlocked {
		t.Errorf("Verdict = %q, want %q", decision.Verdict, VerdictBlocked)
	}
	if decision.Reason != "jev_classified_blocked" {
		t.Errorf("Reason = %q, want jev_classified_blocked", decision.Reason)
	}
	if decision.Model != testModel {
		t.Errorf("Model = %q, want %q", decision.Model, testModel)
	}
	if decision.Confidence == nil || *decision.Confidence != 0.94 {
		t.Errorf("Confidence = %v, want 0.94", decision.Confidence)
	}
	if decision.IsBlockedOrChallenge == nil || !*decision.IsBlockedOrChallenge {
		t.Errorf("IsBlockedOrChallenge = %v, want true", decision.IsBlockedOrChallenge)
	}
}

func TestJevJudgeProbabilitiesFallbackAndStringNoul(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"answers": {
				"verdict": {
					"choice": "pass",
					"probabilities": {"pass": 0.87, "blocked": 0.10, "error": 0.03}
				},
				"is_blocked_or_challenge": {
					"noul": "no"
				}
			}
		}`))
	}))
	defer srv.Close()

	judge, err := NewJevJudge(JevConfig{APIKey: "ts_key", Model: "jev-1.14.0", BaseURL: srv.URL})
	if err != nil {
		t.Fatalf("NewJevJudge error: %v", err)
	}
	decision, err := judge.Judge(context.Background(), Input{TargetURL: "https://example.com", HTTPStatus: 200}, "Hello")
	if err != nil {
		t.Fatalf("Judge error: %v", err)
	}
	if decision.Verdict != VerdictPass {
		t.Fatalf("Verdict = %q, want pass", decision.Verdict)
	}
	if decision.Confidence == nil || *decision.Confidence != 0.87 {
		t.Fatalf("Confidence = %v, want 0.87", decision.Confidence)
	}
	if decision.IsBlockedOrChallenge == nil || *decision.IsBlockedOrChallenge {
		t.Fatalf("IsBlockedOrChallenge = %v, want false", decision.IsBlockedOrChallenge)
	}
}

func TestJevJudgeRejectsRedirectsAndNeverForwardsBearer(t *testing.T) {
	var redirectTargetHit atomic.Int32
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectTargetHit.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer targetSrv.Close()

	redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetSrv.URL+"/steal", http.StatusFound)
	}))
	defer redirectSrv.Close()

	judge, err := NewJevJudge(JevConfig{
		APIKey:  "ts_super_secret_key",
		Model:   "jev-1.14.0",
		BaseURL: redirectSrv.URL,
		HTTPClient: &http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error { return nil },
		},
	})
	if err != nil {
		t.Fatalf("NewJevJudge error: %v", err)
	}

	_, err = judge.Judge(context.Background(), Input{TargetURL: "https://example.com", HTTPStatus: 200}, "Short")
	if !errors.Is(err, ErrRedirectsDisabled) {
		t.Fatalf("Judge error = %v, want ErrRedirectsDisabled", err)
	}
	if redirectTargetHit.Load() != 0 {
		t.Fatalf("redirect target was contacted %d times; Bearer token must never be forwarded", redirectTargetHit.Load())
	}
}

func TestJevJudgeNon200ErrorRedactsBodyAndAPIKey(t *testing.T) {
	const apiKey = "ts_super_secret_token_999"
	const upstreamLeak = "internal stack trace with sensitive payload " + apiKey

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(upstreamLeak))
	}))
	defer srv.Close()

	judge, err := NewJevJudge(JevConfig{
		APIKey:  apiKey,
		Model:   "jev-1.14.0",
		BaseURL: srv.URL,
	})
	if err != nil {
		t.Fatalf("NewJevJudge error: %v", err)
	}

	_, err = judge.Judge(context.Background(), Input{TargetURL: "https://example.com", HTTPStatus: 200}, "Short")
	if err == nil {
		t.Fatal("expected error for HTTP 500 response")
	}
	if !strings.Contains(err.Error(), "HTTP 500") {
		t.Errorf("error = %q, want HTTP 500 mention", err.Error())
	}
	if strings.Contains(err.Error(), apiKey) || strings.Contains(err.Error(), "stack trace") {
		t.Fatalf("error leaked upstream body or API key: %q", err.Error())
	}
}

func TestJevJudgeDailyBudgetCapAndUTCDayRollover(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"answers":{"verdict":{"choice":"pass","confidence":0.9}}}`))
	}))
	defer srv.Close()

	var clockMu sync.Mutex
	currentTime := time.Date(2026, 12, 6, 23, 59, 0, 0, time.UTC)

	judge, err := NewJevJudge(JevConfig{
		APIKey:   "ts_key",
		Model:    "jev-1.14.0",
		BaseURL:  srv.URL,
		DailyCap: 2,
		Now: func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return currentTime
		},
	})
	if err != nil {
		t.Fatalf("NewJevJudge error: %v", err)
	}

	input := Input{TargetURL: "https://example.com", HTTPStatus: 200}

	// Calls 1 and 2 succeed.
	for i := 0; i < 2; i++ {
		if _, err := judge.Judge(context.Background(), input, "Short"); err != nil {
			t.Fatalf("call %d unexpected error: %v", i+1, err)
		}
	}

	// Call 3 exceeds daily cap without hitting upstream server.
	if _, err := judge.Judge(context.Background(), input, "Short"); !errors.Is(err, ErrDailyBudgetExceeded) {
		t.Fatalf("call 3 error = %v, want ErrDailyBudgetExceeded", err)
	}
	if hits.Load() != 2 {
		t.Fatalf("upstream hits = %d, want 2", hits.Load())
	}

	// Advance clock across UTC midnight -> budget resets cleanly.
	clockMu.Lock()
	currentTime = time.Date(2026, 12, 7, 0, 0, 1, 0, time.UTC)
	clockMu.Unlock()

	if _, err := judge.Judge(context.Background(), input, "Short"); err != nil {
		t.Fatalf("call after UTC rollover failed: %v", err)
	}
	if hits.Load() != 3 {
		t.Fatalf("upstream hits after rollover = %d, want 3", hits.Load())
	}
	used, capVal, day := judge.DailyUsage()
	if used != 1 || capVal != 2 || day != "2026-12-07" {
		t.Fatalf("DailyUsage() = (%d, %d, %q), want (1, 2, \"2026-12-07\")", used, capVal, day)
	}

	// Backward clock step across UTC midnight must NOT replenish already-exhausted 2026-12-06 budget.
	clockMu.Lock()
	currentTime = time.Date(2026, 12, 6, 23, 59, 30, 0, time.UTC)
	clockMu.Unlock()

	if _, err := judge.Judge(context.Background(), input, "Short"); !errors.Is(err, ErrDailyBudgetExceeded) {
		t.Fatalf("call after backward clock step error = %v, want ErrDailyBudgetExceeded", err)
	}
	if hits.Load() != 3 {
		t.Fatalf("upstream hits after backward clock step = %d, want 3", hits.Load())
	}
}

func TestJevJudgeConcurrentBudgetSafety(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"answers":{"verdict":{"choice":"pass","confidence":0.9}}}`))
	}))
	defer srv.Close()

	judge, err := NewJevJudge(JevConfig{
		APIKey:   "ts_key",
		Model:    "jev-1.14.0",
		BaseURL:  srv.URL,
		DailyCap: 5,
	})
	if err != nil {
		t.Fatalf("NewJevJudge error: %v", err)
	}

	var wg sync.WaitGroup
	var succeeded atomic.Int32
	var capped atomic.Int32

	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, callErr := judge.Judge(context.Background(), Input{TargetURL: "https://example.com", HTTPStatus: 200}, "Short")
			if callErr == nil {
				succeeded.Add(1)
			} else if errors.Is(callErr, ErrDailyBudgetExceeded) {
				capped.Add(1)
			} else {
				t.Errorf("unexpected error: %v", callErr)
			}
		}()
	}
	wg.Wait()

	if succeeded.Load() != 5 || capped.Load() != 11 || hits.Load() != 5 {
		t.Fatalf("succeeded=%d capped=%d hits=%d, want 5, 11, 5", succeeded.Load(), capped.Load(), hits.Load())
	}
}

func TestJevJudgeRejectsOversizedResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(strings.Repeat(" ", maxJevResponseBytes+64)))
	}))
	defer srv.Close()

	judge, err := NewJevJudge(JevConfig{APIKey: "ts_key", Model: "jev-1.14.0", BaseURL: srv.URL})
	if err != nil {
		t.Fatalf("NewJevJudge error: %v", err)
	}

	_, err = judge.Judge(context.Background(), Input{TargetURL: "https://example.com", HTTPStatus: 200}, "Short")
	if err == nil || !strings.Contains(err.Error(), "exceeded") {
		t.Fatalf("expected oversized response error, got %v", err)
	}
}

type stubRoundTripper func(*http.Request) (*http.Response, error)

func (f stubRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestJevJudgeTransportErrorOmitsRawUpstreamText(t *testing.T) {
	judge, err := NewJevJudge(JevConfig{
		APIKey:  "ts_secret_key",
		Model:   "jev-1.14.0",
		BaseURL: "https://api.typesafe.ai/v1/systemone",
		HTTPClient: &http.Client{
			Transport: stubRoundTripper(func(*http.Request) (*http.Response, error) {
				return nil, errors.New("malformed HTTP response \"upstream_sensitive_banner_leak\"")
			}),
		},
	})
	if err != nil {
		t.Fatalf("NewJevJudge error: %v", err)
	}

	_, err = judge.Judge(context.Background(), Input{TargetURL: "https://example.com", HTTPStatus: 200}, "Short")
	if err == nil {
		t.Fatal("expected transport error, got nil")
	}
	if err.Error() != "jev request failed" {
		t.Fatalf("transport error = %q, want fixed %q", err.Error(), "jev request failed")
	}
}

func TestSanitizeStateURLRedactionFixtures(t *testing.T) {
	longUser := strings.Repeat("secretcred", 70) // 700 chars > 500-rune cap before '@'
	tests := []struct {
		name          string
		in            string
		allowRelative bool
		want          string
	}{
		{"strips userinfo query fragment", "https://user:pass@example.com/items?sig=secret#frag", false, "https://example.com/items"},
		{"strips query only", "http://example.com/login?token=abc", false, "http://example.com/login"},
		{"long username over 500 runes never leaks as host", "https://" + longUser + ":pass@example.com/page?tok=1", false, "https://example.com/page"},
		{"rejects scheme-less URL for target/final", "/relative/path?code=secret#hash", false, ""},
		{"allows relative Location header with query stripped", "/relative/path?code=secret#hash", true, "/relative/path"},
		{"rejects invalid URL with control char", "https://bad host\x00://invalid:port", false, ""},
		{"rejects javascript scheme", "javascript:alert(1)", false, ""},
		{"rejects opaque string", "not-a-valid-url-with-secret-token", true, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := sanitizeStateURL(tc.in, tc.allowRelative); got != tc.want {
				t.Errorf("sanitizeStateURL(%q, %v) = %q, want %q", tc.in, tc.allowRelative, got, tc.want)
			}
		})
	}
}

func TestFilterSafeHeadersDeterministicAcrossCaseDuplicates(t *testing.T) {
	raw := map[string]string{
		"CF-Mitigated": "challenge",
		"cf-mitigated": "",
		"Server":       "cloudflare",
		"server":       "nginx",
		"Location":     "https://user:pass@example.com/auth?token=secret#frag",
		"location":     "/login?code=secret",
		"Cookie":       "sid=supersecret",
	}
	first := filterSafeHeaders(raw)
	if first["server"] != "cloudflare, nginx" {
		t.Fatalf("server = %q, want %q", first["server"], "cloudflare, nginx")
	}
	if first["cf-mitigated"] != "challenge" {
		t.Fatalf("cf-mitigated = %q, want challenge", first["cf-mitigated"])
	}
	if _, leaked := first["cookie"]; leaked {
		t.Fatalf("cookie header leaked into safe headers")
	}
	for range 50 {
		got := filterSafeHeaders(raw)
		if got["server"] != first["server"] || got["cf-mitigated"] != first["cf-mitigated"] || got["location"] != first["location"] {
			t.Fatalf("non-deterministic filterSafeHeaders: got %+v, want %+v", got, first)
		}
	}
}

func TestJevJudgePruningNeverRestoresExhaustedPastDay(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"answers":{"verdict":{"choice":"pass","confidence":0.9}}}`))
	}))
	defer srv.Close()

	var clockMu sync.Mutex
	currentTime := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

	judge, err := NewJevJudge(JevConfig{
		APIKey:   "ts_key",
		Model:    "jev-1.14.0",
		BaseURL:  srv.URL,
		DailyCap: 1,
		Now: func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return currentTime
		},
	})
	if err != nil {
		t.Fatalf("NewJevJudge error: %v", err)
	}

	input := Input{TargetURL: "https://example.com", HTTPStatus: 200}

	// Exhaust Jan 1..14, then trigger pruning on Jan 16.
	for day := 1; day <= 14; day++ {
		clockMu.Lock()
		currentTime = time.Date(2026, 1, day, 12, 0, 0, 0, time.UTC)
		clockMu.Unlock()
		if _, err := judge.Judge(context.Background(), input, "Short"); err != nil {
			t.Fatalf("day %d call failed: %v", day, err)
		}
	}
	clockMu.Lock()
	currentTime = time.Date(2026, 1, 16, 12, 0, 0, 0, time.UTC)
	clockMu.Unlock()
	if _, err := judge.Judge(context.Background(), input, "Short"); err != nil {
		t.Fatalf("day 16 call failed: %v", err)
	}

	// Clock rollback back to pruned Jan 1 must still be rejected.
	clockMu.Lock()
	currentTime = time.Date(2026, 1, 1, 13, 0, 0, 0, time.UTC)
	clockMu.Unlock()
	if _, err := judge.Judge(context.Background(), input, "Short"); !errors.Is(err, ErrDailyBudgetExceeded) {
		t.Fatalf("rollback to pruned Jan 1 error = %v, want ErrDailyBudgetExceeded", err)
	}
}

func TestBuildJevRequestExtendedStateAndTightenedCriteria(t *testing.T) {
	longText := strings.Repeat("alpha beta gamma delta ", 40) // > 500 runes
	req := buildJevRequest("jev-1.14.0", Input{
		TargetURL:         "https://shop.example.com/item",
		FinalURL:          "https://shop.example.com/item",
		HTTPStatus:        200,
		Title:             "Shop",
		ContentType:       "text/html",
		BodyBytes:         10000,
		VisibleTextSample: longText,
		Tier1Reason:       "low_text_ratio_ambiguous",
		EvidenceQuality:   EvidenceDegradedSparse,
	}, "")

	if req.State.VisibleTextChars <= DefaultVisibleTextMaxRunes {
		t.Fatalf("VisibleTextChars = %d, want uncapped count > %d", req.State.VisibleTextChars, DefaultVisibleTextMaxRunes)
	}
	if req.State.VisibleTextRatio == nil || *req.State.VisibleTextRatio <= 0 {
		t.Fatalf("VisibleTextRatio = %v, want positive ratio when body_bytes > 0", req.State.VisibleTextRatio)
	}
	if req.State.Tier1Reason != "low_text_ratio_ambiguous" {
		t.Errorf("Tier1Reason = %q, want low_text_ratio_ambiguous", req.State.Tier1Reason)
	}
	if req.State.EvidenceQuality != string(EvidenceDegradedSparse) {
		t.Errorf("EvidenceQuality = %q, want %q", req.State.EvidenceQuality, EvidenceDegradedSparse)
	}

	verdictQ := req.Questions["verdict"]
	blockedCriteria := strings.ToLower(verdictQ.Criteria[string(VerdictBlocked)])
	for _, want := range []string{"continue shopping", "verify device", "login/consent", "degraded_blank", "degraded_empty_body", "prove your humanity"} {
		if !strings.Contains(blockedCriteria, want) {
			t.Errorf("Jev blocked criteria missing %q: %s", want, verdictQ.Criteria[string(VerdictBlocked)])
		}
	}
	passCriteria := strings.ToLower(verdictQ.Criteria[string(VerdictPass)])
	for _, want := range []string{"private subreddit", "private/restricted/banned"} {
		if !strings.Contains(passCriteria, want) {
			t.Errorf("Jev pass criteria missing %q: %s", want, verdictQ.Criteria[string(VerdictPass)])
		}
	}
	noulInstr := strings.ToLower(req.Questions["is_blocked_or_challenge"].Instructions)
	if !strings.Contains(noulInstr, "private/restricted/banned") {
		t.Errorf("Jev is_blocked_or_challenge instructions missing private/restricted/banned guidance: %s", req.Questions["is_blocked_or_challenge"].Instructions)
	}

	// Verify body_bytes == 0 omits visible_text_ratio and empty text sets visible_text_chars == 0.
	emptyReq := buildJevRequest("jev-1.14.0", Input{
		TargetURL:  "https://empty.example.com/",
		HTTPStatus: 200,
		BodyBytes:  0,
	}, "")
	if emptyReq.State.VisibleTextChars != 0 {
		t.Errorf("empty VisibleTextChars = %d, want 0", emptyReq.State.VisibleTextChars)
	}
	if emptyReq.State.VisibleTextRatio != nil {
		t.Errorf("empty VisibleTextRatio = %v, want nil when body_bytes == 0", emptyReq.State.VisibleTextRatio)
	}
	if emptyReq.State.EvidenceQuality != string(EvidenceNoScreenshot) {
		t.Errorf("empty EvidenceQuality = %q, want %q", emptyReq.State.EvidenceQuality, EvidenceNoScreenshot)
	}
}

func TestJevJudgeTracksExplicitZeroConfidence(t *testing.T) {
	t.Run("explicit confidence 0.0 sets HasConfidence true", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"answers": {
					"verdict": {"choice": "pass", "confidence": 0.0},
					"is_blocked_or_challenge": {"noul": false}
				}
			}`))
		}))
		defer srv.Close()

		judge, err := NewJevJudge(JevConfig{APIKey: "ts_key", Model: "jev-1.14.0", BaseURL: srv.URL})
		if err != nil {
			t.Fatalf("NewJevJudge: %v", err)
		}
		decision, err := judge.Judge(context.Background(), Input{TargetURL: "https://example.com", HTTPStatus: 200}, "Hello")
		if err != nil {
			t.Fatalf("Judge: %v", err)
		}
		if !decision.HasConfidence {
			t.Fatal("HasConfidence = false, want true for explicit confidence 0.0")
		}
		if decision.Confidence == nil || *decision.Confidence != 0.0 {
			t.Fatalf("Confidence = %v, want 0.0", decision.Confidence)
		}
	})

	t.Run("omitted confidence leaves HasConfidence false", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"answers":{"verdict":{"choice":"pass"}}}`))
		}))
		defer srv.Close()

		judge, err := NewJevJudge(JevConfig{APIKey: "ts_key", Model: "jev-1.14.0", BaseURL: srv.URL})
		if err != nil {
			t.Fatalf("NewJevJudge: %v", err)
		}
		decision, err := judge.Judge(context.Background(), Input{TargetURL: "https://example.com", HTTPStatus: 200}, "Hello")
		if err != nil {
			t.Fatalf("Judge: %v", err)
		}
		if decision.HasConfidence || decision.Confidence != nil {
			t.Fatalf("got (HasConfidence=%v, Confidence=%v), want (false, nil)", decision.HasConfidence, decision.Confidence)
		}
	})
}
