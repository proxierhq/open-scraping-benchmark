package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/proxierhq/open-scraping-benchmark/internal/db"
	"github.com/proxierhq/open-scraping-benchmark/internal/metrics"
	"github.com/proxierhq/open-scraping-benchmark/internal/runner"
	"github.com/proxierhq/open-scraping-benchmark/internal/ssrf"
)

func (s *server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *server) handleLeaderboard(w http.ResponseWriter, r *http.Request) {
	category := strings.TrimSpace(r.URL.Query().Get("category"))
	antiBot := strings.TrimSpace(r.URL.Query().Get("anti_bot"))

	resp := LeaderboardResponse{
		RunType:         "daily",
		Category:        category,
		AntiBot:         antiBot,
		RunnerLocation:  s.opts.RunnerLocation,
		JudgeMode:       s.opts.JudgeMode,
		RankingCriteria: append([]string(nil), metrics.RankingCriteria...),
		Contenders:      []LeaderboardEntry{},
	}

	switch {
	case s.opts.BenchStore != nil:
		board, err := s.opts.BenchStore.LatestDailyLeaderboard(r.Context(), category, antiBot)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to load leaderboard")
			return
		}
		if board != nil {
			runID := board.RunID
			resp.RunID = &runID
			resp.CompletedAt = board.CompletedAt
			if board.RunnerLocation != "" {
				resp.RunnerLocation = board.RunnerLocation
			}
			if board.JudgeMode != "" {
				resp.JudgeMode = board.JudgeMode
			}
			entries := make([]LeaderboardEntry, 0, len(board.Rows))
			for _, row := range board.Rows {
				entries = append(entries, LeaderboardEntry{
					ContenderRollup:     row.ContenderRollup,
					DisplayName:         row.DisplayName,
					Kind:                row.Kind,
					Language:            row.Language,
					DefaultMode:         row.DefaultMode,
					Headed:              row.Headed,
					SupportsScreenshots: row.SupportsScreenshots,
					MemoryScope:         row.MemoryScope,
					License:             row.License,
					RepoURL:             row.RepoURL,
					VersionPin:          row.VersionPin,
					Notes:               row.Notes,
				})
			}
			slices.SortFunc(entries, func(a, b LeaderboardEntry) int {
				return metrics.CompareRollups(a.ContenderRollup, b.ContenderRollup)
			})
			resp.Contenders = entries
		}

	case s.opts.Store != nil:
		snap, err := s.opts.Store.LatestDailyLeaderboard(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to load leaderboard")
			return
		}
		if snap != nil {
			runID := snap.RunID
			resp.RunID = &runID
			resp.CompletedAt = snap.CompletedAt
			if snap.RunnerLocation != "" {
				resp.RunnerLocation = snap.RunnerLocation
			}
			if snap.JudgeMode != "" {
				resp.JudgeMode = snap.JudgeMode
			}
			if len(snap.Entries) > 0 {
				entries := make([]LeaderboardEntry, len(snap.Entries))
				copy(entries, snap.Entries)
				slices.SortFunc(entries, func(a, b LeaderboardEntry) int {
					return metrics.CompareRollups(a.ContenderRollup, b.ContenderRollup)
				})
				resp.Contenders = entries
			}
		}
	}

	writeJSON(w, http.StatusOK, resp)
}

func (s *server) handleHistory(w http.ResponseWriter, r *http.Request) {
	days := 30
	if rawDays := strings.TrimSpace(r.URL.Query().Get("days")); rawDays != "" {
		parsed, err := strconv.Atoi(rawDays)
		if err != nil || parsed < 1 || parsed > 365 {
			writeError(w, http.StatusBadRequest, "days must be an integer between 1 and 365")
			return
		}
		days = parsed
	}
	category := strings.TrimSpace(r.URL.Query().Get("category"))
	antiBot := strings.TrimSpace(r.URL.Query().Get("anti_bot"))

	runs := []db.DailyHistoryRun{}
	if s.opts.BenchStore != nil {
		var err error
		runs, err = s.opts.BenchStore.DailyHistory(r.Context(), days, category, antiBot)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to load benchmark history")
			return
		}
		if runs == nil {
			runs = []db.DailyHistoryRun{}
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"days":     days,
		"category": category,
		"anti_bot": antiBot,
		"runs":     runs,
	})
}

func (s *server) handleDomainMatrix(w http.ResponseWriter, r *http.Request) {
	if s.opts.BenchStore == nil {
		writeError(w, http.StatusServiceUnavailable, "benchmark store unavailable")
		return
	}
	domain := strings.TrimSpace(r.PathValue("domain"))
	if domain == "" {
		writeError(w, http.StatusBadRequest, "domain is required")
		return
	}

	matrix, err := s.opts.BenchStore.DomainMatrix(r.Context(), domain)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			writeError(w, http.StatusNotFound, "domain not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load domain matrix")
		return
	}

	writeJSON(w, http.StatusOK, matrix)
}

type createLiveTestRequest struct {
	URL            string `json:"url"`
	TurnstileToken string `json:"turnstile_token"`
}

type liveTestCreatedResponse struct {
	RunID          string `json:"run_id"`
	Status         string `json:"status"`
	NormalizedHost string `json:"normalized_host"`
	TargetURL      string `json:"target_url"`
	Cached         bool   `json:"cached"`
	EventsURL      string `json:"events_url"`
}

func (s *server) handleCreateLiveTest(w http.ResponseWriter, r *http.Request) {
	if s.opts.BenchStore == nil {
		writeError(w, http.StatusServiceUnavailable, "benchmark store unavailable")
		return
	}

	var req createLiveTestRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.URL) == "" {
		writeError(w, http.StatusBadRequest, "url is required")
		return
	}

	clientIP := ExtractClientIP(r, s.opts.TrustProxyHeaders)

	// 1. Cloudflare Turnstile verification (fail closed).
	if s.opts.Turnstile == nil {
		writeError(w, http.StatusServiceUnavailable, "turnstile verification is not configured")
		return
	}
	ok, err := s.opts.Turnstile.Verify(r.Context(), req.TurnstileToken, clientIP)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "turnstile verification temporarily unavailable")
		return
	}
	if !ok {
		writeError(w, http.StatusForbidden, "turnstile verification failed")
		return
	}

	// 2. Sliding-window per-IP rate limit.
	if s.opts.RateLimiter != nil {
		allowed, retryAfter := s.opts.RateLimiter.Allow(clientIP)
		if !allowed {
			secs := int(math.Ceil(retryAfter.Seconds()))
			if secs < 1 {
				secs = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(secs))
			writeError(w, http.StatusTooManyRequests, "rate limit exceeded; please retry later")
			return
		}
	}

	// 3. Full SSRF URL normalization + restricted TLD (.gov/.mil) + blocklist + post-DNS IP check.
	validator := s.opts.Validator
	if validator == nil {
		writeError(w, http.StatusServiceUnavailable, "target validator is not configured")
		return
	}
	target, _, err := validator.ValidateURL(r.Context(), req.URL)
	if err != nil {
		status, msg := mapSSRFError(err)
		writeError(w, status, msg)
		return
	}

	// 4. 24h normalized-host cache check.
	cacheSince := s.now().UTC().Add(-time.Duration(s.opts.LiveTestHostCacheHours) * time.Hour)
	cachedRun, err := s.opts.BenchStore.FindRecentLiveRun(r.Context(), target.Host, cacheSince)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to check live test cache")
		return
	}
	if cachedRun != nil {
		targetURL := target.URL
		if cachedRun.TargetURL != nil && *cachedRun.TargetURL != "" {
			targetURL = *cachedRun.TargetURL
		}
		writeJSON(w, http.StatusOK, liveTestCreatedResponse{
			RunID:          cachedRun.ID,
			Status:         cachedRun.Status,
			NormalizedHost: target.Host,
			TargetURL:      targetURL,
			Cached:         true,
			EventsURL:      fmt.Sprintf("/api/v1/live-tests/%s/events", cachedRun.ID),
		})
		return
	}

	// 5. Global active live concurrency cap.
	activeCount, err := s.opts.BenchStore.CountActiveLiveRuns(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to check active live test capacity")
		return
	}
	if activeCount >= s.opts.LiveTestMaxConcurrent {
		writeError(w, http.StatusTooManyRequests, "live test capacity reached; please retry shortly")
		return
	}

	// 6. Atomically create live run + enqueue live job.
	targetURL := target.URL
	normHost := target.Host
	run, _, err := s.opts.BenchStore.CreateRunAndEnqueueJob(r.Context(), db.Run{
		RunType:        "live",
		Status:         "queued",
		RunnerLocation: s.opts.RunnerLocation,
		JudgeMode:      s.opts.JudgeMode,
		TargetURL:      &targetURL,
		NormalizedHost: &normHost,
	}, map[string]any{
		"target_url":      targetURL,
		"normalized_host": normHost,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to enqueue live test")
		return
	}

	writeJSON(w, http.StatusAccepted, liveTestCreatedResponse{
		RunID:          run.ID,
		Status:         run.Status,
		NormalizedHost: normHost,
		TargetURL:      targetURL,
		Cached:         false,
		EventsURL:      fmt.Sprintf("/api/v1/live-tests/%s/events", run.ID),
	})
}

func (s *server) handleGetLiveTest(w http.ResponseWriter, r *http.Request) {
	if s.opts.BenchStore == nil {
		writeError(w, http.StatusServiceUnavailable, "benchmark store unavailable")
		return
	}
	runID := strings.TrimSpace(r.PathValue("id"))
	run, err := s.opts.BenchStore.GetRun(r.Context(), runID)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			writeError(w, http.StatusNotFound, "live test not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load live test")
		return
	}
	if run.RunType != "live" {
		writeError(w, http.StatusNotFound, "live test not found")
		return
	}

	attempts, err := s.opts.BenchStore.ListPublicAttemptsByRun(r.Context(), run.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load live test attempts")
		return
	}
	if attempts == nil {
		attempts = []db.PublicAttempt{}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"run_id":          run.ID,
		"status":          run.Status,
		"target_url":      run.TargetURL,
		"normalized_host": run.NormalizedHost,
		"runner_location": run.RunnerLocation,
		"judge_mode":      run.JudgeMode,
		"started_at":      run.StartedAt,
		"completed_at":    run.CompletedAt,
		"created_at":      run.CreatedAt,
		"attempts":        attempts,
	})
}

func (s *server) handleLiveTestEvents(w http.ResponseWriter, r *http.Request) {
	if s.opts.BenchStore == nil {
		writeError(w, http.StatusServiceUnavailable, "benchmark store unavailable")
		return
	}
	runID := strings.TrimSpace(r.PathValue("id"))
	run, err := s.opts.BenchStore.GetRun(r.Context(), runID)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			writeError(w, http.StatusNotFound, "live test not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load live test")
		return
	}
	if run.RunType != "live" {
		writeError(w, http.StatusNotFound, "live test not found")
		return
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}

	// Disable per-request write deadline on long-lived SSE streams while keeping
	// strict WriteTimeout on normal JSON endpoints.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})

	// Subscribe BEFORE replaying DB attempts so no events emitted between the
	// snapshot read and live tailing can be lost.
	var (
		eventCh     <-chan runner.Event
		unsubscribe = func() {}
	)
	if s.opts.Events != nil {
		eventCh, unsubscribe = s.opts.Events.Subscribe(run.ID)
		defer unsubscribe()
	}

	attempts, err := s.opts.BenchStore.ListPublicAttemptsByRun(r.Context(), run.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load live test attempts")
		return
	}
	// Re-fetch run state after subscribing to avoid missing a terminal transition.
	if latestRun, latestErr := s.opts.BenchStore.GetRun(r.Context(), run.ID); latestErr == nil && latestRun != nil {
		run = latestRun
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	seenAttemptIDs := make(map[int64]struct{}, len(attempts))
	for _, att := range attempts {
		seenAttemptIDs[att.ID] = struct{}{}
		if err := writeSSEEvent(w, runner.EventTypeAttempt, att); err != nil {
			return
		}
	}
	flusher.Flush()

	if run.Status == "completed" || run.Status == "failed" || eventCh == nil {
		_ = writeSSEEvent(w, runner.EventTypeDone, runner.DonePayload{
			RunID:       run.ID,
			Status:      run.Status,
			CompletedAt: run.CompletedAt,
		})
		flusher.Flush()
		return
	}

	heartbeat := time.NewTicker(s.opts.SSEHeartbeatInterval)
	defer heartbeat.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-heartbeat.C:
			if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil {
				return
			}
			flusher.Flush()
		case ev := <-eventCh:
			switch ev.Type {
			case runner.EventTypeAttempt:
				if ev.Attempt == nil {
					continue
				}
				if _, dup := seenAttemptIDs[ev.Attempt.ID]; dup {
					continue
				}
				seenAttemptIDs[ev.Attempt.ID] = struct{}{}
				if err := writeSSEEvent(w, runner.EventTypeAttempt, ev.Attempt); err != nil {
					return
				}
				flusher.Flush()
			case runner.EventTypeDone:
				done := runner.DonePayload{RunID: run.ID, Status: "completed"}
				if ev.Done != nil {
					done = *ev.Done
				}
				_ = writeSSEEvent(w, runner.EventTypeDone, done)
				flusher.Flush()
				return
			}
		}
	}
}

func writeSSEEvent(w http.ResponseWriter, eventName string, payload any) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", eventName, data)
	return err
}

type createFlagRequest struct {
	AttemptID      int64   `json:"attempt_id"`
	Reason         string  `json:"reason"`
	Note           *string `json:"note"`
	TurnstileToken string  `json:"turnstile_token"`
}

func (s *server) handleCreateFlag(w http.ResponseWriter, r *http.Request) {
	if s.opts.BenchStore == nil {
		writeError(w, http.StatusServiceUnavailable, "benchmark store unavailable")
		return
	}

	var req createFlagRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	clientIP := ExtractClientIP(r, s.opts.TrustProxyHeaders)
	if s.opts.Turnstile == nil {
		writeError(w, http.StatusServiceUnavailable, "turnstile verification is not configured")
		return
	}
	ok, err := s.opts.Turnstile.Verify(r.Context(), req.TurnstileToken, clientIP)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "turnstile verification temporarily unavailable")
		return
	}
	if !ok {
		writeError(w, http.StatusForbidden, "turnstile verification failed")
		return
	}

	if req.AttemptID <= 0 {
		writeError(w, http.StatusBadRequest, "attempt_id must be positive")
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if !db.ValidFlagReason(reason) {
		writeError(w, http.StatusBadRequest, "reason must be one of false_positive, false_negative, or broken_page")
		return
	}
	if req.Note != nil && utf8.RuneCountInString(strings.TrimSpace(*req.Note)) > db.MaxFlagNoteRunes {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("note must be at most %d characters", db.MaxFlagNoteRunes))
		return
	}

	flag, err := s.opts.BenchStore.CreateFlagAndPinScreenshot(r.Context(), req.AttemptID, reason, req.Note)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			writeError(w, http.StatusNotFound, "attempt not found")
			return
		}
		if errors.Is(err, db.ErrInvalidInput) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to create flagged verdict")
		return
	}

	writeJSON(w, http.StatusCreated, flag)
}

func mapSSRFError(err error) (int, string) {
	switch {
	case errors.Is(err, ssrf.ErrBlocklistedDomain):
		return http.StatusForbidden, "target domain is blocklisted"
	case errors.Is(err, ssrf.ErrRestrictedDomain):
		return http.StatusForbidden, "target domain is restricted"
	case errors.Is(err, ssrf.ErrDisallowedIP):
		return http.StatusForbidden, "target resolves to a disallowed IP address"
	case errors.Is(err, ssrf.ErrDNSResolutionFailed):
		return http.StatusUnprocessableEntity, "target domain could not be resolved"
	case errors.Is(err, ssrf.ErrDisallowedPort):
		return http.StatusBadRequest, "only standard HTTP (80) and HTTPS (443) ports are allowed"
	case errors.Is(err, ssrf.ErrUnsupportedScheme):
		return http.StatusBadRequest, "only http and https URLs are supported"
	case errors.Is(err, ssrf.ErrIPAddressNotAllowed):
		return http.StatusBadRequest, "literal IP addresses are not allowed; provide a public domain name"
	default:
		return http.StatusBadRequest, "invalid target URL"
	}
}
