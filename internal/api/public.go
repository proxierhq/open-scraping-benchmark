package api

import (
	"context"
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
			resp.Contenders = leaderboardEntriesFromRows(board.Rows)
		}
		if activeContenders, listErr := s.opts.BenchStore.ListContenders(r.Context(), true); listErr == nil {
			liveRoster := make([]LiveTestRosterEntry, 0, len(activeContenders))
			for _, c := range activeContenders {
				if c.Enabled && c.LiveTestEnabled {
					liveRoster = append(liveRoster, LiveTestRosterEntry{
						Slug:                c.Slug,
						DisplayName:         c.DisplayName,
						Kind:                c.Kind,
						SupportsScreenshots: c.SupportsScreenshots,
					})
				}
			}
			resp.LiveTestContenders = &liveRoster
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

func (s *server) handleDomains(w http.ResponseWriter, r *http.Request) {
	resp := DomainsResponse{
		Domains:        []db.PublicDomain{},
		Categories:     []string{},
		AntiBotVendors: []string{},
	}

	if s.opts.BenchStore != nil {
		catalog, err := s.opts.BenchStore.ListPublicDomains(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to load domains")
			return
		}
		if catalog != nil {
			if len(catalog.Domains) > 0 {
				resp.Domains = make([]db.PublicDomain, len(catalog.Domains))
				copy(resp.Domains, catalog.Domains)
				for i := range resp.Domains {
					resp.Domains[i].URL = db.SanitizePublicTargetURL(resp.Domains[i].URL)
				}
			}
			if len(catalog.Categories) > 0 {
				resp.Categories = make([]string, len(catalog.Categories))
				copy(resp.Categories, catalog.Categories)
			}
			if len(catalog.AntiBotVendors) > 0 {
				resp.AntiBotVendors = make([]string, len(catalog.AntiBotVendors))
				copy(resp.AntiBotVendors, catalog.AntiBotVendors)
			}
		}
	}

	writeJSON(w, http.StatusOK, resp)
}

func (s *server) handleMatrix(w http.ResponseWriter, r *http.Request) {
	category := strings.TrimSpace(r.URL.Query().Get("category"))
	antiBot := strings.TrimSpace(r.URL.Query().Get("anti_bot"))

	resp := MatrixResponse{
		RunnerLocation: s.opts.RunnerLocation,
		JudgeMode:      s.opts.JudgeMode,
		Category:       category,
		AntiBot:        antiBot,
		Contenders:     []LeaderboardEntry{},
		Domains:        []db.PublicDomain{},
		Cells:          []db.MatrixCell{},
	}

	if s.opts.BenchStore != nil {
		matrix, err := s.opts.BenchStore.LatestDailyMatrix(r.Context(), category, antiBot)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to load matrix")
			return
		}
		if matrix != nil {
			if matrix.RunID != nil && strings.TrimSpace(*matrix.RunID) != "" {
				runID := strings.TrimSpace(*matrix.RunID)
				resp.RunID = &runID
			}
			resp.CompletedAt = matrix.CompletedAt
			if matrix.RunnerLocation != "" {
				resp.RunnerLocation = matrix.RunnerLocation
			}
			if matrix.JudgeMode != "" {
				resp.JudgeMode = matrix.JudgeMode
			}
			resp.Contenders = leaderboardEntriesFromRows(matrix.Contenders)
			if len(matrix.Domains) > 0 {
				resp.Domains = make([]db.PublicDomain, len(matrix.Domains))
				copy(resp.Domains, matrix.Domains)
				for i := range resp.Domains {
					resp.Domains[i].URL = db.SanitizePublicTargetURL(resp.Domains[i].URL)
				}
			}
			if len(matrix.Cells) > 0 {
				cells := make([]db.MatrixCell, len(matrix.Cells))
				copy(cells, matrix.Cells)
				for i := range cells {
					if cells[i].ScreenshotURL == nil && cells[i].ScreenshotID != nil {
						cells[i].ScreenshotURL = db.ScreenshotPath(cells[i].ScreenshotID)
					}
				}
				resp.Cells = cells
			}
		}
	}

	writeJSON(w, http.StatusOK, resp)
}

func leaderboardEntriesFromRows(rows []db.DailyLeaderboardRow) []LeaderboardEntry {
	entries := make([]LeaderboardEntry, 0, len(rows))
	for _, row := range rows {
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
			Enabled:             row.Enabled,
			LiveTestEnabled:     row.LiveTestEnabled,
		})
	}
	slices.SortFunc(entries, func(a, b LeaderboardEntry) int {
		return metrics.CompareRollups(a.ContenderRollup, b.ContenderRollup)
	})
	return entries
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

const maxLiveTestURLBytes = 2048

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
	// Fail closed unless Live Test egress SSRF enforcement is explicitly enabled.
	if !s.opts.LiveTestEgressProtected {
		writeError(w, http.StatusServiceUnavailable, "live test egress SSRF protection is not enabled")
		return
	}

	var req createLiveTestRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	trimmedURL := strings.TrimSpace(req.URL)
	if trimmedURL == "" {
		writeError(w, http.StatusBadRequest, "url is required")
		return
	}
	if len(trimmedURL) > maxLiveTestURLBytes {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("url must be at most %d bytes", maxLiveTestURLBytes))
		return
	}

	clientIP := ExtractClientIP(r, s.opts.TrustedProxyCIDRs, s.opts.TrustCloudflareHeader)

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

	// 4-6. Atomically check 24h normalized-host cache, enforce global active live
	// concurrency cap, and create run + enqueue job inside one Postgres transaction.
	cacheSince := s.now().UTC().Add(-time.Duration(s.opts.LiveTestHostCacheHours) * time.Hour)
	fullTargetURL := target.URL
	normHost := target.Host
	admitted, err := s.opts.BenchStore.AdmitLiveTest(r.Context(), db.AdmitLiveTestParams{
		Run: db.Run{
			RunType:        "live",
			Status:         "queued",
			RunnerLocation: s.opts.RunnerLocation,
			JudgeMode:      s.opts.JudgeMode,
			TargetURL:      &fullTargetURL,
			NormalizedHost: &normHost,
		},
		NormalizedHost: normHost,
		CacheSince:     cacheSince,
		MaxConcurrent:  s.opts.LiveTestMaxConcurrent,
		Payload: map[string]any{
			"target_url":      fullTargetURL,
			"normalized_host": normHost,
		},
	})
	if err != nil {
		if errors.Is(err, db.ErrLiveTestUnavailable) {
			writeError(w, http.StatusServiceUnavailable, "live test temporarily unavailable: no engines enabled")
			return
		}
		if errors.Is(err, db.ErrLiveTestCapacityExceeded) {
			writeError(w, http.StatusTooManyRequests, "live test capacity reached; please retry shortly")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to admit live test")
		return
	}

	publicOrigin := db.PublicOriginURL(fullTargetURL, normHost)
	statusCode := http.StatusAccepted
	if admitted.Cached {
		statusCode = http.StatusOK
	}
	writeJSON(w, statusCode, liveTestCreatedResponse{
		RunID:          admitted.Run.ID,
		Status:         admitted.Run.Status,
		NormalizedHost: normHost,
		TargetURL:      publicOrigin,
		Cached:         admitted.Cached,
		EventsURL:      fmt.Sprintf("/api/v1/live-tests/%s/events", admitted.Run.ID),
	})
}

func (s *server) handleGetLiveTest(w http.ResponseWriter, r *http.Request) {
	if s.opts.BenchStore == nil {
		writeError(w, http.StatusServiceUnavailable, "benchmark store unavailable")
		return
	}
	streamCtx, cancelStream := context.WithCancel(r.Context())
	defer cancelStream()
	if s.opts.ShutdownCtx != nil {
		stop := context.AfterFunc(s.opts.ShutdownCtx, cancelStream)
		defer stop()
	}

	runID := strings.TrimSpace(r.PathValue("id"))
	run, err := s.opts.BenchStore.GetRun(streamCtx, runID)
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

	normHost := ""
	if run.NormalizedHost != nil {
		normHost = *run.NormalizedHost
	}
	rawTarget := ""
	if run.TargetURL != nil {
		rawTarget = *run.TargetURL
	}
	var publicTargetURL *string
	if origin := db.PublicOriginURL(rawTarget, normHost); origin != "" {
		publicTargetURL = &origin
	}

	sanitized := make([]db.PublicAttempt, 0, len(attempts))
	for _, att := range attempts {
		sanitized = append(sanitized, db.SanitizePublicLiveAttempt(att, normHost))
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"run_id":          run.ID,
		"status":          run.Status,
		"target_url":      publicTargetURL,
		"normalized_host": run.NormalizedHost,
		"runner_location": run.RunnerLocation,
		"judge_mode":      run.JudgeMode,
		"started_at":      run.StartedAt,
		"completed_at":    run.CompletedAt,
		"created_at":      run.CreatedAt,
		"attempts":        sanitized,
	})
}

func (s *server) handleLiveTestEvents(w http.ResponseWriter, r *http.Request) {
	if s.opts.BenchStore == nil {
		writeError(w, http.StatusServiceUnavailable, "benchmark store unavailable")
		return
	}
	streamCtx, cancelStream := context.WithCancel(r.Context())
	defer cancelStream()
	if s.opts.ShutdownCtx != nil {
		stop := context.AfterFunc(s.opts.ShutdownCtx, cancelStream)
		defer stop()
	}

	runID := strings.TrimSpace(r.PathValue("id"))
	run, err := s.opts.BenchStore.GetRun(streamCtx, runID)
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

	rc := http.NewResponseController(w)
	writeTimeout := s.opts.SSEWriteTimeout
	if writeTimeout <= 0 {
		writeTimeout = defaultSSEWriteWait
	}
	writeAndFlush := func(fn func() error) error {
		if err := rc.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil && !errors.Is(err, http.ErrNotSupported) {
			return err
		}
		if err := fn(); err != nil {
			return err
		}
		if err := rc.Flush(); err != nil {
			if errors.Is(err, http.ErrNotSupported) {
				flusher.Flush()
				return nil
			}
			return err
		}
		return nil
	}

	normHost := ""
	if run.NormalizedHost != nil {
		normHost = *run.NormalizedHost
	}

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

	initialAttempts, err := s.opts.BenchStore.ListPublicAttemptsByRun(streamCtx, run.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load live test attempts")
		return
	}
	// Re-fetch run state after subscribing to avoid missing a terminal transition.
	if latestRun, latestErr := s.opts.BenchStore.GetRun(streamCtx, run.ID); latestErr == nil && latestRun != nil {
		run = latestRun
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	sentAttemptIDs := make(map[int64]struct{}, len(initialAttempts))
	lastEmittedStatus := ""

	emitStatus := func(statusPayload runner.StatusPayload) error {
		if statusPayload.Status == "" || statusPayload.Status == lastEmittedStatus {
			return nil
		}
		lastEmittedStatus = statusPayload.Status
		return writeAndFlush(func() error {
			return writeSSEEvent(w, runner.EventTypeStatus, statusPayload)
		})
	}

	emitAttempt := func(att db.PublicAttempt) error {
		if _, dup := sentAttemptIDs[att.ID]; dup {
			return nil
		}
		sanitized := db.SanitizePublicLiveAttempt(att, normHost)
		sentAttemptIDs[sanitized.ID] = struct{}{}
		return writeAndFlush(func() error {
			return writeSSEEvent(w, runner.EventTypeAttempt, sanitized)
		})
	}

	reconcileFromDB := func() error {
		latest, listErr := s.opts.BenchStore.ListPublicAttemptsByRun(streamCtx, run.ID)
		if listErr != nil {
			return listErr
		}
		for _, att := range latest {
			if err := emitAttempt(att); err != nil {
				return err
			}
		}
		return nil
	}

	emitTerminalDone := func(done runner.DonePayload) error {
		if err := reconcileFromDB(); err != nil {
			return err
		}
		return writeAndFlush(func() error {
			return writeSSEEvent(w, runner.EventTypeDone, done)
		})
	}

	if run.Status == "running" {
		if err := emitStatus(runner.StatusPayload{
			RunID:     run.ID,
			Status:    run.Status,
			StartedAt: run.StartedAt,
		}); err != nil {
			return
		}
	}

	for _, att := range initialAttempts {
		if err := emitAttempt(att); err != nil {
			return
		}
	}
	if len(initialAttempts) == 0 && lastEmittedStatus == "" {
		if err := writeAndFlush(func() error { return nil }); err != nil {
			return
		}
	}

	if run.Status == "completed" || run.Status == "failed" || eventCh == nil {
		_ = emitTerminalDone(runner.DonePayload{
			RunID:       run.ID,
			Status:      run.Status,
			CompletedAt: run.CompletedAt,
		})
		return
	}

	heartbeat := time.NewTicker(s.opts.SSEHeartbeatInterval)
	defer heartbeat.Stop()

	for {
		select {
		case <-streamCtx.Done():
			return
		case <-heartbeat.C:
			if err := writeAndFlush(func() error {
				_, err := fmt.Fprint(w, ": keepalive\n\n")
				return err
			}); err != nil {
				return
			}
			// Periodic reconciliation against DB so a missed status/done event
			// or dropped buffered attempt still progresses cleanly.
			if latestRun, latestErr := s.opts.BenchStore.GetRun(streamCtx, run.ID); latestErr == nil && latestRun != nil {
				if latestRun.Status == "completed" || latestRun.Status == "failed" {
					_ = emitTerminalDone(runner.DonePayload{
						RunID:       latestRun.ID,
						Status:      latestRun.Status,
						CompletedAt: latestRun.CompletedAt,
					})
					return
				}
				if latestRun.Status == "running" {
					if err := emitStatus(runner.StatusPayload{
						RunID:     latestRun.ID,
						Status:    latestRun.Status,
						StartedAt: latestRun.StartedAt,
					}); err != nil {
						return
					}
				}
			}
		case ev := <-eventCh:
			switch ev.Type {
			case runner.EventTypeStatus:
				if ev.Status == nil {
					continue
				}
				if err := emitStatus(*ev.Status); err != nil {
					return
				}
			case runner.EventTypeAttempt:
				if ev.Attempt == nil {
					continue
				}
				if err := emitAttempt(*ev.Attempt); err != nil {
					return
				}
			case runner.EventTypeDone:
				done := runner.DonePayload{RunID: run.ID, Status: "completed"}
				if ev.Done != nil {
					done = *ev.Done
				}
				_ = emitTerminalDone(done)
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

type publicFlagCreatedResponse struct {
	ID        int64     `json:"id"`
	AttemptID int64     `json:"attempt_id"`
	Reason    string    `json:"reason"`
	Note      *string   `json:"note,omitempty"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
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

	clientIP := ExtractClientIP(r, s.opts.TrustedProxyCIDRs, s.opts.TrustCloudflareHeader)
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

	writeJSON(w, http.StatusCreated, publicFlagCreatedResponse{
		ID:        flag.ID,
		AttemptID: flag.AttemptID,
		Reason:    flag.Reason,
		Note:      flag.Note,
		Status:    flag.Status,
		CreatedAt: flag.CreatedAt,
	})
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
