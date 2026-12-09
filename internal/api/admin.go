package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/proxierhq/open-scraping-benchmark/internal/db"
)

const maxBulkTargetsPerRequest = 500

func (s *server) handleInternalHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"status": "ok",
		"scope":  "internal",
	})
}

func (s *server) handleAdminListContenders(w http.ResponseWriter, r *http.Request) {
	if s.opts.BenchStore == nil {
		writeError(w, http.StatusServiceUnavailable, "benchmark store unavailable")
		return
	}
	items, err := s.opts.BenchStore.ListContenders(r.Context(), false)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list contenders")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"contenders": items})
}

func (s *server) handleAdminPatchContender(w http.ResponseWriter, r *http.Request) {
	if s.opts.BenchStore == nil {
		writeError(w, http.StatusServiceUnavailable, "benchmark store unavailable")
		return
	}
	slug := strings.TrimSpace(r.PathValue("slug"))
	if slug == "" {
		writeError(w, http.StatusBadRequest, "contender slug is required")
		return
	}

	var patch db.ContenderPatch
	if err := decodeJSONBody(r, &patch); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	updated, err := s.opts.BenchStore.UpdateContender(r.Context(), slug, patch)
	if err != nil {
		switch {
		case errors.Is(err, db.ErrNotFound):
			writeError(w, http.StatusNotFound, "contender not found")
		case errors.Is(err, db.ErrInvalidInput):
			writeError(w, http.StatusBadRequest, err.Error())
		default:
			writeError(w, http.StatusInternalServerError, "failed to update contender")
		}
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *server) handleAdminListTargets(w http.ResponseWriter, r *http.Request) {
	if s.opts.BenchStore == nil {
		writeError(w, http.StatusServiceUnavailable, "benchmark store unavailable")
		return
	}
	items, err := s.opts.BenchStore.ListTargets(r.Context(), false)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list targets")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"targets": items})
}

type targetInput struct {
	Domain   string `json:"domain"`
	URL      string `json:"url"`
	Category string `json:"category"`
	AntiBot  string `json:"anti_bot"`
	Enabled  *bool  `json:"enabled"`
}

func (t targetInput) toDBTarget() (db.Target, error) {
	domain := strings.ToLower(strings.TrimSpace(t.Domain))
	rawURL := strings.TrimSpace(t.URL)
	category := strings.TrimSpace(t.Category)
	antiBot := strings.TrimSpace(t.AntiBot)
	if domain == "" || rawURL == "" || category == "" || antiBot == "" {
		return db.Target{}, errors.New("domain, url, category, and anti_bot are required")
	}
	cleanURL, err := db.ValidateTargetURL(rawURL)
	if err != nil {
		return db.Target{}, err
	}
	enabled := true
	if t.Enabled != nil {
		enabled = *t.Enabled
	}
	return db.Target{
		Domain:   domain,
		URL:      cleanURL,
		Category: category,
		AntiBot:  antiBot,
		Enabled:  enabled,
	}, nil
}

func (s *server) handleAdminCreateTarget(w http.ResponseWriter, r *http.Request) {
	if s.opts.BenchStore == nil {
		writeError(w, http.StatusServiceUnavailable, "benchmark store unavailable")
		return
	}
	var req targetInput
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	target, err := req.toDBTarget()
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	created, err := s.opts.BenchStore.CreateTarget(r.Context(), target)
	if err != nil {
		switch {
		case errors.Is(err, db.ErrConflict):
			writeError(w, http.StatusConflict, "target domain already exists")
		case errors.Is(err, db.ErrInvalidInput):
			writeError(w, http.StatusBadRequest, err.Error())
		default:
			writeError(w, http.StatusInternalServerError, "failed to create target")
		}
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (s *server) handleAdminBulkTargets(w http.ResponseWriter, r *http.Request) {
	if s.opts.BenchStore == nil {
		writeError(w, http.StatusServiceUnavailable, "benchmark store unavailable")
		return
	}

	var raw json.RawMessage
	if err := decodeJSONBody(r, &raw); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	var inputs []targetInput
	trimmed := strings.TrimSpace(string(raw))
	if strings.HasPrefix(trimmed, "[") {
		if err := json.Unmarshal(raw, &inputs); err != nil {
			writeError(w, http.StatusBadRequest, "invalid targets array")
			return
		}
	} else {
		var wrapper struct {
			Targets []targetInput `json:"targets"`
		}
		if err := json.Unmarshal(raw, &wrapper); err != nil {
			writeError(w, http.StatusBadRequest, "invalid bulk targets payload")
			return
		}
		inputs = wrapper.Targets
	}

	if len(inputs) == 0 {
		writeError(w, http.StatusBadRequest, "targets list must not be empty")
		return
	}
	if len(inputs) > maxBulkTargetsPerRequest {
		writeError(w, http.StatusBadRequest, "too many targets in a single bulk request")
		return
	}

	dbTargets := make([]db.Target, 0, len(inputs))
	for _, in := range inputs {
		t, err := in.toDBTarget()
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		dbTargets = append(dbTargets, t)
	}

	upserted, err := s.opts.BenchStore.BulkUpsertTargets(r.Context(), dbTargets)
	if err != nil {
		if errors.Is(err, db.ErrInvalidInput) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to bulk upsert targets")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"count":   len(upserted),
		"targets": upserted,
	})
}

func (s *server) handleAdminPatchTarget(w http.ResponseWriter, r *http.Request) {
	if s.opts.BenchStore == nil {
		writeError(w, http.StatusServiceUnavailable, "benchmark store unavailable")
		return
	}
	id, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("id")), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid target id")
		return
	}

	var patch db.TargetPatch
	if err := decodeJSONBody(r, &patch); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if patch.URL != nil {
		cleanURL, parseErr := db.ValidateTargetURL(*patch.URL)
		if parseErr != nil {
			writeError(w, http.StatusBadRequest, parseErr.Error())
			return
		}
		patch.URL = &cleanURL
	}

	updated, err := s.opts.BenchStore.UpdateTarget(r.Context(), id, patch)
	if err != nil {
		switch {
		case errors.Is(err, db.ErrNotFound):
			writeError(w, http.StatusNotFound, "target not found")
		case errors.Is(err, db.ErrConflict):
			writeError(w, http.StatusConflict, "target domain already exists")
		case errors.Is(err, db.ErrInvalidInput):
			writeError(w, http.StatusBadRequest, err.Error())
		default:
			writeError(w, http.StatusInternalServerError, "failed to update target")
		}
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *server) handleAdminDeleteTarget(w http.ResponseWriter, r *http.Request) {
	if s.opts.BenchStore == nil {
		writeError(w, http.StatusServiceUnavailable, "benchmark store unavailable")
		return
	}
	id, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("id")), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid target id")
		return
	}

	if err := s.opts.BenchStore.DeleteTarget(r.Context(), id); err != nil {
		if errors.Is(err, db.ErrNotFound) {
			writeError(w, http.StatusNotFound, "target not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to delete target")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) handleAdminListBlocklist(w http.ResponseWriter, r *http.Request) {
	if s.opts.BenchStore == nil {
		writeError(w, http.StatusServiceUnavailable, "benchmark store unavailable")
		return
	}
	items, err := s.opts.BenchStore.ListBlocklist(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list blocklist")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"blocklist": items})
}

func (s *server) handleAdminAddBlocklist(w http.ResponseWriter, r *http.Request) {
	if s.opts.BenchStore == nil {
		writeError(w, http.StatusServiceUnavailable, "benchmark store unavailable")
		return
	}
	var req struct {
		Domain string `json:"domain"`
		Reason string `json:"reason"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	item, err := s.opts.BenchStore.AddBlocklistDomain(r.Context(), req.Domain, req.Reason)
	if err != nil {
		if errors.Is(err, db.ErrInvalidInput) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to add blocklist domain")
		return
	}
	writeJSON(w, http.StatusCreated, item)
}

func (s *server) handleAdminDeleteBlocklist(w http.ResponseWriter, r *http.Request) {
	if s.opts.BenchStore == nil {
		writeError(w, http.StatusServiceUnavailable, "benchmark store unavailable")
		return
	}
	domain := strings.TrimSpace(r.PathValue("domain"))
	if domain == "" {
		writeError(w, http.StatusBadRequest, "domain is required")
		return
	}
	if err := s.opts.BenchStore.DeleteBlocklistDomain(r.Context(), domain); err != nil {
		if errors.Is(err, db.ErrNotFound) {
			writeError(w, http.StatusNotFound, "blocklist domain not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to delete blocklist domain")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) handleAdminListRuns(w http.ResponseWriter, r *http.Request) {
	if s.opts.BenchStore == nil {
		writeError(w, http.StatusServiceUnavailable, "benchmark store unavailable")
		return
	}
	runType := strings.TrimSpace(r.URL.Query().Get("type"))
	if runType != "" && runType != "daily" && runType != "live" {
		writeError(w, http.StatusBadRequest, "type must be daily or live")
		return
	}
	limit := 50
	if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
		parsed, err := strconv.Atoi(rawLimit)
		if err != nil || parsed < 1 || parsed > 200 {
			writeError(w, http.StatusBadRequest, "limit must be between 1 and 200")
			return
		}
		limit = parsed
	}
	runs, err := s.opts.BenchStore.ListRuns(r.Context(), runType, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list runs")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"runs": runs})
}

func (s *server) handleAdminTriggerDailyRun(w http.ResponseWriter, r *http.Request) {
	if s.opts.BenchStore == nil {
		writeError(w, http.StatusServiceUnavailable, "benchmark store unavailable")
		return
	}

	run, job, err := s.opts.BenchStore.CreateRunAndEnqueueJob(r.Context(), db.Run{
		RunType:        "daily",
		Status:         "queued",
		RunnerLocation: s.opts.RunnerLocation,
		JudgeMode:      s.opts.JudgeMode,
	}, map[string]any{
		"trigger": "admin_manual",
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to trigger daily run")
		return
	}

	writeJSON(w, http.StatusAccepted, map[string]any{
		"run_id": run.ID,
		"job_id": job.ID,
		"status": run.Status,
	})
}

func (s *server) handleAdminListFlags(w http.ResponseWriter, r *http.Request) {
	if s.opts.BenchStore == nil {
		writeError(w, http.StatusServiceUnavailable, "benchmark store unavailable")
		return
	}
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	if status != "" && status != "open" && status != "resolved" && status != "dismissed" {
		writeError(w, http.StatusBadRequest, "status must be open, resolved, or dismissed")
		return
	}
	limit := 100
	if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
		parsed, err := strconv.Atoi(rawLimit)
		if err != nil || parsed < 1 || parsed > 500 {
			writeError(w, http.StatusBadRequest, "limit must be between 1 and 500")
			return
		}
		limit = parsed
	}

	items, err := s.opts.BenchStore.ListFlagsForAdmin(r.Context(), status, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list flagged verdicts")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"flags": items})
}

type optionalString struct {
	Set   bool
	Value *string
}

func (o *optionalString) UnmarshalJSON(data []byte) error {
	o.Set = true
	if string(bytes.TrimSpace(data)) == "null" {
		o.Value = nil
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	o.Value = &s
	return nil
}

func (s *server) handleAdminPatchFlag(w http.ResponseWriter, r *http.Request) {
	if s.opts.BenchStore == nil {
		writeError(w, http.StatusServiceUnavailable, "benchmark store unavailable")
		return
	}
	flagID, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("id")), 10, 64)
	if err != nil || flagID <= 0 {
		writeError(w, http.StatusBadRequest, "invalid flag id")
		return
	}

	var req struct {
		Status          string         `json:"status"`
		OverrideVerdict *string        `json:"override_verdict"`
		ReviewerNote    optionalString `json:"reviewer_note"`
		ResolvedBy      string         `json:"resolved_by"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	var reviewerNote *string
	if req.ReviewerNote.Set && req.ReviewerNote.Value != nil {
		trimmed := strings.TrimSpace(*req.ReviewerNote.Value)
		if utf8.RuneCountInString(trimmed) > db.MaxFlagNoteRunes {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("reviewer_note must be at most %d characters", db.MaxFlagNoteRunes))
			return
		}
		if trimmed != "" {
			reviewerNote = &trimmed
		}
	}

	updated, err := s.opts.BenchStore.ResolveFlag(r.Context(), flagID, db.ResolveFlagInput{
		Status:          req.Status,
		OverrideVerdict: req.OverrideVerdict,
		SetReviewerNote: req.ReviewerNote.Set,
		ReviewerNote:    reviewerNote,
		ResolvedBy:      req.ResolvedBy,
	})
	if err != nil {
		switch {
		case errors.Is(err, db.ErrNotFound):
			writeError(w, http.StatusNotFound, "flagged verdict not found")
		case errors.Is(err, db.ErrInvalidInput):
			writeError(w, http.StatusBadRequest, err.Error())
		default:
			writeError(w, http.StatusInternalServerError, "failed to resolve flagged verdict")
		}
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *server) handleAdminListEvidenceMismatches(w http.ResponseWriter, r *http.Request) {
	if s.opts.BenchStore == nil {
		writeError(w, http.StatusServiceUnavailable, "benchmark store unavailable")
		return
	}
	runID := strings.TrimSpace(r.URL.Query().Get("run_id"))
	if runID != "" && !db.IsValidUUID(runID) {
		writeError(w, http.StatusBadRequest, "invalid run_id")
		return
	}
	limit := 100
	if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
		parsed, err := strconv.Atoi(rawLimit)
		if err != nil || parsed < 1 || parsed > 500 {
			writeError(w, http.StatusBadRequest, "limit must be between 1 and 500")
			return
		}
		limit = parsed
	}

	items, err := s.opts.BenchStore.ListEvidenceMismatchesForAdmin(r.Context(), runID, limit)
	if err != nil {
		if errors.Is(err, db.ErrInvalidInput) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to list evidence mismatches")
		return
	}
	if items == nil {
		items = []db.AdminEvidenceMismatchItem{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"count":      len(items),
		"mismatches": items,
	})
}
