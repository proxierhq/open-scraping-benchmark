package db

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/proxierhq/open-scraping-benchmark/internal/metrics"
)

const MaxFlagNoteRunes = 1000

// ValidFlagReason reports whether reason is one of the allowed flagged_verdicts reasons.
func ValidFlagReason(reason string) bool {
	switch reason {
	case "false_positive", "false_negative", "broken_page":
		return true
	default:
		return false
	}
}

// CreateFlagAndPinScreenshot atomically inserts a flagged verdict and pins the
// attempt's screenshot (`screenshot_pinned = TRUE`) so the janitor skips it.
func (s *Store) CreateFlagAndPinScreenshot(ctx context.Context, attemptID int64, reason string, note *string) (*FlaggedVerdict, error) {
	if s == nil || s.pool == nil {
		return nil, errors.New("db store pool is nil")
	}
	if attemptID <= 0 {
		return nil, fmt.Errorf("%w: attempt_id must be positive", ErrInvalidInput)
	}
	reason = strings.TrimSpace(reason)
	if !ValidFlagReason(reason) {
		return nil, fmt.Errorf("%w: reason must be false_positive, false_negative, or broken_page", ErrInvalidInput)
	}

	var cleanNote *string
	if note != nil {
		trimmed := strings.TrimSpace(*note)
		if trimmed != "" {
			if utf8.RuneCountInString(trimmed) > MaxFlagNoteRunes {
				return nil, fmt.Errorf("%w: note exceeds %d characters", ErrInvalidInput, MaxFlagNoteRunes)
			}
			cleanNote = &trimmed
		}
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin create flag tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var lockedAttemptID int64
	if err := tx.QueryRow(ctx, `
		SELECT id FROM bench.attempts WHERE id = $1 FOR UPDATE
	`, attemptID).Scan(&lockedAttemptID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("lock attempt %d: %w", attemptID, err)
	}

	var flag FlaggedVerdict
	err = tx.QueryRow(ctx, `
		INSERT INTO bench.flagged_verdicts (attempt_id, reason, note, status)
		VALUES ($1, $2, $3, 'open')
		RETURNING id, attempt_id, reason, note, status, override_verdict, reviewer_note, resolved_by, resolved_at, created_at
	`, attemptID, reason, cleanNote).Scan(
		&flag.ID,
		&flag.AttemptID,
		&flag.Reason,
		&flag.Note,
		&flag.Status,
		&flag.OverrideVerdict,
		&flag.ReviewerNote,
		&flag.ResolvedBy,
		&flag.ResolvedAt,
		&flag.CreatedAt,
	)
	if err != nil {
		return nil, fmt.Errorf("insert flagged verdict: %w", err)
	}

	if _, err := tx.Exec(ctx, `
		UPDATE bench.attempts
		SET screenshot_pinned = TRUE
		WHERE id = $1
	`, attemptID); err != nil {
		return nil, fmt.Errorf("pin screenshot for attempt %d: %w", attemptID, err)
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit create flag tx: %w", err)
	}
	return &flag, nil
}

const adminFlagItemSelect = `
		SELECT
			f.id,
			f.attempt_id,
			f.reason,
			f.note,
			f.status,
			f.override_verdict,
			f.reviewer_note,
			f.resolved_by,
			f.resolved_at,
			f.created_at,
			a.run_id::text,
			r.run_type,
			a.contender_slug,
			a.target_url,
			a.verdict,
			a.verdict_source,
			a.verdict_reason,
			a.evidence_quality,
			a.visible_text_sample,
			a.judge_model,
			a.confidence,
			a.final_url,
			a.title,
			a.http_status,
			a.timing_ms,
			a.peak_memory_mb,
			a.memory_scope,
			a.error_kind,
			a.error_message,
			a.screenshot_id,
			a.screenshot_pinned
		FROM bench.flagged_verdicts f
		JOIN bench.attempts a ON a.id = f.attempt_id
		JOIN bench.runs r ON r.id = a.run_id
`

func scanAdminFlagItem(row pgx.Row) (AdminFlagItem, error) {
	var item AdminFlagItem
	if err := row.Scan(
		&item.ID,
		&item.AttemptID,
		&item.Reason,
		&item.Note,
		&item.Status,
		&item.OverrideVerdict,
		&item.ReviewerNote,
		&item.ResolvedBy,
		&item.ResolvedAt,
		&item.CreatedAt,
		&item.RunID,
		&item.RunType,
		&item.ContenderSlug,
		&item.TargetURL,
		&item.Verdict,
		&item.VerdictSource,
		&item.VerdictReason,
		&item.EvidenceQuality,
		&item.VisibleTextSample,
		&item.JudgeModel,
		&item.Confidence,
		&item.FinalURL,
		&item.Title,
		&item.HTTPStatus,
		&item.TimingMS,
		&item.PeakMemoryMB,
		&item.MemoryScope,
		&item.ErrorKind,
		&item.ErrorMessage,
		&item.ScreenshotID,
		&item.ScreenshotPinned,
	); err != nil {
		return AdminFlagItem{}, err
	}
	item.ScreenshotURL = ScreenshotPath(item.ScreenshotID)
	return item, nil
}

// ListFlagsForAdmin returns flagged verdicts with full internal attempt evidence
// (including `visible_text_sample`, `verdict_reason`, `final_url`, `title`,
// `http_status`, and `screenshot_id`) strictly for authenticated admin review.
func (s *Store) ListFlagsForAdmin(ctx context.Context, status string, limit int) ([]AdminFlagItem, error) {
	if s == nil || s.pool == nil {
		return nil, errors.New("db store pool is nil")
	}
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	status = strings.TrimSpace(status)
	if status != "" && status != "open" && status != "resolved" && status != "dismissed" {
		return nil, fmt.Errorf("%w: invalid flag status %q", ErrInvalidInput, status)
	}

	rows, err := s.pool.Query(ctx, adminFlagItemSelect+`
		WHERE ($1 = '' OR f.status = $1)
		ORDER BY f.created_at DESC, f.id DESC
		LIMIT $2
	`, status, limit)
	if err != nil {
		return nil, fmt.Errorf("list admin flags: %w", err)
	}
	defer rows.Close()

	out := make([]AdminFlagItem, 0)
	for rows.Next() {
		item, err := scanAdminFlagItem(rows)
		if err != nil {
			return nil, fmt.Errorf("scan admin flag item: %w", err)
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate admin flags: %w", err)
	}
	return out, nil
}

// ResolveFlag atomically resolves or dismisses a flagged verdict, optionally
// overrides the attempt verdict (`verdict_source = 'admin_override'`), unpins
// `screenshot_pinned` only when no other open flags remain for that attempt,
// and returns the full AdminFlagItem evidence projection from the same transaction.
func (s *Store) ResolveFlag(ctx context.Context, flagID int64, input ResolveFlagInput) (*AdminFlagItem, error) {
	if s == nil || s.pool == nil {
		return nil, errors.New("db store pool is nil")
	}
	if flagID <= 0 {
		return nil, ErrNotFound
	}

	status := strings.TrimSpace(input.Status)
	if status != "resolved" && status != "dismissed" {
		return nil, fmt.Errorf("%w: status must be resolved or dismissed", ErrInvalidInput)
	}

	var overridePtr *string
	if input.OverrideVerdict != nil {
		ov := strings.TrimSpace(*input.OverrideVerdict)
		if ov != "" {
			if ov != "pass" && ov != "blocked" && ov != "error" {
				return nil, fmt.Errorf("%w: override_verdict must be pass, blocked, or error", ErrInvalidInput)
			}
			if status == "dismissed" {
				return nil, fmt.Errorf("%w: override_verdict cannot be set when dismissing a flag", ErrInvalidInput)
			}
			overridePtr = &ov
		}
	}

	setReviewerNote := input.SetReviewerNote || input.ReviewerNote != nil
	var reviewerNotePtr *string
	if input.ReviewerNote != nil {
		trimmed := strings.TrimSpace(*input.ReviewerNote)
		if trimmed != "" {
			if utf8.RuneCountInString(trimmed) > MaxFlagNoteRunes {
				return nil, fmt.Errorf("%w: reviewer_note exceeds %d characters", ErrInvalidInput, MaxFlagNoteRunes)
			}
			reviewerNotePtr = &trimmed
		}
	}

	var resolvedByPtr *string
	if rb := strings.TrimSpace(input.ResolvedBy); rb != "" {
		resolvedByPtr = &rb
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin resolve flag tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var attemptID int64
	if err := tx.QueryRow(ctx, `
		SELECT attempt_id FROM bench.flagged_verdicts WHERE id = $1
	`, flagID).Scan(&attemptID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("lookup flag %d: %w", flagID, err)
	}

	// Lock attempt first to match CreateFlagAndPinScreenshot lock ordering and avoid deadlocks.
	var (
		runID         string
		contenderSlug string
		runStatus     string
	)
	if err := tx.QueryRow(ctx, `
		SELECT a.run_id::text, a.contender_slug, r.status
		FROM bench.attempts a
		JOIN bench.runs r ON r.id = a.run_id
		WHERE a.id = $1
		FOR UPDATE OF a
	`, attemptID).Scan(&runID, &contenderSlug, &runStatus); err != nil {
		return nil, fmt.Errorf("lock attempt %d: %w", attemptID, err)
	}

	tag, err := tx.Exec(ctx, `
		UPDATE bench.flagged_verdicts
		SET status           = $2,
		    override_verdict = $3,
		    reviewer_note    = CASE WHEN $4::boolean THEN $5::text ELSE reviewer_note END,
		    resolved_by      = COALESCE($6, resolved_by),
		    resolved_at      = NOW()
		WHERE id = $1
	`, flagID, status, overridePtr, setReviewerNote, reviewerNotePtr, resolvedByPtr)
	if err != nil {
		return nil, fmt.Errorf("update flag %d: %w", flagID, err)
	}
	if tag.RowsAffected() == 0 {
		return nil, ErrNotFound
	}

	if overridePtr != nil {
		if _, err := tx.Exec(ctx, `
			UPDATE bench.attempts
			SET verdict        = $2,
			    verdict_source = 'admin_override'
			WHERE id = $1
		`, attemptID, *overridePtr); err != nil {
			return nil, fmt.Errorf("apply verdict override on attempt %d: %w", attemptID, err)
		}

		// Serialize rollup recomputation for runID against concurrent overrides
		// and SaveRunRollups, then re-read run status / existing rollup row under
		// the transaction advisory lock so unfiltered leaderboard/history never lag.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('proxier-rollup:' || $1))`, runID); err != nil {
			return nil, fmt.Errorf("acquire rollup lock for run %s: %w", runID, err)
		}

		var hasRollup bool
		if err := tx.QueryRow(ctx, `
			SELECT r.status,
			       EXISTS (
			           SELECT 1
			           FROM bench.run_contender_rollups rc
			           WHERE rc.run_id = r.id AND rc.contender_slug = $2
			       )
			FROM bench.runs r
			WHERE r.id = $1::uuid
		`, runID, contenderSlug).Scan(&runStatus, &hasRollup); err != nil {
			return nil, fmt.Errorf("recheck run status for rollup recompute: %w", err)
		}

		if runStatus == "completed" || hasRollup {
			rows, err := tx.Query(ctx, `
				SELECT verdict, timing_ms, peak_memory_mb
				FROM bench.attempts
				WHERE run_id = $1::uuid
				  AND contender_slug = $2
			`, runID, contenderSlug)
			if err != nil {
				return nil, fmt.Errorf("query attempts for rollup recompute: %w", err)
			}
			samples := make([]metrics.AttemptSample, 0)
			for rows.Next() {
				var sample metrics.AttemptSample
				sample.ContenderSlug = contenderSlug
				if err := rows.Scan(&sample.Verdict, &sample.TimingMS, &sample.PeakMemoryMB); err != nil {
					rows.Close()
					return nil, fmt.Errorf("scan attempt for rollup recompute: %w", err)
				}
				samples = append(samples, sample)
			}
			if err := rows.Err(); err != nil {
				rows.Close()
				return nil, fmt.Errorf("iterate attempts for rollup recompute: %w", err)
			}
			rows.Close()

			if rollups := metrics.ComputeRollups(samples); len(rollups) == 1 {
				r := rollups[0]
				if _, err := tx.Exec(ctx, `
					INSERT INTO bench.run_contender_rollups (
						run_id, contender_slug,
						total_attempts, pass_count, blocked_count, error_count,
						success_rate, latency_p50_ms, latency_p95_ms,
						memory_p50_mb, memory_p95_mb
					) VALUES (
						$1::uuid, $2,
						$3, $4, $5, $6,
						$7, $8, $9,
						$10, $11
					)
					ON CONFLICT (run_id, contender_slug) DO UPDATE SET
						total_attempts = EXCLUDED.total_attempts,
						pass_count     = EXCLUDED.pass_count,
						blocked_count  = EXCLUDED.blocked_count,
						error_count    = EXCLUDED.error_count,
						success_rate   = EXCLUDED.success_rate,
						latency_p50_ms = EXCLUDED.latency_p50_ms,
						latency_p95_ms = EXCLUDED.latency_p95_ms,
						memory_p50_mb  = EXCLUDED.memory_p50_mb,
						memory_p95_mb  = EXCLUDED.memory_p95_mb
				`,
					runID,
					r.ContenderSlug,
					r.TotalAttempts,
					r.PassCount,
					r.BlockedCount,
					r.ErrorCount,
					r.SuccessRate,
					r.LatencyP50MS,
					r.LatencyP95MS,
					r.MemoryP50MB,
					r.MemoryP95MB,
				); err != nil {
					return nil, fmt.Errorf("upsert recomputed rollup for %s: %w", contenderSlug, err)
				}
			}
		}
	}

	// Unpin screenshot_pinned only when no other 'open' flags exist for this attempt.
	if _, err := tx.Exec(ctx, `
		UPDATE bench.attempts a
		SET screenshot_pinned = EXISTS (
			SELECT 1
			FROM bench.flagged_verdicts f
			WHERE f.attempt_id = a.id AND f.status = 'open'
		)
		WHERE a.id = $1
	`, attemptID); err != nil {
		return nil, fmt.Errorf("recompute screenshot pin for attempt %d: %w", attemptID, err)
	}

	updated, err := scanAdminFlagItem(tx.QueryRow(ctx, adminFlagItemSelect+`
		WHERE f.id = $1
	`, flagID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("load updated admin flag %d: %w", flagID, err)
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit resolve flag tx: %w", err)
	}
	return &updated, nil
}
