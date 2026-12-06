package db

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/proxierhq/open-scraping-benchmark/internal/blobstore"
)

var _ blobstore.ExpiredScreenshotStore = (*Store)(nil)

// ListExpiredUnpinned returns expired, unpinned attempt screenshots ordered by
// attempt_id ASC after afterAttemptID, excluding any attempt with an open flag.
func (s *Store) ListExpiredUnpinned(ctx context.Context, now time.Time, afterAttemptID int64, limit int) ([]blobstore.ExpiredScreenshot, error) {
	if s == nil || s.pool == nil {
		return nil, errors.New("db store pool is nil")
	}
	if limit <= 0 {
		limit = blobstore.DefaultJanitorBatchSize
	}

	rows, err := s.pool.Query(ctx, `
		SELECT a.id, a.screenshot_id
		FROM bench.attempts a
		WHERE a.id > $1
		  AND a.screenshot_id IS NOT NULL
		  AND a.screenshot_pinned = FALSE
		  AND a.screenshot_expires_at IS NOT NULL
		  AND a.screenshot_expires_at <= $2
		  AND NOT EXISTS (
			  SELECT 1
			  FROM bench.flagged_verdicts f
			  WHERE f.attempt_id = a.id AND f.status = 'open'
		  )
		ORDER BY a.id ASC
		LIMIT $3
	`, afterAttemptID, now.UTC(), limit)
	if err != nil {
		return nil, fmt.Errorf("list expired unpinned screenshots: %w", err)
	}
	defer rows.Close()

	out := make([]blobstore.ExpiredScreenshot, 0)
	for rows.Next() {
		var item blobstore.ExpiredScreenshot
		if err := rows.Scan(&item.AttemptID, &item.ScreenshotID); err != nil {
			return nil, fmt.Errorf("scan expired screenshot: %w", err)
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate expired screenshots: %w", err)
	}
	return out, nil
}

// ClaimExpiredUnpinned atomically clears screenshot_id + screenshot_expires_at
// on the attempt AND records screenshotID in `bench.pending_screenshot_deletions`
// only if the attempt still matches (attemptID, screenshotID), remains unpinned,
// has no open flagged_verdicts row, and is still expired as of now.
func (s *Store) ClaimExpiredUnpinned(ctx context.Context, attemptID int64, screenshotID string, now time.Time) (bool, error) {
	if s == nil || s.pool == nil {
		return false, errors.New("db store pool is nil")
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, fmt.Errorf("begin claim expired screenshot tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	tag, err := tx.Exec(ctx, `
		UPDATE bench.attempts a
		SET screenshot_id         = NULL,
		    screenshot_expires_at = NULL
		WHERE a.id = $1
		  AND a.screenshot_id = $2
		  AND a.screenshot_pinned = FALSE
		  AND a.screenshot_expires_at IS NOT NULL
		  AND a.screenshot_expires_at <= $3
		  AND NOT EXISTS (
			  SELECT 1
			  FROM bench.flagged_verdicts f
			  WHERE f.attempt_id = a.id AND f.status = 'open'
		  )
	`, attemptID, screenshotID, now.UTC())
	if err != nil {
		return false, fmt.Errorf("claim expired attempt %d: %w", attemptID, err)
	}
	if tag.RowsAffected() == 0 {
		return false, nil
	}

	if screenshotID != "" {
		if _, err := tx.Exec(ctx, `
			INSERT INTO bench.pending_screenshot_deletions (screenshot_id)
			VALUES ($1)
			ON CONFLICT (screenshot_id) DO NOTHING
		`, screenshotID); err != nil {
			return false, fmt.Errorf("enqueue pending screenshot deletion %q: %w", screenshotID, err)
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return false, fmt.Errorf("commit claim expired screenshot tx: %w", err)
	}
	return true, nil
}

// ListPendingDeletions returns up to limit screenshot IDs awaiting disk blob deletion.
func (s *Store) ListPendingDeletions(ctx context.Context, limit int) ([]string, error) {
	if s == nil || s.pool == nil {
		return nil, errors.New("db store pool is nil")
	}
	if limit <= 0 {
		limit = blobstore.DefaultJanitorBatchSize
	}

	rows, err := s.pool.Query(ctx, `
		SELECT screenshot_id
		FROM bench.pending_screenshot_deletions
		ORDER BY created_at ASC, screenshot_id ASC
		LIMIT $1
	`, limit)
	if err != nil {
		return nil, fmt.Errorf("list pending screenshot deletions: %w", err)
	}
	defer rows.Close()

	out := make([]string, 0)
	for rows.Next() {
		var sid string
		if err := rows.Scan(&sid); err != nil {
			return nil, fmt.Errorf("scan pending screenshot deletion: %w", err)
		}
		out = append(out, sid)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate pending screenshot deletions: %w", err)
	}
	return out, nil
}

// MarkDeletionCompleted removes screenshotID from `bench.pending_screenshot_deletions`.
func (s *Store) MarkDeletionCompleted(ctx context.Context, screenshotID string) error {
	if s == nil || s.pool == nil {
		return errors.New("db store pool is nil")
	}
	if _, err := s.pool.Exec(ctx, `
		DELETE FROM bench.pending_screenshot_deletions
		WHERE screenshot_id = $1
	`, screenshotID); err != nil {
		return fmt.Errorf("mark pending screenshot deletion %q completed: %w", screenshotID, err)
	}
	return nil
}
