package blobstore

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"
)

const (
	// DefaultJanitorBatchSize is the maximum number of expired rows fetched per cursor page.
	DefaultJanitorBatchSize = 100

	// DefaultDailyScreenshotTTL is the retention duration for daily benchmark run screenshots (7 days).
	DefaultDailyScreenshotTTL = 7 * 24 * time.Hour

	// DefaultLiveScreenshotTTL is the retention duration for Live Test screenshots (24 hours).
	DefaultLiveScreenshotTTL = 24 * time.Hour
)

// ScreenshotTTL returns the default screenshot retention duration for runType:
// 168h (7 days) for "daily" runs and 24h for "live" tests (or any other run type).
func ScreenshotTTL(runType string) time.Duration {
	if runType == "daily" {
		return DefaultDailyScreenshotTTL
	}
	return DefaultLiveScreenshotTTL
}

// ScreenshotExpiresAt computes the expiration timestamp for a screenshot captured
// at capturedAt for runType ("daily" -> +168h, "live" -> +24h).
func ScreenshotExpiresAt(capturedAt time.Time, runType string) time.Time {
	return capturedAt.Add(ScreenshotTTL(runType))
}

// ExpiredScreenshot identifies an unpinned attempt whose screenshot TTL has elapsed.
type ExpiredScreenshot struct {
	AttemptID    int64
	ScreenshotID string
}

// ExpiredScreenshotStore abstracts the database operations required by the
// screenshot retention janitor so internal/blobstore stays decoupled from DB code.
//
// Implementations must:
//   - ListExpiredUnpinned: return rows ordered by attempt_id ASC where
//     attempt_id > afterAttemptID, screenshot_id IS NOT NULL,
//     screenshot_pinned = FALSE, screenshot_expires_at <= now, and no open
//     flagged_verdicts record exists for that attempt.
//   - ClaimExpiredUnpinned: atomically clear screenshot_id (and expiry) on the
//     attempt AND durably enqueue screenshotID for blob deletion ONLY IF the
//     attempt still matches (attemptID, screenshotID), remains unpinned, has no
//     open flagged_verdicts row, and is still expired as of now. Returning
//     (false, nil) indicates a concurrent pin, open flag, replacement screenshot,
//     or TTL extension and instructs the janitor NOT to delete the blob.
//   - ListPendingDeletions: return up to limit durably queued screenshot IDs
//     whose blobs have not yet been confirmed deleted.
//   - MarkDeletionCompleted: remove screenshotID from the pending-deletion queue
//     once BlobStore.Delete succeeds or returns ErrNotFound.
type ExpiredScreenshotStore interface {
	ListExpiredUnpinned(ctx context.Context, now time.Time, afterAttemptID int64, limit int) ([]ExpiredScreenshot, error)
	ClaimExpiredUnpinned(ctx context.Context, attemptID int64, screenshotID string, now time.Time) (bool, error)
	ListPendingDeletions(ctx context.Context, limit int) ([]string, error)
	MarkDeletionCompleted(ctx context.Context, screenshotID string) error
}

// SweepResult reports counts for a single janitor sweep pass.
type SweepResult struct {
	Scanned int
	Cleared int
	Deleted int
	Missing int
	Skipped int
	Failed  int
}

// JanitorOption configures a Janitor instance.
type JanitorOption func(*Janitor)

// WithBatchSize sets the page size passed to ListExpiredUnpinned.
func WithBatchSize(batchSize int) JanitorOption {
	return func(j *Janitor) {
		if batchSize > 0 {
			j.batchSize = batchSize
		}
	}
}

// WithLogger sets an optional logger for non-fatal sweep errors during Run.
func WithLogger(logger *log.Logger) JanitorOption {
	return func(j *Janitor) {
		j.logger = logger
	}
}

// WithClock overrides time.Now for deterministic testing of Run.
func WithClock(nowFn func() time.Time) JanitorOption {
	return func(j *Janitor) {
		if nowFn != nil {
			j.now = nowFn
		}
	}
}

// Janitor periodically claims expired unpinned screenshots atomically and
// deletes their blobs, leaving pinned, open-flagged, and replaced screenshots
// untouched.
type Janitor struct {
	blobs     BlobStore
	records   ExpiredScreenshotStore
	batchSize int
	logger    *log.Logger
	now       func() time.Time
}

// NewJanitor creates a screenshot retention Janitor.
func NewJanitor(blobs BlobStore, records ExpiredScreenshotStore, opts ...JanitorOption) (*Janitor, error) {
	if blobs == nil {
		return nil, errors.New("blobstore: janitor requires a non-nil BlobStore")
	}
	if records == nil {
		return nil, errors.New("blobstore: janitor requires a non-nil ExpiredScreenshotStore")
	}

	j := &Janitor{
		blobs:     blobs,
		records:   records,
		batchSize: DefaultJanitorBatchSize,
		now:       time.Now,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(j)
		}
	}
	return j, nil
}

// SweepOnce scans expired unpinned screenshots using cursor pagination
// (afterAttemptID) so persistent failures in a leading batch never starve
// later expired rows. Each row is atomically claimed via ClaimExpiredUnpinned
// conditioned on (attemptID, screenshotID, now) BEFORE deleting the blob so
// concurrent pins, open flags, or replacement screenshots are never clobbered.
func (j *Janitor) SweepOnce(ctx context.Context, now time.Time) (SweepResult, error) {
	var (
		res            SweepResult
		errs           []error
		afterAttemptID int64
	)

	// Phase 1: retry any previously claimed blobs whose disk deletion failed or
	// was interrupted before completion so claimed blobs are never permanently orphaned.
	seenPending := make(map[string]struct{})
	for {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		pendingIDs, err := j.records.ListPendingDeletions(ctx, j.batchSize)
		if err != nil {
			return res, fmt.Errorf("blobstore: list pending deletions: %w", err)
		}
		if len(pendingIDs) == 0 {
			break
		}
		progressed := false
		for _, sid := range pendingIDs {
			if err := ctx.Err(); err != nil {
				return res, err
			}
			if _, dup := seenPending[sid]; dup {
				continue
			}
			seenPending[sid] = struct{}{}
			if j.deleteAndAck(ctx, sid, &res, &errs) {
				progressed = true
			}
		}
		if len(pendingIDs) < j.batchSize || !progressed {
			break
		}
	}

	// Phase 2: scan expired unpinned rows with cursor pagination, atomically claim
	// each row (which durably records pending deletion), then delete & acknowledge.
	for {
		if err := ctx.Err(); err != nil {
			return res, err
		}

		items, err := j.records.ListExpiredUnpinned(ctx, now, afterAttemptID, j.batchSize)
		if err != nil {
			return res, fmt.Errorf("blobstore: list expired unpinned screenshots: %w", err)
		}
		if len(items) == 0 {
			break
		}

		lastID := afterAttemptID
		advanced := false
		for _, item := range items {
			if err := ctx.Err(); err != nil {
				return res, err
			}
			if item.AttemptID > lastID {
				lastID = item.AttemptID
				advanced = true
			}
			res.Scanned++

			claimed, claimErr := j.records.ClaimExpiredUnpinned(ctx, item.AttemptID, item.ScreenshotID, now)
			if claimErr != nil {
				res.Failed++
				errs = append(errs, fmt.Errorf("attempt %d claim expired screenshot: %w", item.AttemptID, claimErr))
				continue
			}
			if !claimed {
				res.Skipped++
				continue
			}
			res.Cleared++

			if item.ScreenshotID != "" {
				j.deleteAndAck(ctx, item.ScreenshotID, &res, &errs)
			}
		}

		if len(items) < j.batchSize || !advanced {
			break
		}
		afterAttemptID = lastID
	}

	return res, errors.Join(errs...)
}

func (j *Janitor) deleteAndAck(ctx context.Context, screenshotID string, res *SweepResult, errs *[]error) bool {
	delErr := j.blobs.Delete(ctx, screenshotID)
	switch {
	case delErr == nil:
		res.Deleted++
	case errors.Is(delErr, ErrNotFound):
		res.Missing++
	default:
		res.Failed++
		*errs = append(*errs, fmt.Errorf("delete blob %q: %w", screenshotID, delErr))
		return false
	}

	if ackErr := j.records.MarkDeletionCompleted(ctx, screenshotID); ackErr != nil {
		res.Failed++
		*errs = append(*errs, fmt.Errorf("mark blob %q deleted: %w", screenshotID, ackErr))
		return false
	}
	return true
}

// Run executes SweepOnce immediately (if ctx is active) and then on every
// interval tick until ctx is cancelled, exiting cleanly with nil on cancellation.
func (j *Janitor) Run(ctx context.Context, interval time.Duration) error {
	if interval <= 0 {
		return errors.New("blobstore: janitor interval must be positive")
	}
	if ctx.Err() != nil {
		return nil
	}

	if _, err := j.SweepOnce(ctx, j.now()); err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
		if j.logger != nil {
			j.logger.Printf("blobstore janitor sweep error: %v", err)
		}
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if _, err := j.SweepOnce(ctx, j.now()); err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
				if j.logger != nil {
					j.logger.Printf("blobstore janitor sweep error: %v", err)
				}
			}
		}
	}
}
