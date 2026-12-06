package blobstore

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"
)

const (
	// DefaultJanitorBatchSize is the maximum number of expired rows fetched per query.
	DefaultJanitorBatchSize = 100
)

// ExpiredScreenshot identifies an unpinned attempt whose screenshot TTL has elapsed.
type ExpiredScreenshot struct {
	AttemptID    int64
	ScreenshotID string
}

// ExpiredScreenshotStore abstracts the database operations required by the
// screenshot retention janitor so internal/blobstore stays decoupled from DB code.
type ExpiredScreenshotStore interface {
	ListExpiredUnpinned(ctx context.Context, now time.Time, limit int) ([]ExpiredScreenshot, error)
	ClearScreenshotID(ctx context.Context, attemptID int64) error
}

// SweepResult reports counts for a single janitor sweep pass.
type SweepResult struct {
	Scanned int
	Deleted int
	Missing int
	Cleared int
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

// Janitor periodically deletes expired unpinned screenshot blobs and clears
// their attempt references, leaving pinned screenshots untouched.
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

// SweepOnce deletes expired unpinned screenshots as of now and clears their
// screenshot_id references. Missing blobs (ErrNotFound) are treated as already
// cleaned so their DB reference is still cleared.
func (j *Janitor) SweepOnce(ctx context.Context, now time.Time) (SweepResult, error) {
	var (
		res  SweepResult
		errs []error
		seen = make(map[int64]struct{})
	)

	for {
		if err := ctx.Err(); err != nil {
			return res, err
		}

		items, err := j.records.ListExpiredUnpinned(ctx, now, j.batchSize)
		if err != nil {
			return res, fmt.Errorf("blobstore: list expired unpinned screenshots: %w", err)
		}
		if len(items) == 0 {
			break
		}

		progressed := false
		for _, item := range items {
			if err := ctx.Err(); err != nil {
				return res, err
			}
			if _, dup := seen[item.AttemptID]; dup {
				continue
			}
			seen[item.AttemptID] = struct{}{}
			res.Scanned++

			if item.ScreenshotID != "" {
				delErr := j.blobs.Delete(ctx, item.ScreenshotID)
				switch {
				case delErr == nil:
					res.Deleted++
				case errors.Is(delErr, ErrNotFound):
					res.Missing++
				default:
					res.Failed++
					errs = append(errs, fmt.Errorf("attempt %d delete blob %q: %w", item.AttemptID, item.ScreenshotID, delErr))
					continue
				}
			}

			if clearErr := j.records.ClearScreenshotID(ctx, item.AttemptID); clearErr != nil {
				res.Failed++
				errs = append(errs, fmt.Errorf("attempt %d clear screenshot_id: %w", item.AttemptID, clearErr))
				continue
			}

			res.Cleared++
			progressed = true
		}

		if len(items) < j.batchSize || !progressed {
			break
		}
	}

	return res, errors.Join(errs...)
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
