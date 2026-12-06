package runner

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/proxierhq/open-scraping-benchmark/internal/db"
)

const DefaultWorkerPollInterval = 1 * time.Second

// JobQueueStore abstracts PostgreSQL job queue operations for Worker.
type JobQueueStore interface {
	ClaimNextJob(ctx context.Context, workerID string) (*db.Job, error)
	CompleteJob(ctx context.Context, jobID int64) error
	FailJob(ctx context.Context, jobID int64, errMsg string) (*db.Job, error)
	MarkRunFailed(ctx context.Context, runID string, completedAt time.Time) error
}

// RunExecutor executes a claimed benchmark run by ID.
type RunExecutor interface {
	ExecuteRun(ctx context.Context, runID string) error
}

// WorkerOptions configures a background queue Worker.
type WorkerOptions struct {
	Store        JobQueueStore
	Executor     RunExecutor
	Events       *EventHub
	WorkerID     string
	PollInterval time.Duration
	Now          func() time.Time
	Logger       *log.Logger
}

// Worker polls `bench.jobs` via ClaimNextJob (`FOR UPDATE SKIP LOCKED`) and
// executes claimed runs until its context is cancelled.
type Worker struct {
	store        JobQueueStore
	executor     RunExecutor
	events       *EventHub
	workerID     string
	pollInterval time.Duration
	now          func() time.Time
	logger       *log.Logger
}

// NewWorker validates opts and constructs a Worker.
func NewWorker(opts WorkerOptions) (*Worker, error) {
	if opts.Store == nil {
		return nil, errors.New("runner worker: store is required")
	}
	if opts.Executor == nil {
		return nil, errors.New("runner worker: executor is required")
	}
	workerID := strings.TrimSpace(opts.WorkerID)
	if workerID == "" {
		host, _ := os.Hostname()
		if host == "" {
			host = "engine"
		}
		workerID = fmt.Sprintf("%s-%d", host, os.Getpid())
	}
	pollInterval := opts.PollInterval
	if pollInterval <= 0 {
		pollInterval = DefaultWorkerPollInterval
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &Worker{
		store:        opts.Store,
		executor:     opts.Executor,
		events:       opts.Events,
		workerID:     workerID,
		pollInterval: pollInterval,
		now:          nowFn,
		logger:       opts.Logger,
	}, nil
}

// ProcessNext attempts to claim and execute a single queued job.
// It returns (true, nil) when a job was processed (whether it succeeded or failed cleanly),
// (false, nil) when no job was available, or an error if queue polling itself failed.
func (w *Worker) ProcessNext(ctx context.Context) (bool, error) {
	job, err := w.store.ClaimNextJob(ctx, w.workerID)
	if err != nil {
		return false, err
	}
	if job == nil {
		return false, nil
	}

	execErr := w.executor.ExecuteRun(ctx, job.RunID)
	if execErr == nil {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := w.store.CompleteJob(cleanupCtx, job.ID); err != nil {
			return true, fmt.Errorf("complete job %d: %w", job.ID, err)
		}
		return true, nil
	}

	cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	updatedJob, failErr := w.store.FailJob(cleanupCtx, job.ID, execErr.Error())
	if failErr != nil {
		return true, fmt.Errorf("fail job %d after error (%v): %w", job.ID, execErr, failErr)
	}

	if updatedJob != nil && updatedJob.Status == "failed" {
		failedAt := w.now().UTC()
		_ = w.store.MarkRunFailed(cleanupCtx, job.RunID, failedAt)
		if job.JobType == "live" && w.events != nil {
			w.events.Publish(job.RunID, Event{
				Type:  EventTypeDone,
				RunID: job.RunID,
				Done: &DonePayload{
					RunID:       job.RunID,
					Status:      "failed",
					CompletedAt: &failedAt,
				},
			})
		}
	}

	if w.logger != nil {
		w.logger.Printf("worker %s: job %d (run=%s, attempt=%d/%d) failed: %v",
			w.workerID, job.ID, job.RunID, job.Attempts, job.MaxAttempts, execErr)
	}
	return true, nil
}

// Run continuously polls for jobs until ctx is cancelled, returning nil on clean cancellation.
func (w *Worker) Run(ctx context.Context) error {
	for {
		if ctx.Err() != nil {
			return nil
		}

		processed, err := w.ProcessNext(ctx)
		if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			if w.logger != nil {
				w.logger.Printf("worker %s poll error: %v", w.workerID, err)
			}
		}
		if processed {
			// Immediately check if another job is waiting before sleeping.
			continue
		}

		timer := time.NewTimer(w.pollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
}
