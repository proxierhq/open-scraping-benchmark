package runner

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/proxierhq/open-scraping-benchmark/internal/db"
)

const (
	DefaultWorkerPollInterval  = 1 * time.Second
	DefaultWorkerLeaseDuration = db.DefaultJobLeaseDuration
)

// JobQueueStore abstracts PostgreSQL job queue operations for Worker.
type JobQueueStore interface {
	ClaimNextJob(ctx context.Context, workerID string, leaseDuration time.Duration) (*db.Job, error)
	RenewJobLease(ctx context.Context, jobID int64, claimToken string, leaseDuration time.Duration) (bool, error)
	CompleteJob(ctx context.Context, jobID int64, claimToken string) error
	FailJob(ctx context.Context, jobID int64, claimToken, errMsg string) (*db.Job, error)
}

// TypedJobQueueStore is optionally implemented by stores that support claiming
// jobs filtered to a specific set of job_type values (e.g., dedicated live-test
// vs daily/snapshot workers).
type TypedJobQueueStore interface {
	ClaimNextJobForTypes(ctx context.Context, workerID string, leaseDuration time.Duration, jobTypes []string) (*db.Job, error)
}

var _ JobQueueStore = (*db.Store)(nil)
var _ TypedJobQueueStore = (*db.Store)(nil)

// JobClaim identifies the active bench.jobs lease fencing a worker's execution.
type JobClaim struct {
	JobID      int64
	ClaimToken string
}

type jobClaimContextKey struct{}

// WithJobClaim attaches an active job claim to ctx so Runner finalization can
// atomically fence run completion against the active lease.
func WithJobClaim(ctx context.Context, claim JobClaim) context.Context {
	return context.WithValue(ctx, jobClaimContextKey{}, claim)
}

// JobClaimFromContext extracts the active job claim attached by Worker, if any.
func JobClaimFromContext(ctx context.Context) (JobClaim, bool) {
	if ctx == nil {
		return JobClaim{}, false
	}
	claim, ok := ctx.Value(jobClaimContextKey{}).(JobClaim)
	if !ok || claim.JobID <= 0 || strings.TrimSpace(claim.ClaimToken) == "" {
		return JobClaim{}, false
	}
	return claim, true
}

// RunExecutor executes a claimed benchmark run by ID.
type RunExecutor interface {
	ExecuteRun(ctx context.Context, runID string) error
}

// SnapshotExecutor executes a claimed daily snapshot publication job by run ID.
type SnapshotExecutor interface {
	ExecuteSnapshot(ctx context.Context, runID string) error
}

// WorkerOptions configures a background queue Worker.
type WorkerOptions struct {
	Store             JobQueueStore
	Executor          RunExecutor
	SnapshotExecutor  SnapshotExecutor
	Events            *EventHub
	WorkerID          string
	JobTypes          []string
	PollInterval      time.Duration
	LeaseDuration     time.Duration
	HeartbeatInterval time.Duration
	Now               func() time.Time
	Logger            *log.Logger
}

// Worker polls `bench.jobs` via ClaimNextJob (`FOR UPDATE SKIP LOCKED`), renews
// job leases periodically on a heartbeat goroutine, and executes claimed daily,
// live, and snapshot jobs until its context is cancelled.
type Worker struct {
	store             JobQueueStore
	executor          RunExecutor
	snapshotExecutor  SnapshotExecutor
	events            *EventHub
	workerID          string
	jobTypes          []string
	pollInterval      time.Duration
	leaseDuration     time.Duration
	heartbeatInterval time.Duration
	now               func() time.Time
	logger            *log.Logger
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
	leaseDuration := opts.LeaseDuration
	if leaseDuration <= 0 {
		leaseDuration = DefaultWorkerLeaseDuration
	}
	heartbeatInterval := opts.HeartbeatInterval
	if heartbeatInterval <= 0 {
		heartbeatInterval = leaseDuration / 3
		if heartbeatInterval <= 0 {
			heartbeatInterval = time.Second
		}
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	snapExec := opts.SnapshotExecutor
	if snapExec == nil {
		if se, ok := opts.Executor.(SnapshotExecutor); ok {
			snapExec = se
		}
	}

	var jobTypes []string
	if len(opts.JobTypes) > 0 {
		if _, ok := opts.Store.(TypedJobQueueStore); !ok {
			return nil, errors.New("runner worker: store does not support typed job claiming")
		}
		jobTypes = make([]string, 0, len(opts.JobTypes))
		for _, jt := range opts.JobTypes {
			trimmed := strings.TrimSpace(jt)
			if trimmed == "" {
				return nil, errors.New("runner worker: job_types must not contain empty values")
			}
			jobTypes = append(jobTypes, trimmed)
		}
	}

	return &Worker{
		store:             opts.Store,
		executor:          opts.Executor,
		snapshotExecutor:  snapExec,
		events:            opts.Events,
		workerID:          workerID,
		jobTypes:          jobTypes,
		pollInterval:      pollInterval,
		leaseDuration:     leaseDuration,
		heartbeatInterval: heartbeatInterval,
		now:               nowFn,
		logger:            opts.Logger,
	}, nil
}

// ProcessNext attempts to claim and execute a single queued or expired-lease job.
// It returns (true, nil) when a job was processed (whether it succeeded or failed cleanly),
// (false, nil) when no job was available, or an error if queue polling itself failed.
func (w *Worker) ProcessNext(ctx context.Context) (bool, error) {
	claimStart := time.Now()
	var (
		job *db.Job
		err error
	)
	if len(w.jobTypes) > 0 {
		job, err = w.store.(TypedJobQueueStore).ClaimNextJobForTypes(ctx, w.workerID, w.leaseDuration, w.jobTypes)
	} else {
		job, err = w.store.ClaimNextJob(ctx, w.workerID, w.leaseDuration)
	}
	if err != nil {
		return false, err
	}
	if job == nil {
		return false, nil
	}

	claimToken := ""
	if job.ClaimToken != nil {
		claimToken = *job.ClaimToken
	}

	jobCtx, cancelJob := context.WithCancel(ctx)
	if claimToken != "" {
		jobCtx = WithJobClaim(jobCtx, JobClaim{JobID: job.ID, ClaimToken: claimToken})
	}
	// Anchor the local lease deadline to claimStart (before DB claim returned)
	// so it never extends past PostgreSQL's granted lease_expires_at.
	leaseDeadline := claimStart.Add(w.leaseDuration)
	initialWait := time.Until(leaseDeadline)
	if initialWait <= 0 {
		cancelJob()
		return true, nil
	}
	leaseTimer := time.NewTimer(initialWait)
	hbDone := make(chan struct{})
	var hbWG sync.WaitGroup
	hbWG.Add(1)
	go func() {
		defer hbWG.Done()
		defer leaseTimer.Stop()
		ticker := time.NewTicker(w.heartbeatInterval)
		defer ticker.Stop()
		for {
			select {
			case <-hbDone:
				return
			case <-jobCtx.Done():
				return
			case <-leaseTimer.C:
				if w.logger != nil {
					w.logger.Printf("worker %s: local lease expired for job %d without renewal; canceling execution", w.workerID, job.ID)
				}
				cancelJob()
				return
			case <-ticker.C:
				rem := time.Until(leaseDeadline)
				if rem <= 0 {
					if w.logger != nil {
						w.logger.Printf("worker %s: local lease expired for job %d before renewal; canceling execution", w.workerID, job.ID)
					}
					cancelJob()
					return
				}
				renewStart := time.Now()
				renewTimeout := 5 * time.Second
				if rem < renewTimeout {
					renewTimeout = rem
				}
				renewCtx, renewCancel := context.WithTimeout(context.Background(), renewTimeout)
				renewed, renewErr := w.store.RenewJobLease(renewCtx, job.ID, claimToken, w.leaseDuration)
				renewCancel()
				if renewErr != nil {
					if w.logger != nil {
						w.logger.Printf("worker %s: lease renewal error for job %d: %v", w.workerID, job.ID, renewErr)
					}
					if !time.Now().Before(leaseDeadline) {
						if w.logger != nil {
							w.logger.Printf("worker %s: lease expired after renewal errors for job %d; canceling execution", w.workerID, job.ID)
						}
						cancelJob()
						return
					}
					continue
				}
				if !renewed {
					if w.logger != nil {
						w.logger.Printf("worker %s: lost lease for job %d; canceling execution", w.workerID, job.ID)
					}
					cancelJob()
					return
				}
				leaseDeadline = renewStart.Add(w.leaseDuration)
				if !leaseTimer.Stop() {
					select {
					case <-leaseTimer.C:
					default:
					}
				}
				if nextWait := time.Until(leaseDeadline); nextWait > 0 {
					leaseTimer.Reset(nextWait)
				} else {
					cancelJob()
					return
				}
			}
		}
	}()

	var execErr error
	switch job.JobType {
	case "snapshot":
		if w.snapshotExecutor == nil {
			execErr = errors.New("runner worker: snapshot executor is not configured")
		} else {
			execErr = w.snapshotExecutor.ExecuteSnapshot(jobCtx, job.RunID)
		}
	default:
		execErr = w.executor.ExecuteRun(jobCtx, job.RunID)
	}

	close(hbDone)
	hbWG.Wait()
	cancelJob()

	if errors.Is(execErr, db.ErrJobLeaseLost) {
		if w.logger != nil {
			w.logger.Printf("worker %s: stale lease during execution of job %d; ignoring result", w.workerID, job.ID)
		}
		return true, nil
	}

	if execErr == nil {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := w.store.CompleteJob(cleanupCtx, job.ID, claimToken); err != nil {
			if errors.Is(err, db.ErrJobLeaseLost) {
				if w.logger != nil {
					w.logger.Printf("worker %s: stale lease on complete for job %d", w.workerID, job.ID)
				}
				return true, nil
			}
			return true, fmt.Errorf("complete job %d: %w", job.ID, err)
		}
		return true, nil
	}

	cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	updatedJob, failErr := w.store.FailJob(cleanupCtx, job.ID, claimToken, execErr.Error())
	if failErr != nil {
		if errors.Is(failErr, db.ErrJobLeaseLost) {
			if w.logger != nil {
				w.logger.Printf("worker %s: stale lease on fail for job %d", w.workerID, job.ID)
			}
			return true, nil
		}
		return true, fmt.Errorf("fail job %d after error (%v): %w", job.ID, execErr, failErr)
	}

	if updatedJob != nil && updatedJob.Status == "failed" {
		if job.JobType == "live" && w.events != nil {
			failedAt := w.now().UTC()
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
		w.logger.Printf("worker %s: job %d (type=%s, run=%s, attempt=%d/%d) failed: %v",
			w.workerID, job.ID, job.JobType, job.RunID, job.Attempts, job.MaxAttempts, execErr)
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
