package runner

import (
	"context"
	"errors"
	"log"
	"sync"
	"time"

	"github.com/proxierhq/open-scraping-benchmark/internal/db"
)

const (
	DefaultDailyScheduleUTCHour   = 2
	DefaultDailyScheduleUTCMinute = 0
	DefaultSchedulerPollInterval  = 30 * time.Second
)

// DailySchedulerStore abstracts DB operations needed by DailyScheduler.
type DailySchedulerStore interface {
	HasDailyRunForDate(ctx context.Context, utcDate time.Time) (bool, error)
	CreateRunAndEnqueueJob(ctx context.Context, run db.Run, payload any) (*db.Run, *db.Job, error)
}

// DailySchedulerOptions configures a DailyScheduler.
type DailySchedulerOptions struct {
	Store          DailySchedulerStore
	RunnerLocation string
	JudgeMode      string
	UTCHour        int
	UTCMinute      int
	PollInterval   time.Duration
	Now            func() time.Time
	Logger         *log.Logger
}

// DailyScheduler triggers at most one Daily Run per UTC calendar day once the
// configured UTC hour/minute has been reached.
type DailyScheduler struct {
	store          DailySchedulerStore
	runnerLocation string
	judgeMode      string
	utcHour        int
	utcMinute      int
	pollInterval   time.Duration
	now            func() time.Time
	logger         *log.Logger

	mu               sync.Mutex
	lastTriggeredDay string
}

// NewDailyScheduler validates opts and constructs a DailyScheduler.
func NewDailyScheduler(opts DailySchedulerOptions) (*DailyScheduler, error) {
	if opts.Store == nil {
		return nil, errors.New("daily scheduler: store is required")
	}
	if opts.UTCHour < 0 || opts.UTCHour > 23 {
		return nil, errors.New("daily scheduler: utc hour must be between 0 and 23")
	}
	if opts.UTCMinute < 0 || opts.UTCMinute > 59 {
		return nil, errors.New("daily scheduler: utc minute must be between 0 and 59")
	}
	pollInterval := opts.PollInterval
	if pollInterval <= 0 {
		pollInterval = DefaultSchedulerPollInterval
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &DailyScheduler{
		store:          opts.Store,
		runnerLocation: opts.RunnerLocation,
		judgeMode:      opts.JudgeMode,
		utcHour:        opts.UTCHour,
		utcMinute:      opts.UTCMinute,
		pollInterval:   pollInterval,
		now:            nowFn,
		logger:         opts.Logger,
	}, nil
}

// Tick evaluates whether today's UTC daily run should be enqueued.
// It returns (true, nil) if a new daily run was enqueued, or (false, nil) if
// not yet due or already scheduled for today.
func (s *DailyScheduler) Tick(ctx context.Context) (bool, error) {
	nowUTC := s.now().UTC()
	scheduledAt := time.Date(
		nowUTC.Year(), nowUTC.Month(), nowUTC.Day(),
		s.utcHour, s.utcMinute, 0, 0, time.UTC,
	)
	if nowUTC.Before(scheduledAt) {
		return false, nil
	}

	dayKey := nowUTC.Format("2006-01-02")
	s.mu.Lock()
	if s.lastTriggeredDay == dayKey {
		s.mu.Unlock()
		return false, nil
	}
	s.mu.Unlock()

	exists, err := s.store.HasDailyRunForDate(ctx, nowUTC)
	if err != nil {
		return false, err
	}
	if exists {
		s.mu.Lock()
		s.lastTriggeredDay = dayKey
		s.mu.Unlock()
		return false, nil
	}

	run, _, err := s.store.CreateRunAndEnqueueJob(ctx, db.Run{
		RunType:        "daily",
		Status:         "queued",
		RunnerLocation: s.runnerLocation,
		JudgeMode:      s.judgeMode,
	}, map[string]any{
		"trigger": "daily_scheduler",
		"date":    dayKey,
	})
	if err != nil {
		return false, err
	}

	s.mu.Lock()
	s.lastTriggeredDay = dayKey
	s.mu.Unlock()

	if s.logger != nil && run != nil {
		s.logger.Printf("daily scheduler: enqueued daily run %s for %s UTC", run.ID, dayKey)
	}
	return true, nil
}

// Run ticks immediately and then on every PollInterval until ctx is cancelled.
func (s *DailyScheduler) Run(ctx context.Context) error {
	if ctx.Err() != nil {
		return nil
	}

	if _, err := s.Tick(ctx); err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
		if s.logger != nil {
			s.logger.Printf("daily scheduler tick error: %v", err)
		}
	}

	ticker := time.NewTicker(s.pollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if _, err := s.Tick(ctx); err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
				if s.logger != nil {
					s.logger.Printf("daily scheduler tick error: %v", err)
				}
			}
		}
	}
}
