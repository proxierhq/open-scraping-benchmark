package runner

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/proxierhq/open-scraping-benchmark/internal/adapter"
	"github.com/proxierhq/open-scraping-benchmark/internal/blobstore"
	"github.com/proxierhq/open-scraping-benchmark/internal/config"
	"github.com/proxierhq/open-scraping-benchmark/internal/db"
	"github.com/proxierhq/open-scraping-benchmark/internal/metrics"
	"github.com/proxierhq/open-scraping-benchmark/internal/snapshot"
	"github.com/proxierhq/open-scraping-benchmark/internal/verdict"
)

const (
	DefaultMockAdapterURL     = "http://mock-adapter:8090"
	DefaultAdapterURLTemplate = "http://adapter-{slug}:8090"
)

// RunStore is the persistence interface required by Runner.
type RunStore interface {
	GetRun(ctx context.Context, runID string) (*db.Run, error)
	MarkRunRunning(ctx context.Context, runID string, startedAt time.Time) error
	MarkRunCompleted(ctx context.Context, runID string, completedAt time.Time) error
	MarkRunFailed(ctx context.Context, runID string, completedAt time.Time) error
	ListContenders(ctx context.Context, enabledOnly bool) ([]db.Contender, error)
	ListTargets(ctx context.Context, enabledOnly bool) ([]db.Target, error)
	InsertAttempt(ctx context.Context, attempt db.Attempt) (int64, error)
	SaveRunRollups(ctx context.Context, runID string, rollups []metrics.ContenderRollup) error
}

// AdapterClient invokes an adapter container's POST /scrape endpoint.
type AdapterClient interface {
	Scrape(ctx context.Context, baseURL string, req adapter.ScrapeRequest) (*adapter.ScrapeResponse, error)
}

// ProxySessionProvider generates a fresh residential proxy URL per Attempt.
type ProxySessionProvider interface {
	NextSession() (proxyURL string, sessionID string, err error)
}

// SnapshotPublisher persists and publishes completed Daily Run snapshots.
type SnapshotPublisher interface {
	PublishDailySnapshot(ctx context.Context, snap snapshot.DailySnapshot) error
}

// AdapterURLFunc resolves the base HTTP URL for a given contender.
type AdapterURLFunc func(contender db.Contender) string

// DefaultAdapterURLResolver maps contenders to either the mock adapter URL (mock mode)
// or an adapter container URL derived from liveTemplate (e.g. http://adapter-{slug}:8090).
func DefaultAdapterURLResolver(mode, mockURL, liveTemplate string) AdapterURLFunc {
	if strings.TrimSpace(mockURL) == "" {
		mockURL = DefaultMockAdapterURL
	}
	if strings.TrimSpace(liveTemplate) == "" {
		liveTemplate = DefaultAdapterURLTemplate
	}
	mockURL = strings.TrimRight(strings.TrimSpace(mockURL), "/")
	liveTemplate = strings.TrimRight(strings.TrimSpace(liveTemplate), "/")

	return func(contender db.Contender) string {
		if strings.EqualFold(strings.TrimSpace(mode), "live") {
			return strings.ReplaceAll(liveTemplate, "{slug}", contender.Slug)
		}
		return mockURL
	}
}

// Options configures a Runner instance.
type Options struct {
	Store             RunStore
	AdapterClient     AdapterClient
	AdapterURL        AdapterURLFunc
	ProxySessions     ProxySessionProvider
	VerdictEngine     *verdict.Engine
	Blobs             blobstore.BlobStore
	Events            *EventHub
	SnapshotPublisher SnapshotPublisher
	RunnerMode        string
	AttemptTimeoutMS  int
	Now               func() time.Time
	Logger            *log.Logger
}

// Runner executes Daily Runs and Live Tests across all enabled contenders using
// strictly 1 worker goroutine per contender slug (concurrency = 1 active Attempt
// per adapter container during measurement).
type Runner struct {
	store             RunStore
	adapterClient     AdapterClient
	adapterURL        AdapterURLFunc
	proxySessions     ProxySessionProvider
	verdictEngine     *verdict.Engine
	blobs             blobstore.BlobStore
	events            *EventHub
	snapshotPublisher SnapshotPublisher
	runnerMode        string
	attemptTimeoutMS  int
	now               func() time.Time
	logger            *log.Logger
}

// New creates a Runner after validating required dependencies.
func New(opts Options) (*Runner, error) {
	if opts.Store == nil {
		return nil, errors.New("runner: store is required")
	}
	if opts.AdapterClient == nil {
		return nil, errors.New("runner: adapter client is required")
	}
	mode := strings.ToLower(strings.TrimSpace(opts.RunnerMode))
	if mode == "" {
		mode = config.DefaultRunnerMode
	}
	if mode == "live" && opts.ProxySessions == nil {
		return nil, errors.New("runner: proxy session provider is required in live mode")
	}

	adapterURL := opts.AdapterURL
	if adapterURL == nil {
		adapterURL = DefaultAdapterURLResolver(mode, DefaultMockAdapterURL, DefaultAdapterURLTemplate)
	}
	verdictEngine := opts.VerdictEngine
	if verdictEngine == nil {
		verdictEngine = verdict.NewEngine(nil)
	}
	timeoutMS := opts.AttemptTimeoutMS
	if timeoutMS <= 0 {
		timeoutMS = adapter.DefaultTimeoutMS
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &Runner{
		store:             opts.Store,
		adapterClient:     opts.AdapterClient,
		adapterURL:        adapterURL,
		proxySessions:     opts.ProxySessions,
		verdictEngine:     verdictEngine,
		blobs:             opts.Blobs,
		events:            opts.Events,
		snapshotPublisher: opts.SnapshotPublisher,
		runnerMode:        mode,
		attemptTimeoutMS:  timeoutMS,
		now:               nowFn,
		logger:            opts.Logger,
	}, nil
}

type runTarget struct {
	ID     *int64
	Domain string
	URL    string
}

// ExecuteRun executes all contender/target attempts for runID, stores rollups,
// emits Live Test SSE events, and invokes SnapshotPublisher on Daily Runs.
func (r *Runner) ExecuteRun(ctx context.Context, runID string) error {
	run, err := r.store.GetRun(ctx, runID)
	if err != nil {
		return fmt.Errorf("runner: load run %s: %w", runID, err)
	}

	if err := r.store.MarkRunRunning(ctx, run.ID, r.now().UTC()); err != nil {
		return fmt.Errorf("runner: mark run %s running: %w", run.ID, err)
	}

	contenders, err := r.store.ListContenders(ctx, true)
	if err != nil {
		return fmt.Errorf("runner: list enabled contenders: %w", err)
	}

	targets, err := r.resolveTargets(ctx, run)
	if err != nil {
		return err
	}

	var (
		mu              sync.Mutex
		samples         = make([]metrics.AttemptSample, 0, len(contenders)*len(targets))
		snapshotAtts    = make([]snapshot.AttemptRecord, 0, len(contenders)*len(targets))
		firstFatalErr   error
		wg              sync.WaitGroup
	)

	// Concurrency invariant: exactly 1 goroutine per enabled contender slug,
	// executing targets sequentially so each adapter container handles at most
	// 1 active Attempt during measurement.
	for _, contender := range contenders {
		contender := contender
		wg.Add(1)
		go func() {
			defer wg.Done()
			baseURL := r.adapterURL(contender)

			for _, target := range targets {
				if ctx.Err() != nil {
					return
				}
				sample, snapAtt, pubAtt, attErr := r.executeAttempt(ctx, run, contender, baseURL, target)
				if attErr != nil {
					mu.Lock()
					if firstFatalErr == nil {
						firstFatalErr = attErr
					}
					mu.Unlock()
					return
				}

				mu.Lock()
				samples = append(samples, sample)
				if run.RunType == "daily" {
					snapshotAtts = append(snapshotAtts, snapAtt)
				}
				mu.Unlock()

				if run.RunType == "live" && r.events != nil && pubAtt != nil {
					r.events.Publish(run.ID, Event{
						Type:    EventTypeAttempt,
						RunID:   run.ID,
						Attempt: pubAtt,
					})
				}
			}
		}()
	}

	wg.Wait()

	if ctx.Err() != nil {
		return ctx.Err()
	}
	if firstFatalErr != nil {
		return firstFatalErr
	}

	rollups := metrics.ComputeRollups(samples)
	if err := r.store.SaveRunRollups(ctx, run.ID, rollups); err != nil {
		return fmt.Errorf("runner: save rollups for %s: %w", run.ID, err)
	}

	completedAt := r.now().UTC()
	if err := r.store.MarkRunCompleted(ctx, run.ID, completedAt); err != nil {
		return fmt.Errorf("runner: mark run %s completed: %w", run.ID, err)
	}

	if run.RunType == "live" && r.events != nil {
		r.events.Publish(run.ID, Event{
			Type:  EventTypeDone,
			RunID: run.ID,
			Done: &DonePayload{
				RunID:       run.ID,
				Status:      "completed",
				CompletedAt: &completedAt,
			},
		})
	}

	if run.RunType == "daily" && r.snapshotPublisher != nil {
		snap := buildDailySnapshot(run, completedAt, contenders, rollups, snapshotAtts)
		if pubErr := r.snapshotPublisher.PublishDailySnapshot(ctx, snap); pubErr != nil {
			// Do not fail an already-completed DB run on transient git push issues; log cleanly.
			if r.logger != nil {
				r.logger.Printf("runner: publish daily snapshot for run %s failed: %v", run.ID, pubErr)
			}
		}
	}

	return nil
}

func (r *Runner) resolveTargets(ctx context.Context, run *db.Run) ([]runTarget, error) {
	if run.RunType == "live" {
		if run.TargetURL == nil || strings.TrimSpace(*run.TargetURL) == "" {
			return nil, errors.New("runner: live run is missing target_url")
		}
		domain := ""
		if run.NormalizedHost != nil {
			domain = *run.NormalizedHost
		}
		return []runTarget{{
			Domain: domain,
			URL:    strings.TrimSpace(*run.TargetURL),
		}}, nil
	}

	dbTargets, err := r.store.ListTargets(ctx, true)
	if err != nil {
		return nil, fmt.Errorf("runner: list enabled targets: %w", err)
	}
	out := make([]runTarget, 0, len(dbTargets))
	for _, t := range dbTargets {
		id := t.ID
		out = append(out, runTarget{
			ID:     &id,
			Domain: t.Domain,
			URL:    t.URL,
		})
	}
	return out, nil
}

func (r *Runner) executeAttempt(
	ctx context.Context,
	run *db.Run,
	contender db.Contender,
	baseURL string,
	target runTarget,
) (metrics.AttemptSample, snapshot.AttemptRecord, *db.PublicAttempt, error) {
	var proxyURL string
	if r.proxySessions != nil {
		var err error
		proxyURL, _, err = r.proxySessions.NextSession()
		if err != nil {
			return metrics.AttemptSample{}, snapshot.AttemptRecord{}, nil, fmt.Errorf("runner: generate proxy session: %w", err)
		}
	}

	scrapeReq := adapter.ScrapeRequest{
		URL:               target.URL,
		ProxyURL:          proxyURL,
		TimeoutMS:         r.attemptTimeoutMS,
		CaptureScreenshot: contender.SupportsScreenshots,
	}

	start := time.Now()
	resp, scrapeErr := r.adapterClient.Scrape(ctx, baseURL, scrapeReq)
	elapsedMS := int(time.Since(start).Milliseconds())

	if scrapeErr != nil {
		if ctx.Err() != nil {
			return metrics.AttemptSample{}, snapshot.AttemptRecord{}, nil, ctx.Err()
		}
		errMsg := scrubPotentialSecret(scrapeErr.Error(), proxyURL)
		resp = &adapter.ScrapeResponse{
			TimingMS:     elapsedMS,
			MemoryScope:  contender.MemoryScope,
			ErrorKind:    "adapter_error",
			ErrorMessage: errMsg,
		}
	}

	timingMS := resp.TimingMS
	if timingMS < 0 {
		timingMS = elapsedMS
	}
	memScope := resp.MemoryScope
	if memScope == "" {
		memScope = contender.MemoryScope
	}
	if memScope == "" {
		memScope = adapter.DefaultMemoryScope
	}

	vRes := r.verdictEngine.Evaluate(ctx, verdict.Input{
		TargetURL:           target.URL,
		FinalURL:            resp.FinalURL,
		HTTPStatus:          resp.HTTPStatus,
		Title:               resp.Title,
		ContentType:         resp.ContentType,
		BodyBytes:           resp.BodyBytes,
		VisibleTextSample:   resp.VisibleTextSample,
		HeadersSubset:       resp.HeadersSubset,
		ErrorKind:           resp.ErrorKind,
		ErrorMessage:        resp.ErrorMessage,
		IsLiveUnknownDomain: run.RunType == "live",
	})

	now := r.now().UTC()
	var (
		screenshotID        *string
		screenshotExpiresAt *time.Time
	)
	if r.blobs != nil &&
		contender.SupportsScreenshots &&
		(vRes.Verdict == verdict.VerdictPass || vRes.Verdict == verdict.VerdictBlocked) &&
		strings.TrimSpace(resp.ScreenshotWebPB64) != "" {
		if decoded, decErr := decodeBase64WebP(resp.ScreenshotWebPB64); decErr == nil {
			if blobID, putErr := r.blobs.PutWebP(ctx, decoded); putErr == nil {
				exp := blobstore.ScreenshotExpiresAt(now, run.RunType)
				screenshotID = &blobID
				screenshotExpiresAt = &exp
			} else if r.logger != nil {
				r.logger.Printf("runner: discard invalid screenshot for %s on %s: %v", contender.Slug, target.Domain, putErr)
			}
		} else if r.logger != nil {
			r.logger.Printf("runner: decode screenshot base64 failed for %s: %v", contender.Slug, decErr)
		}
	}

	var httpStatusPtr *int
	if resp.HTTPStatus > 0 {
		code := resp.HTTPStatus
		httpStatusPtr = &code
	}
	var bodyBytesPtr *int64
	if resp.BodyBytes > 0 {
		b := resp.BodyBytes
		bodyBytesPtr = &b
	}

	att := db.Attempt{
		RunID:               run.ID,
		ContenderSlug:       contender.Slug,
		TargetID:            target.ID,
		TargetURL:           target.URL,
		Verdict:             string(vRes.Verdict),
		VerdictSource:       string(vRes.Source),
		VerdictReason:       vRes.Reason,
		VisibleTextSample:   vRes.SanitizedVisibleText,
		JudgeModel:          vRes.JudgeModel,
		Confidence:          vRes.Confidence,
		HTTPStatus:          httpStatusPtr,
		FinalURL:            nonEmptyPtr(resp.FinalURL),
		Title:               nonEmptyPtr(resp.Title),
		ContentType:         nonEmptyPtr(resp.ContentType),
		BodyBytes:           bodyBytesPtr,
		TimingMS:            timingMS,
		PeakMemoryMB:        resp.PeakMemoryMB,
		MemoryScope:         memScope,
		ErrorKind:           nonEmptyPtr(resp.ErrorKind),
		ErrorMessage:        nonEmptyPtr(scrubPotentialSecret(resp.ErrorMessage, proxyURL)),
		ScreenshotID:        screenshotID,
		ScreenshotExpiresAt: screenshotExpiresAt,
		ScreenshotPinned:    false,
	}

	attemptID, err := r.store.InsertAttempt(ctx, att)
	if err != nil {
		return metrics.AttemptSample{}, snapshot.AttemptRecord{}, nil, fmt.Errorf("runner: persist attempt for %s: %w", contender.Slug, err)
	}

	sample := metrics.AttemptSample{
		ContenderSlug: contender.Slug,
		Verdict:       att.Verdict,
		TimingMS:      att.TimingMS,
		PeakMemoryMB:  att.PeakMemoryMB,
	}

	snapDomain := target.Domain
	if snapDomain == "" {
		snapDomain = target.URL
	}
	snapAtt := snapshot.AttemptRecord{
		ContenderSlug: contender.Slug,
		Domain:        snapDomain,
		Verdict:       att.Verdict,
		VerdictReason: att.VerdictReason,
		VerdictSource: att.VerdictSource,
		JudgeModel:    att.JudgeModel,
		Confidence:    att.Confidence,
		HTTPStatus:    att.HTTPStatus,
		TimingMS:      att.TimingMS,
		PeakMemoryMB:  att.PeakMemoryMB,
		MemoryScope:   att.MemoryScope,
	}

	// Build strictly public-safe event payload (NEVER includes VisibleTextSample or raw HTML).
	pubAtt := &db.PublicAttempt{
		ID:            attemptID,
		RunID:         run.ID,
		ContenderSlug: contender.Slug,
		ContenderName: contender.DisplayName,
		ContenderKind: contender.Kind,
		TargetURL:     att.TargetURL,
		Verdict:       att.Verdict,
		VerdictSource: att.VerdictSource,
		VerdictReason: att.VerdictReason,
		JudgeModel:    att.JudgeModel,
		Confidence:    att.Confidence,
		HTTPStatus:    att.HTTPStatus,
		FinalURL:      att.FinalURL,
		Title:         att.Title,
		ContentType:   att.ContentType,
		BodyBytes:     att.BodyBytes,
		TimingMS:      att.TimingMS,
		PeakMemoryMB:  att.PeakMemoryMB,
		MemoryScope:   att.MemoryScope,
		ErrorKind:     att.ErrorKind,
		ScreenshotID:  att.ScreenshotID,
		ScreenshotURL: db.ScreenshotPath(att.ScreenshotID),
		CreatedAt:     now,
	}

	return sample, snapAtt, pubAtt, nil
}

func buildDailySnapshot(
	run *db.Run,
	completedAt time.Time,
	contenders []db.Contender,
	rollups []metrics.ContenderRollup,
	attempts []snapshot.AttemptRecord,
) snapshot.DailySnapshot {
	metaBySlug := make(map[string]db.Contender, len(contenders))
	for _, c := range contenders {
		metaBySlug[c.Slug] = c
	}

	summaries := make([]snapshot.ContenderSummary, 0, len(rollups))
	for _, r := range rollups {
		c := metaBySlug[r.ContenderSlug]
		summaries = append(summaries, snapshot.ContenderSummary{
			ContenderRollup: r,
			DisplayName:     c.DisplayName,
			Kind:            c.Kind,
		})
	}

	return snapshot.DailySnapshot{
		SchemaVersion:   snapshot.SchemaVersion,
		RunID:           run.ID,
		Date:            completedAt.UTC().Format("2006-01-02"),
		RunnerLocation:  run.RunnerLocation,
		JudgeMode:       run.JudgeMode,
		CompletedAt:     completedAt.UTC(),
		RankingCriteria: append([]string(nil), metrics.RankingCriteria...),
		Contenders:      summaries,
		Attempts:        attempts,
	}.Normalize()
}

func decodeBase64WebP(encoded string) ([]byte, error) {
	cleaned := strings.TrimSpace(encoded)
	if cleaned == "" {
		return nil, errors.New("empty screenshot payload")
	}
	if b, err := base64.StdEncoding.DecodeString(cleaned); err == nil {
		return b, nil
	}
	return base64.RawStdEncoding.DecodeString(cleaned)
}

func nonEmptyPtr(s string) *string {
	t := strings.TrimSpace(s)
	if t == "" {
		return nil
	}
	return &t
}

func scrubPotentialSecret(msg, secret string) string {
	if secret == "" || msg == "" {
		return msg
	}
	return strings.ReplaceAll(msg, secret, config.ScrubProxyURL(secret))
}
