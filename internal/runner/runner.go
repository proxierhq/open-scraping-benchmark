package runner

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/proxierhq/open-scraping-benchmark/internal/adapter"
	"github.com/proxierhq/open-scraping-benchmark/internal/blobstore"
	"github.com/proxierhq/open-scraping-benchmark/internal/config"
	"github.com/proxierhq/open-scraping-benchmark/internal/db"
	"github.com/proxierhq/open-scraping-benchmark/internal/metrics"
	"github.com/proxierhq/open-scraping-benchmark/internal/snapshot"
	"github.com/proxierhq/open-scraping-benchmark/internal/ssrf"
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
	ListAttemptsByRun(ctx context.Context, runID string) ([]db.Attempt, error)
	ListSnapshotAttemptsByRun(ctx context.Context, runID string) ([]db.SnapshotAttempt, error)
	InsertAttemptIdempotent(ctx context.Context, attempt db.Attempt) (int64, bool, error)
	StagePendingScreenshotDeletion(ctx context.Context, screenshotID string) error
	SaveRunRollups(ctx context.Context, runID string, rollups []metrics.ContenderRollup) error
	EnqueueJob(ctx context.Context, jobType, runID string, payload any, maxAttempts int) (*db.Job, error)
}

var _ RunStore = (*db.Store)(nil)

// ClaimFencedRunStore is optionally implemented by stores that atomically
// verify an active bench.jobs lease before persisting final rollups and marking
// a run completed.
type ClaimFencedRunStore interface {
	FinalizeRunWithClaim(ctx context.Context, runID string, rollups []metrics.ContenderRollup, completedAt time.Time, jobID int64, claimToken string) error
}

var _ ClaimFencedRunStore = (*db.Store)(nil)

// AdapterClient invokes an adapter container's POST /scrape endpoint.
type AdapterClient interface {
	Scrape(ctx context.Context, baseURL string, req adapter.ScrapeRequest) (*adapter.ScrapeResponse, error)
}

// ProxySessionProvider generates a fresh residential proxy URL per Attempt.
type ProxySessionProvider interface {
	NextSession() (proxyURL string, sessionID string, err error)
}

// LiveEgressProxy wraps an adapter's outbound traffic (for both Daily Runs and
// Live Tests) behind an SSRF- and blocklist-enforcing forward proxy using an
// ephemeral per-attempt session token.
type LiveEgressProxy interface {
	RegisterSession(upstreamProxyURL string) (proxyURL string, cleanup func(), err error)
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

const (
	defaultMaxProxyRetries = 2
	defaultProxyRetryDelay = 300 * time.Millisecond
)

// Options configures a Runner instance.
type Options struct {
	Store             RunStore
	AdapterClient     AdapterClient
	AdapterURL        AdapterURLFunc
	ProxySessions     ProxySessionProvider
	LiveEgressProxy   LiveEgressProxy
	Validator         *ssrf.Validator
	VerdictEngine     *verdict.Engine
	Blobs             blobstore.BlobStore
	Events            *EventHub
	SnapshotPublisher SnapshotPublisher
	RunnerMode        string
	AttemptTimeoutMS  int
	MaxProxyRetries   int
	ProxyRetryDelay   time.Duration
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
	liveEgressProxy   LiveEgressProxy
	validator         *ssrf.Validator
	verdictEngine     *verdict.Engine
	blobs             blobstore.BlobStore
	events            *EventHub
	snapshotPublisher SnapshotPublisher
	runnerMode        string
	attemptTimeoutMS  int
	maxProxyRetries   int
	proxyRetryDelay   time.Duration
	contenderGates    *contenderGateMap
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
	if mode == "live" {
		if opts.ProxySessions == nil {
			return nil, errors.New("runner: proxy session provider is required in live mode")
		}
		if err := validateLiveEgressProxy(opts.LiveEgressProxy); err != nil {
			return nil, err
		}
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
	maxProxyRetries := opts.MaxProxyRetries
	if maxProxyRetries < 0 {
		maxProxyRetries = 0
	} else if maxProxyRetries == 0 {
		maxProxyRetries = defaultMaxProxyRetries
	}
	proxyRetryDelay := opts.ProxyRetryDelay
	if proxyRetryDelay < 0 {
		proxyRetryDelay = 0
	} else if proxyRetryDelay == 0 {
		proxyRetryDelay = defaultProxyRetryDelay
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
		liveEgressProxy:   opts.LiveEgressProxy,
		validator:         opts.Validator,
		verdictEngine:     verdictEngine,
		blobs:             opts.Blobs,
		events:            opts.Events,
		snapshotPublisher: opts.SnapshotPublisher,
		runnerMode:        mode,
		attemptTimeoutMS:  timeoutMS,
		maxProxyRetries:   maxProxyRetries,
		proxyRetryDelay:   proxyRetryDelay,
		contenderGates:    newContenderGateMap(),
		now:               nowFn,
		logger:            opts.Logger,
	}, nil
}

type runTarget struct {
	ID          *int64
	Domain      string
	StoredURL   string
	DispatchURL string
}

// ValidateLiveEgressAddr verifies that an egress proxy advertise address is a
// valid, non-empty, non-loopback, non-unspecified host:port with a valid TCP port.
func ValidateLiveEgressAddr(raw string) error {
	adv := strings.TrimSpace(raw)
	if adv == "" {
		return errors.New("egress proxy advertise address is required in live mode")
	}
	host, portStr, err := net.SplitHostPort(adv)
	if err != nil {
		return fmt.Errorf("invalid egress proxy advertise address %q: must be host:port", adv)
	}
	host = strings.TrimSpace(host)
	portStr = strings.TrimSpace(portStr)
	if host == "" || portStr == "" {
		return fmt.Errorf("invalid egress proxy advertise address %q: empty host or port", adv)
	}
	if strings.IndexFunc(host, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) != -1 {
		return fmt.Errorf("invalid egress proxy advertise address %q: host contains whitespace or control characters", adv)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid egress proxy advertise address %q: port must be 1..65535", adv)
	}
	cleanHost := strings.TrimSuffix(host, ".")
	if cleanHost == "" || strings.EqualFold(cleanHost, "localhost") || strings.HasSuffix(strings.ToLower(cleanHost), ".localhost") {
		return fmt.Errorf("invalid egress proxy advertise address %q: loopback host is not allowed in live mode", adv)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		unmapped := addr.Unmap()
		if unmapped.IsLoopback() || unmapped.IsUnspecified() {
			return fmt.Errorf("invalid egress proxy advertise address %q: loopback or unspecified IP is not allowed in live mode", adv)
		}
	}
	return nil
}

func validateLiveEgressProxy(ep LiveEgressProxy) error {
	if ep == nil {
		return errors.New("runner: live egress SSRF proxy is required in live mode")
	}
	if addrProvider, ok := ep.(interface{ Addr() string }); ok {
		if err := ValidateLiveEgressAddr(addrProvider.Addr()); err != nil {
			return fmt.Errorf("runner: %w", err)
		}
	}
	return nil
}

type attemptWorkKey struct {
	contenderSlug string
	targetID      int64
	targetURL     string
}

func makeWorkKey(contenderSlug string, targetID *int64, targetURL string) attemptWorkKey {
	var tid int64
	if targetID != nil {
		tid = *targetID
	}
	return attemptWorkKey{
		contenderSlug: contenderSlug,
		targetID:      tid,
		targetURL:     targetURL,
	}
}

// ExecuteRun executes all missing contender/target attempts for runID (resuming
// idempotently on retry), computes and stores rollups strictly from the full
// persisted attempt set in the database, emits origin-only Live Test SSE events,
// and enqueues a retryable `snapshot` job on completed Daily Runs.
func (r *Runner) ExecuteRun(ctx context.Context, runID string) error {
	run, err := r.store.GetRun(ctx, runID)
	if err != nil {
		return fmt.Errorf("runner: load run %s: %w", runID, err)
	}

	// If a previous worker already completed the run (e.g., failed only while
	// enqueuing the snapshot job), do not rerun any benchmark attempts.
	if run.Status == "completed" {
		if run.RunType == "daily" && r.snapshotPublisher != nil {
			completedAt := r.now().UTC()
			if run.CompletedAt != nil {
				completedAt = run.CompletedAt.UTC()
			}
			if _, err := r.store.EnqueueJob(ctx, "snapshot", run.ID, map[string]any{
				"date": completedAt.Format("2006-01-02"),
			}, db.DefaultJobMaxAttempts); err != nil {
				return fmt.Errorf("runner: enqueue snapshot job for completed run %s: %w", run.ID, err)
			}
		}
		return nil
	}

	if r.runnerMode == "live" {
		if r.proxySessions == nil {
			return errors.New("runner: proxy session provider is required in live mode")
		}
		if err := validateLiveEgressProxy(r.liveEgressProxy); err != nil {
			return err
		}
	}

	startedAt := r.now().UTC()
	if run.StartedAt != nil {
		startedAt = run.StartedAt.UTC()
	}
	if err := r.store.MarkRunRunning(ctx, run.ID, startedAt); err != nil {
		return fmt.Errorf("runner: mark run %s running: %w", run.ID, err)
	}
	if run.RunType == "live" && r.events != nil {
		r.events.Publish(run.ID, Event{
			Type:  EventTypeStatus,
			RunID: run.ID,
			Status: &StatusPayload{
				RunID:     run.ID,
				Status:    "running",
				StartedAt: &startedAt,
			},
		})
	}

	var contenders []db.Contender
	if run.RunType == "live" && len(run.RosterSlugs) > 0 {
		// Resume/execute strictly against the persisted roster captured at admission so
		// retries never combine two different rosters if an admin toggles flags mid-run.
		allContenders, listErr := r.store.ListContenders(ctx, false)
		if listErr != nil {
			return fmt.Errorf("runner: list contenders for persisted roster: %w", listErr)
		}
		bySlug := make(map[string]db.Contender, len(allContenders))
		for _, c := range allContenders {
			bySlug[c.Slug] = c
		}
		contenders = make([]db.Contender, 0, len(run.RosterSlugs))
		for _, slug := range run.RosterSlugs {
			if c, ok := bySlug[slug]; ok {
				contenders = append(contenders, c)
			}
		}
	} else {
		var listErr error
		contenders, listErr = r.store.ListContenders(ctx, true)
		if listErr != nil {
			return fmt.Errorf("runner: list enabled contenders: %w", listErr)
		}
		if run.RunType == "live" {
			// Legacy live run without persisted roster_slugs: exclude any contender
			// whose flags were modified after run admission so retries cannot pull in
			// engines enabled mid-run.
			liveContenders := make([]db.Contender, 0, len(contenders))
			for _, c := range contenders {
				if !c.LiveTestEnabled {
					continue
				}
				if !run.CreatedAt.IsZero() && c.UpdatedAt.After(run.CreatedAt) {
					continue
				}
				liveContenders = append(liveContenders, c)
			}
			contenders = liveContenders
		}
	}

	if run.RunType == "live" && len(contenders) == 0 {
		failedAt := r.now().UTC()
		_ = r.store.MarkRunFailed(ctx, run.ID, failedAt)
		if r.events != nil {
			r.events.Publish(run.ID, Event{
				Type:  EventTypeDone,
				RunID: run.ID,
				Done: &DonePayload{
					RunID:       run.ID,
					Status:      "failed",
					CompletedAt: &failedAt,
				},
			})
		}
		return fmt.Errorf("runner: live test %s has no eligible contenders", run.ID)
	}

	targets, err := r.resolveTargets(ctx, run)
	if err != nil {
		return err
	}

	// Load already-committed attempts for idempotent resume on retry.
	existingAttempts, err := r.store.ListAttemptsByRun(ctx, run.ID)
	if err != nil {
		return fmt.Errorf("runner: load existing attempts for %s: %w", run.ID, err)
	}
	completedWork := make(map[attemptWorkKey]struct{}, len(existingAttempts))
	for _, att := range existingAttempts {
		completedWork[makeWorkKey(att.ContenderSlug, att.TargetID, att.TargetURL)] = struct{}{}
	}

	// Load any already-saved per-run installed versions so retries after
	// SaveRunRollups (e.g., if MarkRunCompleted failed transiently) strictly
	// preserve the recorded version instead of overwriting it with a newer deploy.
	savedRunVersions := make(map[string]string)
	if versionLoader, ok := r.store.(interface {
		ListRunInstalledVersions(ctx context.Context, runID string) (map[string]string, error)
	}); ok {
		loaded, loadErr := versionLoader.ListRunInstalledVersions(ctx, run.ID)
		if loadErr != nil {
			return fmt.Errorf("runner: load saved installed versions for %s: %w", run.ID, loadErr)
		}
		savedRunVersions = loaded
	}

	var (
		mu               sync.Mutex
		firstFatalErr    error
		observedVersions = make(map[string]string, len(contenders))
		wg               sync.WaitGroup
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
			versionRecorded := savedRunVersions[contender.Slug] != ""

			// Probe GET /healthz once per contender before committing its first
			// dispatched attempt so a restart immediately after InsertAttempt
			// cannot leave a finished contender without a recorded version.
			// Policy-skipped targets return before adapter dispatch, so
			// zero-dispatch retries never probe /healthz.
			recordVersionOnce := func(probeCtx context.Context) error {
				if err := probeCtx.Err(); err != nil {
					return err
				}
				if versionRecorded {
					return nil
				}
				versionRecorded = true

				var ver string
				if r.contenderGates != nil {
					if releaseSlot, gateErr := r.contenderGates.Acquire(probeCtx, contender.Slug, run.RunType == "live"); gateErr == nil {
						ver = func() string {
							defer releaseSlot()
							return r.probeAdapterVersion(probeCtx, baseURL)
						}()
					}
				} else {
					ver = r.probeAdapterVersion(probeCtx, baseURL)
				}
				if ver == "" {
					return nil
				}

				if claim, hasClaim := JobClaimFromContext(probeCtx); hasClaim {
					if fencedRecorder, ok := r.store.(interface {
						RecordRunContenderVersionWithClaim(ctx context.Context, runID, slug, version string, jobID int64, claimToken string) error
					}); ok {
						if recErr := fencedRecorder.RecordRunContenderVersionWithClaim(probeCtx, run.ID, contender.Slug, ver, claim.JobID, claim.ClaimToken); recErr != nil {
							if errors.Is(recErr, db.ErrJobLeaseLost) {
								return recErr
							}
							if r.logger != nil {
								r.logger.Printf("runner: record fenced per-run installed_version for %s/%s: %v", run.ID, contender.Slug, recErr)
							}
						}
					} else if runVersionRecorder, ok := r.store.(interface {
						RecordRunContenderVersion(ctx context.Context, runID, slug, version string) error
					}); ok {
						if recErr := runVersionRecorder.RecordRunContenderVersion(probeCtx, run.ID, contender.Slug, ver); recErr != nil && r.logger != nil {
							r.logger.Printf("runner: record per-run installed_version for %s/%s: %v", run.ID, contender.Slug, recErr)
						}
					}
				} else if runVersionRecorder, ok := r.store.(interface {
					RecordRunContenderVersion(ctx context.Context, runID, slug, version string) error
				}); ok {
					if recErr := runVersionRecorder.RecordRunContenderVersion(probeCtx, run.ID, contender.Slug, ver); recErr != nil && r.logger != nil {
						r.logger.Printf("runner: record per-run installed_version for %s/%s: %v", run.ID, contender.Slug, recErr)
					}
				}

				mu.Lock()
				observedVersions[contender.Slug] = ver
				mu.Unlock()
				if updater, ok := r.store.(interface {
					UpdateContenderInstalledVersion(ctx context.Context, slug, version string) error
				}); ok {
					if updErr := updater.UpdateContenderInstalledVersion(probeCtx, contender.Slug, ver); updErr != nil && r.logger != nil {
						r.logger.Printf("runner: record installed_version for %s: %v", contender.Slug, updErr)
					}
				}
				return nil
			}

			for _, target := range targets {
				if ctx.Err() != nil {
					return
				}
				if _, alreadyDone := completedWork[makeWorkKey(contender.Slug, target.ID, target.StoredURL)]; alreadyDone {
					continue
				}

				pubAtt, inserted, attErr := r.executeAttempt(ctx, run, contender, baseURL, target, recordVersionOnce)
				if attErr != nil {
					mu.Lock()
					if firstFatalErr == nil {
						firstFatalErr = attErr
					}
					mu.Unlock()
					return
				}

				if run.RunType == "live" && r.events != nil && pubAtt != nil && inserted {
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

	// Build rollups strictly from the full persisted attempt set in the database
	// so retried/resumed runs always produce exact rollups across all phases.
	persistedAttempts, err := r.store.ListAttemptsByRun(ctx, run.ID)
	if err != nil {
		return fmt.Errorf("runner: load persisted attempts for rollups %s: %w", run.ID, err)
	}
	rollups := rollupsFromAttempts(persistedAttempts)
	for i := range rollups {
		slug := rollups[i].ContenderSlug
		if ver := savedRunVersions[slug]; ver != "" {
			v := ver
			rollups[i].InstalledVersion = &v
		} else if ver := observedVersions[slug]; ver != "" {
			v := ver
			rollups[i].InstalledVersion = &v
		}
	}
	completedAt := r.now().UTC()
	if claim, hasClaim := JobClaimFromContext(ctx); hasClaim {
		if fenced, ok := r.store.(ClaimFencedRunStore); ok {
			if err := fenced.FinalizeRunWithClaim(ctx, run.ID, rollups, completedAt, claim.JobID, claim.ClaimToken); err != nil {
				return fmt.Errorf("runner: finalize run %s: %w", run.ID, err)
			}
			goto afterFinalize
		}
	}
	if err := r.store.SaveRunRollups(ctx, run.ID, rollups); err != nil {
		return fmt.Errorf("runner: save rollups for %s: %w", run.ID, err)
	}
	if err := r.store.MarkRunCompleted(ctx, run.ID, completedAt); err != nil {
		return fmt.Errorf("runner: mark run %s completed: %w", run.ID, err)
	}

afterFinalize:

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
		if _, err := r.store.EnqueueJob(ctx, "snapshot", run.ID, map[string]any{
			"date": completedAt.Format("2006-01-02"),
		}, db.DefaultJobMaxAttempts); err != nil {
			return fmt.Errorf("runner: enqueue snapshot job for run %s: %w", run.ID, err)
		}
	}

	return nil
}

// ExecuteSnapshot builds a DailySnapshot strictly from the persisted database
// state for runID and publishes it via SnapshotPublisher. Returning an error
// allows the queue Worker to retry snapshot publishing with bounded backoff
// without ever rerunning benchmark attempts.
func (r *Runner) ExecuteSnapshot(ctx context.Context, runID string) error {
	if r.snapshotPublisher == nil {
		return nil
	}

	run, err := r.store.GetRun(ctx, runID)
	if err != nil {
		return fmt.Errorf("runner snapshot: load run %s: %w", runID, err)
	}
	if run.RunType != "daily" {
		return fmt.Errorf("runner snapshot: run %s has unsupported run_type %q", runID, run.RunType)
	}

	contenders, err := r.store.ListContenders(ctx, false)
	if err != nil {
		return fmt.Errorf("runner snapshot: list contenders: %w", err)
	}

	persistedAttempts, err := r.store.ListAttemptsByRun(ctx, run.ID)
	if err != nil {
		return fmt.Errorf("runner snapshot: list persisted attempts for %s: %w", run.ID, err)
	}
	rollups := rollupsFromAttempts(persistedAttempts)
	if versionLoader, ok := r.store.(interface {
		ListRunInstalledVersions(ctx context.Context, runID string) (map[string]string, error)
	}); ok {
		runVersions, loadErr := versionLoader.ListRunInstalledVersions(ctx, run.ID)
		if loadErr != nil {
			return fmt.Errorf("runner snapshot: list run installed versions for %s: %w", run.ID, loadErr)
		}
		for i := range rollups {
			if ver := runVersions[rollups[i].ContenderSlug]; ver != "" {
				v := ver
				rollups[i].InstalledVersion = &v
			}
		}
	}

	snapDBAttempts, err := r.store.ListSnapshotAttemptsByRun(ctx, run.ID)
	if err != nil {
		return fmt.Errorf("runner snapshot: list snapshot attempts for %s: %w", run.ID, err)
	}
	snapAtts := make([]snapshot.AttemptRecord, 0, len(snapDBAttempts))
	for _, a := range snapDBAttempts {
		snapAtts = append(snapAtts, snapshot.AttemptRecord{
			ContenderSlug:   a.ContenderSlug,
			Domain:          a.Domain,
			Verdict:         a.Verdict,
			VerdictReason:   a.VerdictReason,
			VerdictSource:   a.VerdictSource,
			EvidenceQuality: a.EvidenceQuality,
			JudgeModel:      a.JudgeModel,
			Confidence:      a.Confidence,
			HTTPStatus:      a.HTTPStatus,
			TimingMS:        a.TimingMS,
			PeakMemoryMB:    a.PeakMemoryMB,
			MemoryScope:     a.MemoryScope,
		})
	}

	completedAt := r.now().UTC()
	if run.CompletedAt != nil {
		completedAt = run.CompletedAt.UTC()
	}

	snap := buildDailySnapshot(run, completedAt, contenders, rollups, snapAtts)
	if err := r.snapshotPublisher.PublishDailySnapshot(ctx, snap); err != nil {
		return fmt.Errorf("runner snapshot: publish daily snapshot for %s: %w", run.ID, err)
	}
	return nil
}

func rollupsFromAttempts(attempts []db.Attempt) []metrics.ContenderRollup {
	samples := make([]metrics.AttemptSample, 0, len(attempts))
	for _, a := range attempts {
		samples = append(samples, metrics.AttemptSample{
			ContenderSlug: a.ContenderSlug,
			Verdict:       a.Verdict,
			TimingMS:      a.TimingMS,
			PeakMemoryMB:  a.PeakMemoryMB,
		})
	}
	return metrics.ComputeRollups(samples)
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
		rawURL := strings.TrimSpace(*run.TargetURL)
		return []runTarget{{
			Domain:      domain,
			StoredURL:   rawURL,
			DispatchURL: rawURL,
		}}, nil
	}

	dbTargets, err := r.store.ListTargets(ctx, true)
	if err != nil {
		return nil, fmt.Errorf("runner: list enabled targets: %w", err)
	}
	out := make([]runTarget, 0, len(dbTargets))
	for _, t := range dbTargets {
		id := t.ID
		rt := runTarget{
			ID:          &id,
			Domain:      t.Domain,
			StoredURL:   t.URL,
			DispatchURL: t.URL,
		}
		if r.validator != nil {
			normURL, valErr := r.validateTarget(ctx, rt)
			if valErr != nil {
				if isSSRFPolicyRejection(valErr) {
					if r.logger != nil {
						r.logger.Printf("runner: skipping daily target id=%d domain=%q due to SSRF/blocklist policy: %v",
							t.ID, t.Domain, valErr)
					}
					continue
				}
				return nil, fmt.Errorf("runner: validate daily target %q: %w", t.Domain, valErr)
			}
			rt.DispatchURL = normURL
		}
		out = append(out, rt)
	}
	return out, nil
}

func (r *Runner) validateTarget(ctx context.Context, target runTarget) (string, error) {
	rawURL := target.DispatchURL
	if rawURL == "" {
		rawURL = target.StoredURL
	}
	if r.validator == nil {
		return rawURL, nil
	}
	if dom := strings.TrimSpace(target.Domain); dom != "" {
		if err := r.validator.CheckPolicy(ctx, dom); err != nil {
			return "", err
		}
	}
	norm, _, err := r.validator.ValidateURL(ctx, rawURL)
	if err != nil {
		return "", err
	}
	return norm.URL, nil
}

func isSSRFPolicyRejection(err error) bool {
	return errors.Is(err, ssrf.ErrInvalidURL) ||
		errors.Is(err, ssrf.ErrUnsupportedScheme) ||
		errors.Is(err, ssrf.ErrDisallowedPort) ||
		errors.Is(err, ssrf.ErrIPAddressNotAllowed) ||
		errors.Is(err, ssrf.ErrRestrictedDomain) ||
		errors.Is(err, ssrf.ErrBlocklistedDomain) ||
		errors.Is(err, ssrf.ErrDisallowedIP) ||
		errors.Is(err, ssrf.ErrTooManyRedirects)
}

func (r *Runner) executeAttempt(
	ctx context.Context,
	run *db.Run,
	contender db.Contender,
	baseURL string,
	target runTarget,
	beforeCommit func(context.Context) error,
) (*db.PublicAttempt, bool, error) {
	dispatchURL := target.DispatchURL
	if dispatchURL == "" {
		dispatchURL = target.StoredURL
	}
	if r.validator != nil {
		normURL, valErr := r.validateTarget(ctx, target)
		if valErr != nil {
			if isSSRFPolicyRejection(valErr) {
				if r.logger != nil {
					r.logger.Printf("runner: skipping %s attempt for %s on %q due to SSRF/blocklist policy: %v",
						run.RunType, contender.Slug, target.Domain, valErr)
				}
				return nil, false, nil
			}
			return nil, false, fmt.Errorf("runner: validate target %q: %w", target.Domain, valErr)
		}
		dispatchURL = normURL
	}

	var (
		resp             *adapter.ScrapeResponse
		elapsedMS        int
		upstreamProxyURL string
		adapterProxyURL  string
	)
	maxTries := 1
	if run.RunType == "daily" && r.proxySessions != nil && r.maxProxyRetries > 0 {
		maxTries = 1 + r.maxProxyRetries
	}
	for tryIdx := 0; tryIdx < maxTries; tryIdx++ {
		if tryIdx > 0 && r.proxyRetryDelay > 0 {
			timer := time.NewTimer(r.proxyRetryDelay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, false, ctx.Err()
			case <-timer.C:
			}
		}
		var err error
		resp, elapsedMS, upstreamProxyURL, adapterProxyURL, err = r.invokeAttemptOnce(ctx, contender, baseURL, target, dispatchURL, run.RunType == "live")
		if err != nil {
			return nil, false, err
		}
		normalizeChromeProxyErrorResponse(resp)
		if tryIdx+1 < maxTries && isRetryableProxyError(resp) {
			if r.logger != nil {
				r.logger.Printf("runner: retrying %s on %q after transient proxy error (try %d/%d)",
					contender.Slug, target.Domain, tryIdx+1, maxTries)
			}
			continue
		}
		break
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

	var (
		screenshotBytes    []byte
		preEvidenceQuality verdict.EvidenceQuality
	)
	if contender.SupportsScreenshots && strings.TrimSpace(resp.ScreenshotWebPB64) != "" {
		decoded, decErr := decodeBase64WebP(resp.ScreenshotWebPB64)
		if decErr == nil {
			screenshotBytes = decoded
		} else {
			preEvidenceQuality = verdict.EvidenceDecodeError
			if r.logger != nil {
				r.logger.Printf("runner: decode screenshot base64 failed for %s: %v", contender.Slug, decErr)
			}
		}
	}

	vRes := r.verdictEngine.Evaluate(ctx, verdict.Input{
		TargetURL:             dispatchURL,
		FinalURL:              resp.FinalURL,
		HTTPStatus:            resp.HTTPStatus,
		Title:                 resp.Title,
		ContentType:           resp.ContentType,
		BodyBytes:             resp.BodyBytes,
		VisibleTextSample:     resp.VisibleTextSample,
		VisibleTextChars:      resp.VisibleTextChars,
		VisibleTextIsRendered: resp.VisibleTextIsRendered,
		ContenderKind:         contender.Kind,
		HeadersSubset:         resp.HeadersSubset,
		ErrorKind:             resp.ErrorKind,
		ErrorMessage:          resp.ErrorMessage,
		IsLiveUnknownDomain:   run.RunType == "live",
		ScreenshotBytes:       screenshotBytes,
		EvidenceQuality:       preEvidenceQuality,
	})

	now := r.now().UTC()
	var (
		screenshotID        *string
		screenshotExpiresAt *time.Time
	)
	if r.blobs != nil &&
		contender.SupportsScreenshots &&
		(vRes.Verdict == verdict.VerdictPass || vRes.Verdict == verdict.VerdictBlocked) &&
		len(screenshotBytes) > 0 {
		if blobID, putErr := r.blobs.PutWebP(ctx, screenshotBytes); putErr == nil {
			// Durably stage blobID in bench.pending_screenshot_deletions BEFORE
			// InsertAttempt so a crash or DB error between PutWebP and InsertAttempt
			// is automatically recovered by the janitor with zero orphaned blobs.
			if stageErr := r.store.StagePendingScreenshotDeletion(ctx, blobID); stageErr != nil {
				_ = r.blobs.Delete(context.Background(), blobID)
				return nil, false, fmt.Errorf("runner: stage screenshot deletion for %s: %w", contender.Slug, stageErr)
			}
			exp := blobstore.ScreenshotExpiresAt(now, run.RunType)
			screenshotID = &blobID
			screenshotExpiresAt = &exp
		} else if r.logger != nil {
			r.logger.Printf("runner: discard invalid screenshot for %s on %s: %v", contender.Slug, target.Domain, putErr)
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

	cleanErrMsg := scrubPotentialSecret(scrubPotentialSecret(resp.ErrorMessage, upstreamProxyURL), adapterProxyURL)
	att := db.Attempt{
		RunID:               run.ID,
		ContenderSlug:       contender.Slug,
		TargetID:            target.ID,
		TargetURL:           target.StoredURL,
		Verdict:             string(vRes.Verdict),
		VerdictSource:       string(vRes.Source),
		VerdictReason:       vRes.Reason,
		EvidenceQuality:     string(vRes.EvidenceQuality),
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
		ErrorMessage:        nonEmptyPtr(cleanErrMsg),
		ScreenshotID:        screenshotID,
		ScreenshotExpiresAt: screenshotExpiresAt,
		ScreenshotPinned:    false,
	}

	if beforeCommit != nil {
		if err := beforeCommit(ctx); err != nil {
			return nil, false, err
		}
	}

	attemptID, inserted, err := r.store.InsertAttemptIdempotent(ctx, att)
	if err != nil {
		return nil, false, fmt.Errorf("runner: persist attempt for %s: %w", contender.Slug, err)
	}

	supportsScreenshots := contender.SupportsScreenshots
	// Build strictly public-safe event payload (NEVER includes VisibleTextSample or raw HTML).
	pubAtt := db.PublicAttempt{
		ID:                  attemptID,
		RunID:               run.ID,
		ContenderSlug:       contender.Slug,
		ContenderName:       contender.DisplayName,
		ContenderKind:       contender.Kind,
		SupportsScreenshots: &supportsScreenshots,
		TargetURL:           att.TargetURL,
		Verdict:         att.Verdict,
		VerdictSource:   att.VerdictSource,
		VerdictReason:   att.VerdictReason,
		EvidenceQuality: att.EvidenceQuality,
		JudgeModel:      att.JudgeModel,
		Confidence:      att.Confidence,
		HTTPStatus:      att.HTTPStatus,
		FinalURL:        att.FinalURL,
		Title:           att.Title,
		ContentType:     att.ContentType,
		BodyBytes:       att.BodyBytes,
		TimingMS:        att.TimingMS,
		PeakMemoryMB:    att.PeakMemoryMB,
		MemoryScope:     att.MemoryScope,
		ErrorKind:       att.ErrorKind,
		ScreenshotID:    att.ScreenshotID,
		ScreenshotURL:   db.ScreenshotPath(att.ScreenshotID),
		CreatedAt:       now,
	}
	if run.RunType == "live" {
		normHost := ""
		if run.NormalizedHost != nil {
			normHost = *run.NormalizedHost
		}
		pubAtt = db.SanitizePublicLiveAttempt(pubAtt, normHost)
	}

	return &pubAtt, inserted, nil
}

func isRetryableProxyError(resp *adapter.ScrapeResponse) bool {
	if resp == nil {
		return false
	}
	// Never retry permanent proxy authentication (HTTP 407) or policy denial (HTTP 403).
	if resp.HTTPStatus == 407 || resp.HTTPStatus == 403 {
		return false
	}
	kind := strings.ToLower(strings.TrimSpace(resp.ErrorKind))
	if kind == "proxy_auth" {
		return false
	}
	switch kind {
	case "proxy", "proxy_error", "proxy_connect_error":
	default:
		return false
	}
	rawMsg := strings.TrimSpace(resp.ErrorMessage)
	if rawMsg == "" {
		return true
	}
	msg := extractDiagnosticMessage(rawMsg)
	if msg == "" {
		return false
	}
	if isExplicitHTTP403ProxyDenial(msg) {
		return false
	}
	for _, permanent := range []string{
		"407",
		"proxy denied",
		"blocked by proxy",
		"proxy authentication",
		"authentication required",
		"proxy_auth",
		"proxy_url",
		"configuration",
		"config ",
		"invalid ",
		"unsupported proxy",
		"malformed",
		"refusing to open",
		"cannot guarantee",
		"without upstream-accepted egress",
	} {
		if strings.Contains(msg, permanent) {
			return false
		}
	}
	for _, transient := range []string{
		"502",
		"503",
		"504",
		"bad gateway",
		"tunnel connect",
		"tunnel failed",
		"proxy tunnel",
		"proxyconnect",
		"proxy_connection_failed",
		"tunnel_connection_failed",
		"socks_connection_failed",
		"geoiperror",
		"geotimezoneerror",
		"geoip resolution",
		"could not discover the egress ip",
		"egress ip through the proxy",
		"proxy's region",
		"proxy\u2019s region",
		"connection reset",
		"connection refused",
		"broken pipe",
		"eof",
		"timed out",
		"timeout",
		"temporary",
		"reset by peer",
		"dial ",
		"unreachable",
		"failed to connect",
	} {
		if strings.Contains(msg, transient) {
			return true
		}
	}
	return false
}

// isExplicitHTTP403ProxyDenial reports whether msg describes an HTTP 403 CONNECT/proxy
// policy denial (such as "response 403", "response:403", "response 403.", "failed: 403",
// "HTTP/1.1 403", or "403 Forbidden") without false-matching ports (:14032), IPv4 octets,
// or IPv6 hex segments ([2001:db8:403::1]).
func isExplicitHTTP403ProxyDenial(s string) bool {
	isHex := func(ch byte) bool {
		return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')
	}
	isDigit := func(ch byte) bool {
		return ch >= '0' && ch <= '9'
	}
	isIdentOrHostChar := func(ch byte) bool {
		return (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' || ch == '.'
	}
	isWordChar := func(ch byte) bool {
		return (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_'
	}
	isIPv6Continuation := func(idx int) bool {
		if idx >= len(s) || s[idx] != ':' {
			return false
		}
		if idx+1 < len(s) && s[idx+1] == ':' {
			return true
		}
		j := idx + 1
		for j < len(s) && j < idx+5 && isHex(s[j]) {
			j++
		}
		if j == idx+1 {
			return false
		}
		return j < len(s) && (s[j] == ':' || s[j] == ']')
	}
	isDialTarget := func(beforeWord string) bool {
		b := strings.TrimRight(beforeWord, " \t")
		for _, d := range []string{"dial tcp", "dial tcp4", "dial tcp6", "dial udp", "dial udp4", "dial udp6", "dial ip", "lookup", "connect to", "connecting to", "at"} {
			if strings.HasSuffix(b, d) {
				prev := len(b) - len(d) - 1
				if prev < 0 || !isIdentOrHostChar(b[prev]) {
					return true
				}
			}
		}
		return false
	}
	hasExplicit403Suffix := func(suffix string) bool {
		for _, sf := range []string{
			"forbidden",
			"proxy",
			"denied",
			"not allowed",
		} {
			if strings.HasPrefix(suffix, sf) {
				return true
			}
		}
		return false
	}
	for offset := 0; offset < len(s); {
		idx := strings.Index(s[offset:], "403")
		if idx == -1 {
			return false
		}
		start := offset + idx
		end := start + 3
		beforeWordOrDot := start > 0 && (isWordChar(s[start-1]) || s[start-1] == '.')
		afterWord := end < len(s) && isWordChar(s[end])
		afterIPv6Colon := isIPv6Continuation(end)
		afterDotDigit := end+1 < len(s) && s[end] == '.' && isDigit(s[end+1])
		if !beforeWordOrDot && !afterWord && !afterIPv6Colon && !afterDotDigit {
			parenWrapped := start > 0 && s[start-1] == '(' && end < len(s) && s[end] == ')'
			prefixEnd := start
			if parenWrapped {
				prefixEnd = start - 1
			}
			prefix := strings.TrimRight(s[:prefixEnd], " \t")
			suffix := strings.TrimLeft(s[end:], " \t:")
			adjacentColonBefore := start > 0 && s[start-1] == ':'
			for _, p := range []string{
				"response",
				"response:",
				"status",
				"status:",
				"status=",
				"httpstatus",
				"httpstatus:",
				"httpstatus=",
				"http_status",
				"http_status:",
				"http_status=",
				"status_code",
				"status_code:",
				"status_code=",
				"statuscode",
				"statuscode:",
				"statuscode=",
				"code",
				"code:",
				"http",
				"http/1.0",
				"http/1.1",
				"http/2",
				"http/2.0",
				"http/3",
				"http/3.0",
				"failed:",
				"returned",
				"error:",
				"error",
			} {
				if strings.HasSuffix(prefix, p) {
					prevIdx := len(prefix) - len(p) - 1
					if prevIdx < 0 || !isIdentOrHostChar(prefix[prevIdx]) {
						if adjacentColonBefore && isDialTarget(prefix[:len(prefix)-len(p)]) {
							continue
						}
						return true
					}
				}
			}
			if parenWrapped {
				if end+1 < len(s) && s[end+1] == ':' {
					return true
				}
				for _, p := range []string{"failed", "denied", "rejected", "blocked", "resolution", "proxy", "tunnel", "connect"} {
					if strings.HasSuffix(prefix, p) {
						prevIdx := len(prefix) - len(p) - 1
						if prevIdx < 0 || !isIdentOrHostChar(prefix[prevIdx]) {
							return true
						}
					}
				}
			}
			// Require non-colon before 403 and separator after 403 for suffix-only matches
			// like "403 forbidden" so hostnames (p403proxy.example) and host:403 never match.
			hasSepAfter := end < len(s) && (s[end] == ' ' || s[end] == '\t' || s[end] == ':')
			if !adjacentColonBefore && hasSepAfter && hasExplicit403Suffix(suffix) {
				return true
			}
		}
		offset = start + 1
	}
	return false
}

// extractDiagnosticMessage strips Playwright call-log sections and http(s) URLs
// from an error message so URL path segments (for example docs pages mentioning
// error codes) cannot trigger false proxy-retry classification.
func extractDiagnosticMessage(raw string) string {
	lower := strings.ToLower(strings.TrimSpace(raw))
	if lower == "" {
		return ""
	}
	if idx := strings.Index(lower, "\ncall log:"); idx != -1 {
		lower = lower[:idx]
	}
	// Strip http:// and https:// URLs while preserving surrounding diagnostic text.
	var b strings.Builder
	b.Grow(len(lower))
	for i := 0; i < len(lower); {
		if strings.HasPrefix(lower[i:], "http://") || strings.HasPrefix(lower[i:], "https://") {
			quoted := i > 0 && lower[i-1] == '"'
			if quoted {
				j := i
				closedAt := -1
				seenSpace := false
				inInnerQuote := false
				for j < len(lower) {
					r, size := utf8.DecodeRuneInString(lower[j:])
					if r == '\n' || r == '\r' || r == '<' || r == '>' {
						break
					}
					if unicode.IsSpace(r) {
						seenSpace = true
						j += size
						continue
					}
					if r == '\\' && j+size < len(lower) {
						nextR, nextSize := utf8.DecodeRuneInString(lower[j+size:])
						if nextR != '\n' && nextR != '\r' {
							j += size + nextSize
							continue
						}
					}
					if r == '"' {
						if inInnerQuote {
							inInnerQuote = false
							j += size
							continue
						}
						if j+size >= len(lower) {
							closedAt = j
							break
						}
						next, _ := utf8.DecodeRuneInString(lower[j+size:])
						if unicode.IsSpace(next) || next == ',' || next == ':' || next == '.' || next == ';' || next == '}' || next == ']' || next == ')' {
							closedAt = j
							break
						}
						if seenSpace {
							// Distinguish an unclosed URL quote followed by a separate quoted
							// diagnostic (odd remaining quotes) from an embedded quoted query
							// inside a closed URL (even remaining quotes).
							remQuotes := 0
							for k := j + size; k < len(lower); {
								kr, ksize := utf8.DecodeRuneInString(lower[k:])
								if kr == '\n' || kr == '\r' || kr == '<' || kr == '>' {
									break
								}
								if kr == '\\' && k+ksize < len(lower) {
									knr, knsize := utf8.DecodeRuneInString(lower[k+ksize:])
									if knr != '\n' && knr != '\r' {
										k += ksize + knsize
										continue
									}
								}
								if kr == '"' {
									remQuotes++
								}
								k += ksize
							}
							if remQuotes%2 == 1 {
								break
							}
							inInnerQuote = true
						}
					}
					j += size
				}
				if closedAt != -1 {
					i = closedAt
					continue
				}
			}
			j := i
			for j < len(lower) {
				r, size := utf8.DecodeRuneInString(lower[j:])
				if unicode.IsSpace(r) || r == '<' || r == '>' {
					break
				}
				j += size
			}
			i = j
			continue
		}
		_, size := utf8.DecodeRuneInString(lower[i:])
		b.WriteString(lower[i : i+size])
		i += size
	}
	return strings.TrimSpace(b.String())
}

// detectChromeProxyErrorCode identifies Chromium's built-in proxy/tunnel error page
// when an adapter forwards a browser-internal `chrome-error://` URL rather than
// raising a transport error. Requiring `chrome-error://` ensures ordinary HTTP/HTTPS
// troubleshooting pages are never rewritten even when HTTP status is unavailable (0).
func detectChromeProxyErrorCode(resp *adapter.ScrapeResponse) string {
	if resp == nil || strings.TrimSpace(resp.ErrorKind) != "" || resp.HTTPStatus == 407 {
		return ""
	}
	lowerFinalURL := strings.ToLower(strings.TrimSpace(resp.FinalURL))
	if !strings.HasPrefix(lowerFinalURL, "chrome-error://") {
		return ""
	}
	sample := verdict.SanitizeVisibleText(resp.VisibleTextSample, len(resp.VisibleTextSample))
	// Strip reflected http(s):// destination URLs, reject quote/path/host-adjacent tokens,
	// and inspect ONLY the final standalone ERR_* token (Chromium's dedicated error code
	// rendered at the end of chrome-error:// pages) so non-proxy errors like
	// ERR_ADDRESS_UNREACHABLE reflecting a quoted URL like /"ERR_TUNNEL_CONNECTION_FAILED"
	// are never misclassified as proxy_error.
	lowerText := extractDiagnosticMessage(sample)
	isErrChar := func(ch byte) bool {
		return (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_'
	}
	isTokenAdj := func(ch byte) bool {
		return isErrChar(ch) || ch == '.' || ch == '/' || ch == '-' || ch == '"' || ch == '\''
	}
	lastCode := ""
	for i := 0; i+4 < len(lowerText); i++ {
		if !strings.HasPrefix(lowerText[i:], "err_") {
			continue
		}
		if i > 0 && isTokenAdj(lowerText[i-1]) {
			continue
		}
		j := i + 4
		for j < len(lowerText) && isErrChar(lowerText[j]) {
			j++
		}
		if j == i+4 {
			continue
		}
		if j < len(lowerText) && isTokenAdj(lowerText[j]) {
			continue
		}
		lastCode = lowerText[i:j]
		i = j - 1
	}
	switch lastCode {
	case "err_tunnel_connection_failed",
		"err_proxy_connection_failed",
		"err_socks_connection_failed":
		return strings.ToUpper(lastCode)
	default:
		return ""
	}
}

func normalizeChromeProxyErrorResponse(resp *adapter.ScrapeResponse) {
	code := detectChromeProxyErrorCode(resp)
	if code == "" {
		return
	}
	resp.HTTPStatus = 0
	resp.Title = ""
	resp.ContentType = ""
	resp.BodyBytes = 0
	resp.VisibleTextSample = ""
	resp.VisibleTextChars = 0
	resp.VisibleTextIsRendered = false
	resp.ScreenshotWebPB64 = ""
	resp.ErrorKind = "proxy_error"
	resp.ErrorMessage = "chrome error page: net::" + code
}

func (r *Runner) invokeAttemptOnce(
	ctx context.Context,
	contender db.Contender,
	baseURL string,
	target runTarget,
	dispatchURL string,
	highPriority bool,
) (*adapter.ScrapeResponse, int, string, string, error) {
	if r.contenderGates != nil {
		releaseSlot, err := r.contenderGates.Acquire(ctx, contender.Slug, highPriority)
		if err != nil {
			return nil, 0, "", "", err
		}
		defer releaseSlot()
	}

	var upstreamProxyURL string
	if r.proxySessions != nil {
		var err error
		upstreamProxyURL, _, err = r.proxySessions.NextSession()
		if err != nil {
			return nil, 0, "", "", fmt.Errorf("runner: generate proxy session: %w", err)
		}
	}

	var adapterProxyURL string
	if r.runnerMode == "live" {
		if err := validateLiveEgressProxy(r.liveEgressProxy); err != nil {
			return nil, 0, "", "", err
		}
		egressURL, cleanup, err := r.liveEgressProxy.RegisterSession(upstreamProxyURL)
		if err != nil {
			return nil, 0, "", "", fmt.Errorf("runner: register egress proxy session: %w", err)
		}
		defer cleanup()
		parsedEgress, parseErr := url.Parse(strings.TrimSpace(egressURL))
		if parseErr != nil || (parsedEgress.Scheme != "http" && parsedEgress.Scheme != "https") {
			return nil, 0, "", "", errors.New("runner: egress proxy returned invalid session URL")
		}
		if addrErr := ValidateLiveEgressAddr(parsedEgress.Host); addrErr != nil {
			return nil, 0, "", "", fmt.Errorf("runner: egress proxy returned invalid session host: %w", addrErr)
		}
		adapterProxyURL = egressURL
	} else if r.liveEgressProxy != nil {
		egressURL, cleanup, err := r.liveEgressProxy.RegisterSession(upstreamProxyURL)
		if err != nil {
			return nil, 0, "", "", fmt.Errorf("runner: register egress proxy session: %w", err)
		}
		defer cleanup()
		adapterProxyURL = egressURL
	} else {
		adapterProxyURL = upstreamProxyURL
	}

	scrapeReq := adapter.ScrapeRequest{
		URL:               dispatchURL,
		ProxyURL:          adapterProxyURL,
		TimeoutMS:         r.attemptTimeoutMS,
		CaptureScreenshot: contender.SupportsScreenshots,
	}

	start := time.Now()
	resp, scrapeErr := r.adapterClient.Scrape(ctx, baseURL, scrapeReq)
	elapsedMS := int(time.Since(start).Milliseconds())

	if adapterProxyURL != "" && r.liveEgressProxy != nil {
		var infraErr error
		if targetChecker, ok := r.liveEgressProxy.(interface {
			SessionInfraErrorForTarget(string, string, ...string) error
		}); ok {
			targetHosts := []string{target.Domain}
			if parsedDisp, err := url.Parse(dispatchURL); err == nil && parsedDisp.Hostname() != "" {
				targetHosts = append(targetHosts, parsedDisp.Hostname())
			}
			if resp != nil && strings.TrimSpace(resp.FinalURL) != "" {
				if parsedFinal, err := url.Parse(strings.TrimSpace(resp.FinalURL)); err == nil && parsedFinal.Hostname() != "" {
					targetHosts = append(targetHosts, parsedFinal.Hostname())
				}
			}
			failedErrText := ""
			if scrapeErr != nil {
				failedErrText = scrapeErr.Error()
			} else if resp != nil && strings.TrimSpace(resp.ErrorKind) != "" {
				failedErrText = resp.ErrorMessage
			}
			infraErr = targetChecker.SessionInfraErrorForTarget(adapterProxyURL, failedErrText, targetHosts...)
		} else if checker, ok := r.liveEgressProxy.(interface{ SessionInfraError(string) error }); ok {
			infraErr = checker.SessionInfraError(adapterProxyURL)
		}
		if infraErr != nil {
			return nil, 0, "", "", fmt.Errorf("runner: egress proxy infrastructure error for %q: %w", target.Domain, infraErr)
		}
	}

	if scrapeErr != nil {
		if ctx.Err() != nil {
			return nil, 0, "", "", ctx.Err()
		}
		errMsg := scrubPotentialSecret(scrubPotentialSecret(scrapeErr.Error(), upstreamProxyURL), adapterProxyURL)
		resp = &adapter.ScrapeResponse{
			TimingMS:     elapsedMS,
			MemoryScope:  contender.MemoryScope,
			ErrorKind:    "adapter_error",
			ErrorMessage: errMsg,
		}
	}

	return resp, elapsedMS, upstreamProxyURL, adapterProxyURL, nil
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

func (r *Runner) probeAdapterVersion(ctx context.Context, baseURL string) string {
	prober, ok := r.adapterClient.(interface {
		HealthInfo(ctx context.Context, baseURL string) (*adapter.HealthResponse, error)
	})
	if !ok || strings.TrimSpace(baseURL) == "" {
		return ""
	}
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	info, err := prober.HealthInfo(probeCtx, baseURL)
	if err != nil || info == nil {
		return ""
	}
	return adapter.NormalizeToolVersion(info.ToolVersion)
}

func scrubPotentialSecret(msg, secret string) string {
	if secret == "" || msg == "" {
		return msg
	}
	return strings.ReplaceAll(msg, secret, config.ScrubProxyURL(secret))
}
