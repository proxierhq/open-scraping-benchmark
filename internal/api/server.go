package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"time"

	"github.com/proxierhq/open-scraping-benchmark/internal/blobstore"
	"github.com/proxierhq/open-scraping-benchmark/internal/config"
	"github.com/proxierhq/open-scraping-benchmark/internal/db"
	"github.com/proxierhq/open-scraping-benchmark/internal/metrics"
	"github.com/proxierhq/open-scraping-benchmark/internal/runner"
	"github.com/proxierhq/open-scraping-benchmark/internal/ssrf"
)

const (
	maxJSONRequestBytes = 1 << 20 // 1 MiB safety limit for JSON request bodies
	defaultSSEHeartbeat = 15 * time.Second
	defaultSSEWriteWait = 10 * time.Second
)

// LeaderboardEntry represents a single ranked contender on the public leaderboard.
type LeaderboardEntry struct {
	metrics.ContenderRollup
	DisplayName         string  `json:"display_name"`
	Kind                string  `json:"kind"`
	Language            string  `json:"language"`
	DefaultMode         string  `json:"default_mode"`
	Headed              bool    `json:"headed"`
	SupportsScreenshots bool    `json:"supports_screenshots"`
	MemoryScope         string  `json:"memory_scope"`
	License             string  `json:"license"`
	RepoURL             string  `json:"repo_url"`
	VersionPin          *string `json:"version_pin"`
	Notes               *string `json:"notes"`
	Enabled             bool    `json:"enabled"`
	LiveTestEnabled     bool    `json:"live_test_enabled"`
}

// LiveTestRosterEntry is the minimal public contender projection for on-demand Live Tests.
type LiveTestRosterEntry struct {
	Slug                string `json:"slug"`
	DisplayName         string `json:"display_name"`
	Kind                string `json:"kind"`
	SupportsScreenshots bool   `json:"supports_screenshots"`
}

// LeaderboardSnapshot holds the latest completed daily run rollups returned by a store.
type LeaderboardSnapshot struct {
	RunID          string
	RunnerLocation string
	JudgeMode      string
	CompletedAt    *time.Time
	Entries        []LeaderboardEntry
}

// LeaderboardStore loads the latest completed daily leaderboard snapshot.
type LeaderboardStore interface {
	LatestDailyLeaderboard(ctx context.Context) (*LeaderboardSnapshot, error)
}

// BenchStore abstracts the full PostgreSQL `bench` store required by public and
// internal API handlers. *db.Store implements this interface directly.
type BenchStore interface {
	LatestDailyLeaderboard(ctx context.Context, category, antiBot string) (*db.DailyLeaderboard, error)
	DailyHistory(ctx context.Context, days int, category, antiBot string) ([]db.DailyHistoryRun, error)
	ListPublicDomains(ctx context.Context) (*db.PublicDomainsCatalog, error)
	LatestDailyMatrix(ctx context.Context, category, antiBot string) (*db.DailyMatrix, error)
	DomainMatrix(ctx context.Context, domain string) (*db.DomainMatrixResult, error)

	FindRecentLiveRun(ctx context.Context, normalizedHost string, since time.Time) (*db.Run, error)
	CountActiveLiveRuns(ctx context.Context) (int, error)
	AdmitLiveTest(ctx context.Context, params db.AdmitLiveTestParams) (*db.AdmitLiveTestResult, error)
	CreateRunAndEnqueueJob(ctx context.Context, run db.Run, payload any) (*db.Run, *db.Job, error)
	GetRun(ctx context.Context, runID string) (*db.Run, error)
	ListRuns(ctx context.Context, runType string, limit int) ([]db.Run, error)
	ListPublicAttemptsByRun(ctx context.Context, runID string) ([]db.PublicAttempt, error)

	CreateFlagAndPinScreenshot(ctx context.Context, attemptID int64, reason string, note *string) (*db.FlaggedVerdict, error)
	ListFlagsForAdmin(ctx context.Context, status string, limit int) ([]db.AdminFlagItem, error)
	ResolveFlag(ctx context.Context, flagID int64, input db.ResolveFlagInput) (*db.AdminFlagItem, error)
	ListEvidenceMismatchesForAdmin(ctx context.Context, runID string, limit int) ([]db.AdminEvidenceMismatchItem, error)

	ListContenders(ctx context.Context, enabledOnly bool) ([]db.Contender, error)
	UpdateContender(ctx context.Context, slug string, patch db.ContenderPatch) (*db.Contender, error)

	ListTargets(ctx context.Context, enabledOnly bool) ([]db.Target, error)
	CreateTarget(ctx context.Context, t db.Target) (*db.Target, error)
	BulkUpsertTargets(ctx context.Context, targets []db.Target) ([]db.Target, error)
	UpdateTarget(ctx context.Context, id int64, patch db.TargetPatch) (*db.Target, error)
	DeleteTarget(ctx context.Context, id int64) error

	ListBlocklist(ctx context.Context) ([]db.BlocklistDomain, error)
	AddBlocklistDomain(ctx context.Context, domain, reason string) (*db.BlocklistDomain, error)
	DeleteBlocklistDomain(ctx context.Context, domain string) error
}

var _ BenchStore = (*db.Store)(nil)

// ServerOptions configures the benchmark API HTTP handler.
type ServerOptions struct {
	InternalAPISecret string
	RunnerLocation    string
	JudgeMode         string

	// BenchStore backs all public and internal DB-driven endpoints (*db.Store).
	BenchStore BenchStore
	// Store is an optional legacy leaderboard-only fallback when BenchStore is nil.
	Store LeaderboardStore

	Blobs     blobstore.BlobStore
	Events    *runner.EventHub
	Validator *ssrf.Validator
	Turnstile TurnstileVerifier

	RateLimiter             *IPRateLimiter
	LiveTestHostCacheHours  int
	LiveTestMaxConcurrent   int
	LiveTestEgressProtected bool
	TrustedProxyCIDRs       []netip.Prefix
	TrustCloudflareHeader   bool
	ShutdownCtx             context.Context
	SSEHeartbeatInterval    time.Duration
	SSEWriteTimeout         time.Duration
	Now                     func() time.Time
}

// LeaderboardResponse is the JSON payload returned by GET /api/v1/leaderboard.
type LeaderboardResponse struct {
	RunID              *string                `json:"run_id"`
	RunType            string                 `json:"run_type"`
	Category           string                 `json:"category,omitempty"`
	AntiBot            string                 `json:"anti_bot,omitempty"`
	CompletedAt        *time.Time             `json:"completed_at"`
	RunnerLocation     string                 `json:"runner_location"`
	JudgeMode          string                 `json:"judge_mode"`
	RankingCriteria    []string               `json:"ranking_criteria"`
	Contenders         []LeaderboardEntry     `json:"contenders"`
	LiveTestContenders *[]LiveTestRosterEntry `json:"live_test_contenders,omitempty"`
}

// DomainsResponse is the JSON payload returned by GET /api/v1/domains.
type DomainsResponse struct {
	Domains        []db.PublicDomain `json:"domains"`
	Categories     []string          `json:"categories"`
	AntiBotVendors []string          `json:"anti_bot_vendors"`
}

// MatrixResponse is the JSON payload returned by GET /api/v1/matrix.
type MatrixResponse struct {
	RunID          *string            `json:"run_id"`
	CompletedAt    *time.Time         `json:"completed_at"`
	RunnerLocation string             `json:"runner_location"`
	JudgeMode      string             `json:"judge_mode"`
	Category       string             `json:"category,omitempty"`
	AntiBot        string             `json:"anti_bot,omitempty"`
	Contenders     []LeaderboardEntry `json:"contenders"`
	Domains        []db.PublicDomain  `json:"domains"`
	Cells          []db.MatrixCell    `json:"cells"`
}

type server struct {
	opts ServerOptions
	now  func() time.Time
}

// NewHandler builds the stdlib http.ServeMux routing public and internal endpoints.
func NewHandler(opts ServerOptions) http.Handler {
	if opts.LiveTestHostCacheHours <= 0 {
		opts.LiveTestHostCacheHours = config.DefaultLiveTestHostCacheHours
	}
	if opts.LiveTestMaxConcurrent <= 0 {
		opts.LiveTestMaxConcurrent = config.DefaultLiveTestMaxConcurrent
	}
	if opts.SSEHeartbeatInterval <= 0 {
		opts.SSEHeartbeatInterval = defaultSSEHeartbeat
	}
	if opts.SSEWriteTimeout <= 0 {
		opts.SSEWriteTimeout = defaultSSEWriteWait
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	s := &server{
		opts: opts,
		now:  nowFn,
	}

	mux := http.NewServeMux()

	// Public endpoints (strictly no visible_text_sample, raw HTML, or credentials).
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("GET /api/v1/leaderboard", s.handleLeaderboard)
	mux.HandleFunc("GET /api/v1/history", s.handleHistory)
	mux.HandleFunc("GET /api/v1/domains", s.handleDomains)
	mux.HandleFunc("GET /api/v1/domains/{domain}", s.handleDomainMatrix)
	mux.HandleFunc("GET /api/v1/matrix", s.handleMatrix)
	mux.HandleFunc("POST /api/v1/live-tests", s.handleCreateLiveTest)
	mux.HandleFunc("GET /api/v1/live-tests/{id}", s.handleGetLiveTest)
	mux.HandleFunc("GET /api/v1/live-tests/{id}/events", s.handleLiveTestEvents)
	mux.Handle("GET /api/v1/screenshots/{id}", blobstore.ServeScreenshotHandler(opts.Blobs))
	mux.HandleFunc("POST /api/v1/flags", s.handleCreateFlag)

	// Internal Admin endpoints — ALL protected behind constant-time X-Internal-Token.
	requireToken := RequireInternalToken(opts.InternalAPISecret)
	handleInternal := func(pattern string, fn http.HandlerFunc) {
		mux.Handle(pattern, requireToken(fn))
	}

	handleInternal("GET /internal/v1/health", s.handleInternalHealth)
	handleInternal("GET /internal/v1/contenders", s.handleAdminListContenders)
	handleInternal("PATCH /internal/v1/contenders/{slug}", s.handleAdminPatchContender)
	handleInternal("GET /internal/v1/targets", s.handleAdminListTargets)
	handleInternal("POST /internal/v1/targets", s.handleAdminCreateTarget)
	handleInternal("POST /internal/v1/targets/bulk", s.handleAdminBulkTargets)
	handleInternal("PATCH /internal/v1/targets/{id}", s.handleAdminPatchTarget)
	handleInternal("DELETE /internal/v1/targets/{id}", s.handleAdminDeleteTarget)
	handleInternal("GET /internal/v1/blocklist", s.handleAdminListBlocklist)
	handleInternal("POST /internal/v1/blocklist", s.handleAdminAddBlocklist)
	handleInternal("DELETE /internal/v1/blocklist/{domain}", s.handleAdminDeleteBlocklist)
	handleInternal("GET /internal/v1/runs", s.handleAdminListRuns)
	handleInternal("POST /internal/v1/runs/daily", s.handleAdminTriggerDailyRun)
	handleInternal("GET /internal/v1/flags", s.handleAdminListFlags)
	handleInternal("PATCH /internal/v1/flags/{id}", s.handleAdminPatchFlag)
	handleInternal("GET /internal/v1/evidence-mismatches", s.handleAdminListEvidenceMismatches)

	return mux
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func decodeJSONBody(r *http.Request, dst any) error {
	if r.Body == nil {
		return errors.New("request body is empty")
	}
	defer r.Body.Close()

	limited := io.LimitReader(r.Body, maxJSONRequestBytes+1)
	body, err := io.ReadAll(limited)
	if err != nil {
		return errors.New("failed to read request body")
	}
	if len(body) == 0 {
		return errors.New("request body is empty")
	}
	if len(body) > maxJSONRequestBytes {
		return errors.New("request body exceeds maximum allowed size")
	}
	if err := json.Unmarshal(body, dst); err != nil {
		return errors.New("invalid JSON request body")
	}
	return nil
}
