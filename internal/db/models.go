package db

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/proxierhq/open-scraping-benchmark/internal/metrics"
)

var (
	// ErrNotFound indicates a requested record does not exist.
	ErrNotFound = errors.New("db: record not found")

	// ErrConflict indicates a uniqueness constraint violation (e.g., duplicate domain).
	ErrConflict = errors.New("db: record conflict")

	// ErrInvalidInput indicates invalid caller parameters before issuing a query.
	ErrInvalidInput = errors.New("db: invalid input")

	// ErrLiveTestCapacityExceeded indicates the global active live-test concurrency cap was reached.
	ErrLiveTestCapacityExceeded = errors.New("db: live test capacity exceeded")

	// ErrLiveTestUnavailable indicates no contenders are currently eligible (enabled AND live_test_enabled) for Live Test.
	ErrLiveTestUnavailable = errors.New("db: no contenders enabled for live test")

	// ErrJobLeaseLost indicates a worker attempted to complete, fail, or renew a job
	// whose claim_token no longer matches the active running lease.
	ErrJobLeaseLost = errors.New("db: job lease lost")
)

// NewUUID generates a random RFC 4122 version 4 UUID string.
func NewUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate uuid: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	var out [36]byte
	hex.Encode(out[0:8], b[0:4])
	out[8] = '-'
	hex.Encode(out[9:13], b[4:6])
	out[13] = '-'
	hex.Encode(out[14:18], b[6:8])
	out[18] = '-'
	hex.Encode(out[19:23], b[8:10])
	out[23] = '-'
	hex.Encode(out[24:36], b[10:16])
	return string(out[:]), nil
}

// IsValidUUID reports whether s is a standard 36-character canonical hex UUID.
func IsValidUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		c := s[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return false
		}
	}
	return true
}

// Job represents a queued or running benchmark job in `bench.jobs`.
type Job struct {
	ID             int64           `json:"id"`
	JobType        string          `json:"job_type"`
	RunID          string          `json:"run_id"`
	Status         string          `json:"status"`
	Payload        json.RawMessage `json:"payload"`
	Attempts       int             `json:"attempts"`
	MaxAttempts    int             `json:"max_attempts"`
	RunAfter       time.Time       `json:"run_after"`
	LockedAt       *time.Time      `json:"locked_at,omitempty"`
	LockedBy       *string         `json:"locked_by,omitempty"`
	ClaimToken     *string         `json:"claim_token,omitempty"`
	LeaseExpiresAt *time.Time      `json:"lease_expires_at,omitempty"`
	LastError      *string         `json:"last_error,omitempty"`
	CreatedAt      time.Time       `json:"created_at"`
	UpdatedAt      time.Time       `json:"updated_at"`
}

// AdmitLiveTestParams holds parameters for atomic Live Test cache lookup,
// global concurrency enforcement, and run+job creation.
type AdmitLiveTestParams struct {
	Run            Run
	NormalizedHost string
	CacheSince     time.Time
	MaxConcurrent  int
	Payload        any
}

// AdmitLiveTestResult describes the outcome of AdmitLiveTest.
type AdmitLiveTestResult struct {
	Run    *Run
	Job    *Job
	Cached bool
}

// Run represents a daily benchmark sweep or live test run in `bench.runs`.
type Run struct {
	ID             string     `json:"id"`
	RunType        string     `json:"run_type"`
	Status         string     `json:"status"`
	RunnerLocation string     `json:"runner_location"`
	JudgeMode      string     `json:"judge_mode"`
	TargetURL      *string    `json:"target_url,omitempty"`
	NormalizedHost *string    `json:"normalized_host,omitempty"`
	RosterSlugs    []string   `json:"roster_slugs,omitempty"`
	AttemptCount   int        `json:"attempt_count"`
	StartedAt      *time.Time `json:"started_at,omitempty"`
	CompletedAt    *time.Time `json:"completed_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
}

// Contender represents a row in `bench.contenders`.
type Contender struct {
	Slug                string    `json:"slug"`
	DisplayName         string    `json:"display_name"`
	Kind                string    `json:"kind"`
	Language            string    `json:"language"`
	DefaultMode         string    `json:"default_mode"`
	Headed              bool      `json:"headed"`
	SupportsScreenshots bool      `json:"supports_screenshots"`
	MemoryScope         string    `json:"memory_scope"`
	License             string    `json:"license"`
	RepoURL             string    `json:"repo_url"`
	VersionPin          *string   `json:"version_pin"`
	InstalledVersion    *string   `json:"installed_version"`
	Notes               *string   `json:"notes"`
	Enabled             bool      `json:"enabled"`
	LiveTestEnabled     bool      `json:"live_test_enabled"`
	CreatedAt           time.Time `json:"created_at"`
	UpdatedAt           time.Time `json:"updated_at"`
}

// ContenderPatch carries optional fields for PATCH /internal/v1/contenders/{slug}.
type ContenderPatch struct {
	DisplayName         *string `json:"display_name"`
	DefaultMode         *string `json:"default_mode"`
	Headed              *bool   `json:"headed"`
	SupportsScreenshots *bool   `json:"supports_screenshots"`
	MemoryScope         *string `json:"memory_scope"`
	VersionPin          *string `json:"version_pin"`
	Notes               *string `json:"notes"`
	Enabled             *bool   `json:"enabled"`
	LiveTestEnabled     *bool   `json:"live_test_enabled"`
}

// Target represents a row in `bench.targets`.
type Target struct {
	ID        int64     `json:"id"`
	Domain    string    `json:"domain"`
	URL       string    `json:"url"`
	Category  string    `json:"category"`
	AntiBot   string    `json:"anti_bot"`
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// TargetPatch carries optional fields for PATCH /internal/v1/targets/{id}.
type TargetPatch struct {
	Domain   *string `json:"domain"`
	URL      *string `json:"url"`
	Category *string `json:"category"`
	AntiBot  *string `json:"anti_bot"`
	Enabled  *bool   `json:"enabled"`
}

// BlocklistDomain represents a row in `bench.blocklist_domains`.
type BlocklistDomain struct {
	Domain    string    `json:"domain"`
	Reason    string    `json:"reason"`
	CreatedAt time.Time `json:"created_at"`
}

// Attempt represents an internal persistence record for `bench.attempts`.
// VisibleTextSample is strictly internal/admin-only and excluded from JSON (`json:"-"`).
type Attempt struct {
	ID                  int64
	RunID               string
	ContenderSlug       string
	TargetID            *int64
	TargetURL           string
	Verdict             string
	VerdictSource       string
	VerdictReason       string
	EvidenceQuality     string
	VisibleTextSample   string `json:"-"`
	JudgeModel          *string
	Confidence          *float64
	HTTPStatus          *int
	FinalURL            *string
	Title               *string
	ContentType         *string
	BodyBytes           *int64
	TimingMS            int
	PeakMemoryMB        *float64
	MemoryScope         string
	ErrorKind           *string
	ErrorMessage        *string
	ScreenshotID        *string
	ScreenshotExpiresAt *time.Time
	ScreenshotPinned    bool
	CreatedAt           time.Time
}

// PublicAttempt is the public-safe projection of a `bench.attempts` row.
// It intentionally omits `visible_text_sample` and raw HTML.
type PublicAttempt struct {
	ID              int64     `json:"attempt_id"`
	RunID           string    `json:"run_id"`
	ContenderSlug       string    `json:"contender_slug"`
	ContenderName       string    `json:"contender_name,omitempty"`
	ContenderKind       string    `json:"contender_kind,omitempty"`
	SupportsScreenshots *bool     `json:"supports_screenshots,omitempty"`
	TargetURL           string    `json:"target_url"`
	Verdict         string    `json:"verdict"`
	VerdictSource   string    `json:"verdict_source"`
	VerdictReason   string    `json:"verdict_reason,omitempty"`
	EvidenceQuality string    `json:"evidence_quality,omitempty"`
	JudgeModel      *string   `json:"judge_model,omitempty"`
	Confidence      *float64  `json:"confidence,omitempty"`
	HTTPStatus      *int      `json:"http_status,omitempty"`
	FinalURL        *string   `json:"final_url,omitempty"`
	Title           *string   `json:"title,omitempty"`
	ContentType     *string   `json:"content_type,omitempty"`
	BodyBytes       *int64    `json:"body_bytes,omitempty"`
	TimingMS        int       `json:"timing_ms"`
	PeakMemoryMB    *float64  `json:"peak_memory_mb,omitempty"`
	MemoryScope     string    `json:"memory_scope"`
	ErrorKind       *string   `json:"error_kind,omitempty"`
	ScreenshotID    *string   `json:"-"`
	ScreenshotURL   *string   `json:"screenshot_url,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
}

// SnapshotAttempt is the compact public snapshot projection of a daily run attempt.
// It intentionally excludes `visible_text_sample`, raw HTML, and error messages.
type SnapshotAttempt struct {
	ContenderSlug   string   `json:"contender_slug"`
	Domain          string   `json:"domain"`
	Verdict         string   `json:"verdict"`
	VerdictReason   string   `json:"verdict_reason,omitempty"`
	VerdictSource   string   `json:"verdict_source"`
	EvidenceQuality string   `json:"evidence_quality,omitempty"`
	JudgeModel      *string  `json:"judge_model,omitempty"`
	Confidence      *float64 `json:"confidence,omitempty"`
	HTTPStatus      *int     `json:"http_status,omitempty"`
	TimingMS        int      `json:"timing_ms"`
	PeakMemoryMB    *float64 `json:"peak_memory_mb,omitempty"`
	MemoryScope     string   `json:"memory_scope"`
}

// FlaggedVerdict represents a row in `bench.flagged_verdicts`.
type FlaggedVerdict struct {
	ID              int64      `json:"id"`
	AttemptID       int64      `json:"attempt_id"`
	Reason          string     `json:"reason"`
	Note            *string    `json:"note,omitempty"`
	Status          string     `json:"status"`
	OverrideVerdict *string    `json:"override_verdict,omitempty"`
	ReviewerNote    *string    `json:"reviewer_note"`
	ResolvedBy      *string    `json:"resolved_by,omitempty"`
	ResolvedAt      *time.Time `json:"resolved_at,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
}

// AdminFlagItem combines a flagged verdict with full internal attempt evidence
// (including `visible_text_sample`) strictly for authenticated admin review.
type AdminFlagItem struct {
	FlaggedVerdict
	RunID             string   `json:"run_id"`
	RunType           string   `json:"run_type"`
	ContenderSlug     string   `json:"contender_slug"`
	TargetURL         string   `json:"target_url"`
	Verdict           string   `json:"verdict"`
	VerdictSource     string   `json:"verdict_source"`
	VerdictReason     *string  `json:"verdict_reason,omitempty"`
	EvidenceQuality   string   `json:"evidence_quality,omitempty"`
	VisibleTextSample *string  `json:"visible_text_sample,omitempty"`
	JudgeModel        *string  `json:"judge_model"`
	Confidence        *float64 `json:"confidence"`
	FinalURL          *string  `json:"final_url,omitempty"`
	Title             *string  `json:"title,omitempty"`
	HTTPStatus        *int     `json:"http_status,omitempty"`
	TimingMS          int      `json:"timing_ms"`
	PeakMemoryMB      *float64 `json:"peak_memory_mb"`
	MemoryScope       string   `json:"memory_scope"`
	ErrorKind         *string  `json:"error_kind,omitempty"`
	ErrorMessage      *string  `json:"error_message,omitempty"`
	ScreenshotID      *string  `json:"screenshot_id,omitempty"`
	ScreenshotURL     *string  `json:"screenshot_url,omitempty"`
	ScreenshotPinned  bool     `json:"screenshot_pinned"`
}

// AdminEvidenceMismatchItem represents a `pass` attempt whose `evidence_quality`
// indicates degraded or inconsistent evidence, strictly for authenticated admin review.
type AdminEvidenceMismatchItem struct {
	AttemptID         int64     `json:"attempt_id"`
	RunID             string    `json:"run_id"`
	ContenderSlug     string    `json:"contender_slug"`
	Domain            string    `json:"domain"`
	TargetURL         string    `json:"target_url"`
	Verdict           string    `json:"verdict"`
	VerdictSource     string    `json:"verdict_source"`
	VerdictReason     *string   `json:"verdict_reason,omitempty"`
	Confidence        *float64  `json:"confidence"`
	EvidenceQuality   string    `json:"evidence_quality"`
	Title             *string   `json:"title,omitempty"`
	VisibleTextSample *string   `json:"visible_text_sample,omitempty"`
	ScreenshotID      *string   `json:"-"`
	ScreenshotURL     *string   `json:"screenshot_url,omitempty"`
	CreatedAt         time.Time `json:"created_at"`
}

// ResolveFlagInput specifies an admin resolution for a flagged verdict.
type ResolveFlagInput struct {
	Status          string  `json:"status"`
	OverrideVerdict *string `json:"override_verdict"`
	SetReviewerNote bool    `json:"-"`
	ReviewerNote    *string `json:"reviewer_note"`
	ResolvedBy      string  `json:"resolved_by"`
}

// DailyHistoryRun represents one completed daily run's rollups in history views.
type DailyHistoryRun struct {
	RunID       string                    `json:"run_id"`
	Date        string                    `json:"date"`
	CompletedAt time.Time                 `json:"completed_at"`
	Contenders  []metrics.ContenderRollup `json:"contenders"`
}

// DomainMatrixResult represents the latest daily attempts for a single target domain.
type DomainMatrixResult struct {
	Domain      string          `json:"domain"`
	RunID       string          `json:"run_id"`
	CompletedAt *time.Time      `json:"completed_at"`
	Target      *Target         `json:"target,omitempty"`
	Attempts    []PublicAttempt `json:"attempts"`
}

// PublicDomain is the public-safe projection of an active target in `bench.targets`.
type PublicDomain struct {
	Domain   string `json:"domain"`
	URL      string `json:"url"`
	Category string `json:"category"`
	AntiBot  string `json:"anti_bot"`
}

// PublicDomainsCatalog holds active target domains and their sorted distinct filter facets.
type PublicDomainsCatalog struct {
	Domains        []PublicDomain `json:"domains"`
	Categories     []string       `json:"categories"`
	AntiBotVendors []string       `json:"anti_bot_vendors"`
}

// MatrixCell is a compact public-safe domain x contender cell for the latest completed daily run.
// It intentionally omits `visible_text_sample`, raw HTML, credentials, and `error_message`.
type MatrixCell struct {
	AttemptID       int64    `json:"attempt_id"`
	Domain          string   `json:"domain"`
	ContenderSlug   string   `json:"contender_slug"`
	Verdict         string   `json:"verdict"`
	VerdictSource   string   `json:"verdict_source"`
	VerdictReason   string   `json:"verdict_reason,omitempty"`
	EvidenceQuality string   `json:"evidence_quality,omitempty"`
	HTTPStatus      *int     `json:"http_status,omitempty"`
	TimingMS        int      `json:"timing_ms"`
	PeakMemoryMB    *float64 `json:"peak_memory_mb,omitempty"`
	MemoryScope     string   `json:"memory_scope"`
	ScreenshotID    *string  `json:"-"`
	ScreenshotURL   *string  `json:"screenshot_url,omitempty"`
}

// ScreenshotPath formats the canonical public API path for a non-empty screenshot ID.
func ScreenshotPath(id *string) *string {
	if id == nil || strings.TrimSpace(*id) == "" {
		return nil
	}
	u := "/api/v1/screenshots/" + strings.TrimSpace(*id) + ".webp"
	return &u
}

// PublicOriginURL strips path, query, fragment, and userinfo from rawURL,
// returning strictly an origin (e.g. "https://example.com"). When normalizedHost
// is provided, it prefers "https://<normalizedHost>" so shared Live Test
// responses never disclose another visitor's path, query tokens, or scheme.
func PublicOriginURL(rawURL, normalizedHost string) string {
	host := strings.ToLower(strings.TrimSpace(normalizedHost))
	if host != "" {
		return "https://" + host
	}
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		scheme = "https"
	}
	originHost := strings.ToLower(u.Hostname())
	return scheme + "://" + originHost
}

// SanitizePublicLiveAttempt returns a copy of att with target_url and final_url
// reduced to origin-only form so public Live Test GET and SSE responses never
// disclose private paths or query tokens.
func SanitizePublicLiveAttempt(att PublicAttempt, normalizedHost string) PublicAttempt {
	att.TargetURL = PublicOriginURL(att.TargetURL, normalizedHost)
	if att.FinalURL != nil && strings.TrimSpace(*att.FinalURL) != "" {
		if origin := PublicOriginURL(*att.FinalURL, ""); origin != "" {
			att.FinalURL = &origin
		} else {
			att.FinalURL = nil
		}
	}
	return att
}
