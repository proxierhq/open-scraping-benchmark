package snapshot

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/proxierhq/open-scraping-benchmark/internal/metrics"
)

const (
	// SchemaVersion is the current daily snapshot JSON schema version.
	SchemaVersion = 1

	// DefaultRetentionDays is the rolling retention window for daily snapshots.
	DefaultRetentionDays = 30

	// DefaultSubdir is the repository subdirectory holding rolling daily snapshots.
	DefaultSubdir = "results/daily"

	dateLayout = "2006-01-02"
)

// ContenderSummary is a ranked contender rollup embedded in a daily snapshot.
type ContenderSummary struct {
	metrics.ContenderRollup
	DisplayName string `json:"display_name,omitempty"`
	Kind        string `json:"kind,omitempty"`
}

// AttemptRecord is a compact per-attempt summary embedded in a daily snapshot.
// It intentionally excludes raw HTML, visible_text_sample, error_message, and credentials.
type AttemptRecord struct {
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

// DailySnapshot is the canonical compact JSON format written to results/daily/YYYY-MM-DD.json.
type DailySnapshot struct {
	SchemaVersion   int                `json:"schema_version"`
	RunID           string             `json:"run_id"`
	Date            string             `json:"date"`
	RunnerLocation  string             `json:"runner_location"`
	JudgeMode       string             `json:"judge_mode"`
	CompletedAt     time.Time          `json:"completed_at"`
	RankingCriteria []string           `json:"ranking_criteria"`
	Contenders      []ContenderSummary `json:"contenders"`
	Attempts        []AttemptRecord    `json:"attempts"`
}

// Normalize fills defaults (schema_version, ranking_criteria, UTC date/time,
// non-nil slices, and canonical contender sort order) on a copy of snap.
func (s DailySnapshot) Normalize() DailySnapshot {
	out := s
	if out.SchemaVersion <= 0 {
		out.SchemaVersion = SchemaVersion
	}
	if !out.CompletedAt.IsZero() {
		out.CompletedAt = out.CompletedAt.UTC()
	}
	if out.Date == "" && !out.CompletedAt.IsZero() {
		out.Date = out.CompletedAt.UTC().Format(dateLayout)
	}
	if len(out.RankingCriteria) == 0 {
		out.RankingCriteria = append([]string(nil), metrics.RankingCriteria...)
	} else {
		out.RankingCriteria = append([]string(nil), out.RankingCriteria...)
	}
	if out.Contenders == nil {
		out.Contenders = []ContenderSummary{}
	} else {
		copied := make([]ContenderSummary, len(out.Contenders))
		copy(copied, out.Contenders)
		slices.SortFunc(copied, func(a, b ContenderSummary) int {
			return metrics.CompareRollups(a.ContenderRollup, b.ContenderRollup)
		})
		out.Contenders = copied
	}
	if out.Attempts == nil {
		out.Attempts = []AttemptRecord{}
	} else {
		copied := make([]AttemptRecord, len(out.Attempts))
		copy(copied, out.Attempts)
		out.Attempts = copied
	}
	return out
}

// WriteAndPrune atomically writes `<dir>/YYYY-MM-DD.json` and deletes any
// `YYYY-MM-DD.json` files in `dir` strictly older than `retentionDays` (default 30)
// relative to `date` (UTC). Non-matching files are left untouched.
func WriteAndPrune(dir string, date time.Time, snap DailySnapshot, retentionDays int) (string, []string, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return "", nil, errors.New("snapshot: output directory is required")
	}
	if date.IsZero() {
		return "", nil, errors.New("snapshot: date is required")
	}
	if retentionDays <= 0 {
		retentionDays = DefaultRetentionDays
	}

	dayUTC := time.Date(date.UTC().Year(), date.UTC().Month(), date.UTC().Day(), 0, 0, 0, 0, time.UTC)
	dateStr := dayUTC.Format(dateLayout)

	norm := snap.Normalize()
	norm.Date = dateStr
	if norm.CompletedAt.IsZero() {
		norm.CompletedAt = date.UTC()
	}

	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", nil, fmt.Errorf("snapshot: create directory %q: %w", dir, err)
	}

	payload, err := json.MarshalIndent(norm, "", "  ")
	if err != nil {
		return "", nil, fmt.Errorf("snapshot: marshal json: %w", err)
	}
	payload = append(payload, '\n')

	targetName := dateStr + ".json"
	targetPath := filepath.Join(dir, targetName)

	if err := writeFileAtomic(dir, targetPath, payload); err != nil {
		return "", nil, err
	}

	cutoff := dayUTC.AddDate(0, 0, -retentionDays)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return targetPath, nil, fmt.Errorf("snapshot: read directory %q: %w", dir, err)
	}

	var pruned []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		fileDate, ok := parseSnapshotFilenameDate(name)
		if !ok {
			continue
		}
		if fileDate.Before(cutoff) {
			fullPath := filepath.Join(dir, name)
			if err := os.Remove(fullPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				return targetPath, pruned, fmt.Errorf("snapshot: prune %q: %w", name, err)
			}
			pruned = append(pruned, name)
		}
	}
	slices.Sort(pruned)

	return targetPath, pruned, nil
}

func parseSnapshotFilenameDate(name string) (time.Time, bool) {
	if !strings.HasSuffix(name, ".json") {
		return time.Time{}, false
	}
	stem := strings.TrimSuffix(name, ".json")
	if len(stem) != len(dateLayout) {
		return time.Time{}, false
	}
	t, err := time.Parse(dateLayout, stem)
	if err != nil || t.Format(dateLayout) != stem {
		return time.Time{}, false
	}
	return t.UTC(), true
}

func writeFileAtomic(dir, targetPath string, data []byte) error {
	tmpFile, err := os.CreateTemp(dir, ".snapshot-*.tmp")
	if err != nil {
		return fmt.Errorf("snapshot: create temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("snapshot: write temp file: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("snapshot: sync temp file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("snapshot: close temp file: %w", err)
	}
	if err := os.Chmod(tmpPath, 0o644); err != nil {
		return fmt.Errorf("snapshot: chmod temp file: %w", err)
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return fmt.Errorf("snapshot: atomic rename: %w", err)
	}
	cleanup = false
	return nil
}
