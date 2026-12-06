package api

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"time"

	"github.com/proxierhq/open-scraping-benchmark/internal/metrics"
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

// ServerOptions configures the benchmark API HTTP handler.
type ServerOptions struct {
	InternalAPISecret string
	RunnerLocation    string
	JudgeMode         string
	Store             LeaderboardStore
}

// LeaderboardResponse is the JSON payload returned by GET /api/v1/leaderboard.
type LeaderboardResponse struct {
	RunID           *string            `json:"run_id"`
	RunType         string             `json:"run_type"`
	CompletedAt     *time.Time         `json:"completed_at"`
	RunnerLocation  string             `json:"runner_location"`
	JudgeMode       string             `json:"judge_mode"`
	RankingCriteria []string           `json:"ranking_criteria"`
	Contenders      []LeaderboardEntry `json:"contenders"`
}

// NewHandler builds the stdlib http.ServeMux routing public and internal endpoints.
func NewHandler(opts ServerOptions) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	mux.HandleFunc("GET /api/v1/leaderboard", func(w http.ResponseWriter, r *http.Request) {
		resp := LeaderboardResponse{
			RunType:         "daily",
			RunnerLocation:  opts.RunnerLocation,
			JudgeMode:       opts.JudgeMode,
			RankingCriteria: append([]string(nil), metrics.RankingCriteria...),
			Contenders:      []LeaderboardEntry{},
		}

		if opts.Store != nil {
			snap, err := opts.Store.LatestDailyLeaderboard(r.Context())
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{
					"error": "failed to load leaderboard",
				})
				return
			}
			if snap != nil {
				runID := snap.RunID
				resp.RunID = &runID
				resp.CompletedAt = snap.CompletedAt
				if snap.RunnerLocation != "" {
					resp.RunnerLocation = snap.RunnerLocation
				}
				if snap.JudgeMode != "" {
					resp.JudgeMode = snap.JudgeMode
				}
				if len(snap.Entries) > 0 {
					entries := make([]LeaderboardEntry, len(snap.Entries))
					copy(entries, snap.Entries)
					slices.SortFunc(entries, func(a, b LeaderboardEntry) int {
						return metrics.CompareRollups(a.ContenderRollup, b.ContenderRollup)
					})
					resp.Contenders = entries
				}
			}
		}

		writeJSON(w, http.StatusOK, resp)
	})

	requireToken := RequireInternalToken(opts.InternalAPISecret)
	mux.Handle("GET /internal/v1/health", requireToken(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{
			"status": "ok",
			"scope":  "internal",
		})
	})))

	return mux
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
