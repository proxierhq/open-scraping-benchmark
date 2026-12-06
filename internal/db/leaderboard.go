package db

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/proxierhq/open-scraping-benchmark/internal/metrics"
)

// DailyLeaderboardRow combines contender metadata with its latest daily rollup.
type DailyLeaderboardRow struct {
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

// DailyLeaderboard represents the latest completed daily benchmark run and its rollups.
type DailyLeaderboard struct {
	RunID          string
	RunnerLocation string
	JudgeMode      string
	CompletedAt    *time.Time
	Rows           []DailyLeaderboardRow
}

// Store wraps pgxpool for benchmark queries.
type Store struct {
	pool *pgxpool.Pool
}

// NewStore creates a Store backed by pool.
func NewStore(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool}
}

// LatestDailyLeaderboard loads the latest completed daily run and its contender rollups.
// If no completed daily run exists yet, it returns (nil, nil).
func (s *Store) LatestDailyLeaderboard(ctx context.Context) (*DailyLeaderboard, error) {
	if s == nil || s.pool == nil {
		return nil, nil
	}

	var board DailyLeaderboard
	err := s.pool.QueryRow(ctx, `
		SELECT id::text, runner_location, judge_mode, completed_at
		FROM bench.runs
		WHERE run_type = 'daily' AND status = 'completed'
		ORDER BY completed_at DESC NULLS LAST, created_at DESC
		LIMIT 1
	`).Scan(&board.RunID, &board.RunnerLocation, &board.JudgeMode, &board.CompletedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("query latest daily run: %w", err)
	}

	rows, err := s.pool.Query(ctx, `
		SELECT
			r.contender_slug,
			c.display_name,
			c.kind,
			c.language,
			c.default_mode,
			c.headed,
			c.supports_screenshots,
			c.memory_scope,
			c.license,
			c.repo_url,
			c.version_pin,
			c.notes,
			r.total_attempts,
			r.pass_count,
			r.blocked_count,
			r.error_count,
			r.success_rate,
			r.latency_p50_ms,
			r.latency_p95_ms,
			r.memory_p50_mb,
			r.memory_p95_mb
		FROM bench.run_contender_rollups r
		JOIN bench.contenders c ON c.slug = r.contender_slug
		WHERE r.run_id = $1::uuid
		ORDER BY
			r.success_rate DESC,
			r.latency_p50_ms ASC,
			r.memory_p50_mb ASC NULLS LAST,
			r.contender_slug ASC
	`, board.RunID)
	if err != nil {
		return nil, fmt.Errorf("query daily leaderboard rollups: %w", err)
	}
	defer rows.Close()

	board.Rows = make([]DailyLeaderboardRow, 0)
	for rows.Next() {
		var row DailyLeaderboardRow
		if err := rows.Scan(
			&row.ContenderSlug,
			&row.DisplayName,
			&row.Kind,
			&row.Language,
			&row.DefaultMode,
			&row.Headed,
			&row.SupportsScreenshots,
			&row.MemoryScope,
			&row.License,
			&row.RepoURL,
			&row.VersionPin,
			&row.Notes,
			&row.TotalAttempts,
			&row.PassCount,
			&row.BlockedCount,
			&row.ErrorCount,
			&row.SuccessRate,
			&row.LatencyP50MS,
			&row.LatencyP95MS,
			&row.MemoryP50MB,
			&row.MemoryP95MB,
		); err != nil {
			return nil, fmt.Errorf("scan daily leaderboard row: %w", err)
		}
		board.Rows = append(board.Rows, row)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate daily leaderboard rows: %w", err)
	}

	return &board, nil
}
