package metrics

import (
	"cmp"
	"math"
	"slices"
)

// RankingCriteria documents the canonical leaderboard sort order.
var RankingCriteria = []string{
	"success_rate_desc",
	"latency_p50_ms_asc",
	"memory_p50_mb_asc",
}

// AttemptSample is the minimal per-attempt telemetry input needed to compute rollups.
type AttemptSample struct {
	ContenderSlug string
	Verdict       string // "pass", "blocked", or "error"
	TimingMS      int
	PeakMemoryMB  *float64
}

// ContenderRollup summarizes a contender's performance for a single benchmark run.
type ContenderRollup struct {
	ContenderSlug    string   `json:"contender_slug"`
	InstalledVersion *string  `json:"installed_version,omitempty"`
	TotalAttempts    int      `json:"total_attempts"`
	PassCount        int      `json:"pass_count"`
	BlockedCount     int      `json:"blocked_count"`
	ErrorCount       int      `json:"error_count"`
	SuccessRate      float64  `json:"success_rate"`
	LatencyP50MS     *float64 `json:"latency_p50_ms"`
	LatencyP95MS     *float64 `json:"latency_p95_ms"`
	MemoryP50MB      *float64 `json:"memory_p50_mb"`
	MemoryP95MB      *float64 `json:"memory_p95_mb"`
}

// Percentile computes the p-th percentile (0 <= p <= 100) using linear
// interpolation between adjacent ranks (matching PostgreSQL PERCENTILE_CONT).
// The caller's slice is not mutated.
func Percentile(values []float64, p float64) (float64, bool) {
	n := len(values)
	if n == 0 {
		return 0, false
	}
	if p <= 0 {
		p = 0
	} else if p >= 100 {
		p = 100
	}

	sorted := make([]float64, n)
	copy(sorted, values)
	slices.Sort(sorted)

	if n == 1 {
		return sorted[0], true
	}

	rank := (p / 100.0) * float64(n-1)
	lo := int(math.Floor(rank))
	hi := int(math.Ceil(rank))
	if lo == hi {
		return sorted[lo], true
	}
	frac := rank - float64(lo)
	return sorted[lo] + frac*(sorted[hi]-sorted[lo]), true
}

// ComputeRollups aggregates per-attempt samples by contender and returns them
// sorted strictly by the canonical leaderboard ranking order.
func ComputeRollups(samples []AttemptSample) []ContenderRollup {
	type accumulator struct {
		passCount    int
		blockedCount int
		errorCount   int
		total        int
		latencies    []float64
		memories     []float64
	}

	bySlug := make(map[string]*accumulator)
	for _, s := range samples {
		acc, ok := bySlug[s.ContenderSlug]
		if !ok {
			acc = &accumulator{}
			bySlug[s.ContenderSlug] = acc
		}
		acc.total++
		switch s.Verdict {
		case "pass":
			acc.passCount++
			acc.latencies = append(acc.latencies, float64(s.TimingMS))
			if s.PeakMemoryMB != nil {
				acc.memories = append(acc.memories, *s.PeakMemoryMB)
			}
		case "blocked":
			acc.blockedCount++
		default:
			acc.errorCount++
		}
	}

	rollups := make([]ContenderRollup, 0, len(bySlug))
	for slug, acc := range bySlug {
		var successRate float64
		if acc.total > 0 {
			successRate = (float64(acc.passCount) / float64(acc.total)) * 100.0
		}

		var latP50, latP95 *float64
		if len(acc.latencies) > 0 {
			v50, _ := Percentile(acc.latencies, 50)
			v95, _ := Percentile(acc.latencies, 95)
			latP50 = &v50
			latP95 = &v95
		}

		var memP50, memP95 *float64
		if len(acc.memories) > 0 {
			v50, _ := Percentile(acc.memories, 50)
			v95, _ := Percentile(acc.memories, 95)
			memP50 = &v50
			memP95 = &v95
		}

		rollups = append(rollups, ContenderRollup{
			ContenderSlug: slug,
			TotalAttempts: acc.total,
			PassCount:     acc.passCount,
			BlockedCount:  acc.blockedCount,
			ErrorCount:    acc.errorCount,
			SuccessRate:   successRate,
			LatencyP50MS:  latP50,
			LatencyP95MS:  latP95,
			MemoryP50MB:   memP50,
			MemoryP95MB:   memP95,
		})
	}

	SortLeaderboard(rollups)
	return rollups
}

// SortLeaderboard sorts rollups in-place strictly by:
//  1. SuccessRate (%) descending
//  2. LatencyP50MS ascending (nil sorts after non-nil)
//  3. MemoryP50MB ascending (nil sorts after non-nil)
//  4. ContenderSlug ascending (deterministic tie-breaker)
func SortLeaderboard(rollups []ContenderRollup) {
	slices.SortFunc(rollups, CompareRollups)
}

// CompareRollups compares two rollups using the canonical leaderboard ordering.
func CompareRollups(a, b ContenderRollup) int {
	// 1. Success rate descending
	if c := cmp.Compare(b.SuccessRate, a.SuccessRate); c != 0 {
		return c
	}
	// 2. p50 latency ascending (computed over passed attempts); nil sorts after non-nil
	if c := compareOptionalFloatAsc(a.LatencyP50MS, b.LatencyP50MS); c != 0 {
		return c
	}
	// 3. p50 peak memory ascending (computed over passed attempts); nil sorts after non-nil
	if c := compareOptionalFloatAsc(a.MemoryP50MB, b.MemoryP50MB); c != 0 {
		return c
	}
	// 4. Slug ascending tie-breaker
	return cmp.Compare(a.ContenderSlug, b.ContenderSlug)
}

func compareOptionalFloatAsc(a, b *float64) int {
	switch {
	case a == nil && b == nil:
		return 0
	case a == nil:
		return 1
	case b == nil:
		return -1
	default:
		return cmp.Compare(*a, *b)
	}
}
