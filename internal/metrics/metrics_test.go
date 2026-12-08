package metrics

import (
	"math"
	"testing"
)

func floatPtr(v float64) *float64 { return &v }

func almostEqual(a, b, tol float64) bool {
	return math.Abs(a-b) <= tol
}

func TestPercentile(t *testing.T) {
	if _, ok := Percentile(nil, 50); ok {
		t.Fatal("expected ok=false for empty slice")
	}

	if got, ok := Percentile([]float64{42.5}, 95); !ok || got != 42.5 {
		t.Fatalf("single element p95 = (%v, %v), want (42.5, true)", got, ok)
	}

	input := []float64{400, 100, 300, 200}
	p50, ok := Percentile(input, 50)
	if !ok || !almostEqual(p50, 250.0, 1e-9) {
		t.Fatalf("p50 = (%v, %v), want 250.0", p50, ok)
	}
	// Verify caller slice was not mutated.
	if input[0] != 400 || input[1] != 100 {
		t.Fatalf("Percentile mutated caller slice: %v", input)
	}

	// 20 values: 10..200 step 10 -> index for p95 = 0.95 * 19 = 18.05 -> 190 + 0.05*10 = 190.5
	seq := make([]float64, 20)
	for i := range seq {
		seq[i] = float64((i + 1) * 10)
	}
	p95, ok := Percentile(seq, 95)
	if !ok || !almostEqual(p95, 190.5, 1e-9) {
		t.Fatalf("p95 = (%v, %v), want 190.5", p95, ok)
	}
}

func TestComputeRollupsAndRankingOrder(t *testing.T) {
	samples := []AttemptSample{
		// contender-a: 100% pass, p50 latency 500, p50 mem 200
		{ContenderSlug: "contender-a", Verdict: "pass", TimingMS: 400, PeakMemoryMB: floatPtr(180)},
		{ContenderSlug: "contender-a", Verdict: "pass", TimingMS: 600, PeakMemoryMB: floatPtr(220)},

		// contender-b: 100% pass, p50 latency 500, p50 mem 150 (beats a on memory)
		{ContenderSlug: "contender-b", Verdict: "pass", TimingMS: 500, PeakMemoryMB: floatPtr(150)},
		{ContenderSlug: "contender-b", Verdict: "pass", TimingMS: 500, PeakMemoryMB: floatPtr(150)},

		// contender-c: 100% pass, p50 latency 500, nil memory (sorts after a and b)
		{ContenderSlug: "contender-c", Verdict: "pass", TimingMS: 500, PeakMemoryMB: nil},
		{ContenderSlug: "contender-c", Verdict: "pass", TimingMS: 500, PeakMemoryMB: nil},

		// contender-d: 100% pass, p50 latency 300, p50 mem 900 (beats all 100% pass on latency)
		{ContenderSlug: "contender-d", Verdict: "pass", TimingMS: 200, PeakMemoryMB: floatPtr(800)},
		{ContenderSlug: "contender-d", Verdict: "pass", TimingMS: 400, PeakMemoryMB: floatPtr(1000)},

		// contender-e: 50% pass, p50 latency 100, p50 mem 20 (sorts last despite fastest/lightest)
		{ContenderSlug: "contender-e", Verdict: "pass", TimingMS: 100, PeakMemoryMB: floatPtr(20)},
		{ContenderSlug: "contender-e", Verdict: "blocked", TimingMS: 100, PeakMemoryMB: floatPtr(20)},

		// contender-f and contender-g: exact tie on all metrics including nil memory -> slug asc
		{ContenderSlug: "contender-g", Verdict: "pass", TimingMS: 500, PeakMemoryMB: nil},
		{ContenderSlug: "contender-f", Verdict: "pass", TimingMS: 500, PeakMemoryMB: nil},
	}

	rollups := ComputeRollups(samples)
	wantOrder := []string{
		"contender-d", // 100%, 300ms, 900MB
		"contender-b", // 100%, 500ms, 150MB
		"contender-a", // 100%, 500ms, 200MB
		"contender-c", // 100%, 500ms, nil mem (slug c)
		"contender-f", // 100%, 500ms, nil mem (slug f)
		"contender-g", // 100%, 500ms, nil mem (slug g)
		"contender-e", // 50%, 100ms, 20MB
	}

	if len(rollups) != len(wantOrder) {
		t.Fatalf("got %d rollups, want %d", len(rollups), len(wantOrder))
	}
	for i, wantSlug := range wantOrder {
		if rollups[i].ContenderSlug != wantSlug {
			t.Errorf("rank[%d] = %q, want %q", i, rollups[i].ContenderSlug, wantSlug)
		}
	}

	// Spot-check calculated rollup fields for contender-a and contender-c and contender-e.
	bySlug := make(map[string]ContenderRollup, len(rollups))
	for _, r := range rollups {
		bySlug[r.ContenderSlug] = r
	}

	a := bySlug["contender-a"]
	if a.TotalAttempts != 2 || a.PassCount != 2 || a.BlockedCount != 0 || a.ErrorCount != 0 {
		t.Errorf("contender-a counts unexpected: %+v", a)
	}
	if a.LatencyP50MS == nil || a.LatencyP95MS == nil || !almostEqual(*a.LatencyP50MS, 500.0, 1e-9) || !almostEqual(*a.LatencyP95MS, 590.0, 1e-9) {
		t.Errorf("contender-a latency p50/p95 = (%v, %v), want (500, 590)", a.LatencyP50MS, a.LatencyP95MS)
	}
	if a.MemoryP50MB == nil || a.MemoryP95MB == nil || !almostEqual(*a.MemoryP50MB, 200.0, 1e-9) || !almostEqual(*a.MemoryP95MB, 218.0, 1e-9) {
		t.Errorf("contender-a memory p50/p95 unexpected: (%v, %v)", a.MemoryP50MB, a.MemoryP95MB)
	}

	c := bySlug["contender-c"]
	if c.MemoryP50MB != nil || c.MemoryP95MB != nil {
		t.Errorf("contender-c memory should be nil, got (%v, %v)", c.MemoryP50MB, c.MemoryP95MB)
	}

	e := bySlug["contender-e"]
	if !almostEqual(e.SuccessRate, 50.0, 1e-9) || e.BlockedCount != 1 {
		t.Errorf("contender-e rollup unexpected: %+v", e)
	}
}

func TestComputeRollupsPassOnlyPercentilesAndZeroPassOrdering(t *testing.T) {
	samples := []AttemptSample{
		// contender-crashy: 1 real pass (2500ms, 320MB) + 3 instant 1ms crashes (5MB) + 1 fast blocked (10ms, 12MB)
		// Percentiles MUST reflect only the single passed attempt (2500ms / 320MB).
		{ContenderSlug: "contender-crashy", Verdict: "pass", TimingMS: 2500, PeakMemoryMB: floatPtr(320)},
		{ContenderSlug: "contender-crashy", Verdict: "error", TimingMS: 1, PeakMemoryMB: floatPtr(5)},
		{ContenderSlug: "contender-crashy", Verdict: "error", TimingMS: 1, PeakMemoryMB: floatPtr(5)},
		{ContenderSlug: "contender-crashy", Verdict: "error", TimingMS: 1, PeakMemoryMB: floatPtr(5)},
		{ContenderSlug: "contender-crashy", Verdict: "blocked", TimingMS: 10, PeakMemoryMB: floatPtr(12)},

		// contender-zero-a & contender-zero-b: 0 passes -> nil latency & memory, deterministic slug order
		{ContenderSlug: "contender-zero-b", Verdict: "error", TimingMS: 1, PeakMemoryMB: floatPtr(1)},
		{ContenderSlug: "contender-zero-a", Verdict: "blocked", TimingMS: 20, PeakMemoryMB: floatPtr(50)},
	}

	rollups := ComputeRollups(samples)
	if len(rollups) != 3 {
		t.Fatalf("got %d rollups, want 3", len(rollups))
	}
	wantOrder := []string{"contender-crashy", "contender-zero-a", "contender-zero-b"}
	for i, slug := range wantOrder {
		if rollups[i].ContenderSlug != slug {
			t.Errorf("rank[%d] = %q, want %q", i, rollups[i].ContenderSlug, slug)
		}
	}

	crashy := rollups[0]
	if crashy.PassCount != 1 || crashy.BlockedCount != 1 || crashy.ErrorCount != 3 || crashy.TotalAttempts != 5 {
		t.Fatalf("crashy counts unexpected: %+v", crashy)
	}
	if crashy.LatencyP50MS == nil || crashy.LatencyP95MS == nil || !almostEqual(*crashy.LatencyP50MS, 2500.0, 1e-9) || !almostEqual(*crashy.LatencyP95MS, 2500.0, 1e-9) {
		t.Errorf("crashy latency should reflect pass-only 2500ms, got (%v, %v)", crashy.LatencyP50MS, crashy.LatencyP95MS)
	}
	if crashy.MemoryP50MB == nil || crashy.MemoryP95MB == nil || !almostEqual(*crashy.MemoryP50MB, 320.0, 1e-9) || !almostEqual(*crashy.MemoryP95MB, 320.0, 1e-9) {
		t.Errorf("crashy memory should reflect pass-only 320MB, got (%v, %v)", crashy.MemoryP50MB, crashy.MemoryP95MB)
	}

	for _, zero := range rollups[1:] {
		if zero.LatencyP50MS != nil || zero.LatencyP95MS != nil || zero.MemoryP50MB != nil || zero.MemoryP95MB != nil {
			t.Errorf("zero-pass contender %q must have nil latency and memory, got %+v", zero.ContenderSlug, zero)
		}
	}

	// Verify explicit CompareRollups ordering when tied on SuccessRate: non-nil latency sorts before nil latency.
	nonNilLat := ContenderRollup{ContenderSlug: "z-with-lat", SuccessRate: 0, LatencyP50MS: floatPtr(1000)}
	nilLat := ContenderRollup{ContenderSlug: "a-nil-lat", SuccessRate: 0, LatencyP50MS: nil}
	if got := CompareRollups(nonNilLat, nilLat); got >= 0 {
		t.Errorf("CompareRollups(nonNilLat, nilLat) = %d, want < 0 (nil latency must sort last)", got)
	}
	if got := CompareRollups(nilLat, nonNilLat); got <= 0 {
		t.Errorf("CompareRollups(nilLat, nonNilLat) = %d, want > 0 (nil latency must sort last)", got)
	}
}
