package verdict

import "context"

// Engine orchestrates the hybrid two-tier verdict pipeline:
//   - Tier 1 deterministic rules run on every attempt.
//   - Tier 2 SemanticJudge (optional) is invoked ONLY when Tier 1 returns Tier1Ambiguous.
//   - Any Tier 2 error, timeout, or daily budget cap exhaustion safely falls back
//     to Tier 1's deterministic resolution with verdict_source "tier1_fallback".
type Engine struct {
	judge SemanticJudge
}

// NewEngine constructs a hybrid verdict Engine.
// Passing a nil judge runs in pure Tier 1 mode (`--judge=none`).
func NewEngine(judge SemanticJudge) *Engine {
	return &Engine{judge: judge}
}

// Evaluate classifies a scrape attempt and always returns a valid Result without
// failing the scrape attempt.
func (e *Engine) Evaluate(ctx context.Context, input Input) Result {
	t1 := ClassifyTier1(input)

	// Clear Tier 1 decisions never invoke Tier 2.
	if t1.Outcome != Tier1Ambiguous {
		return Result{
			Verdict:              t1.FallbackVerdict,
			Reason:               t1.Reason,
			Source:               SourceTier1,
			SanitizedVisibleText: t1.SanitizedVisibleText,
		}
	}

	// Pure Tier 1 mode (`--judge=none`): resolve ambiguous attempts deterministically.
	if e == nil || e.judge == nil {
		return Result{
			Verdict:              t1.FallbackVerdict,
			Reason:               t1.Reason,
			Source:               SourceTier1,
			SanitizedVisibleText: t1.SanitizedVisibleText,
		}
	}

	// Escalate ambiguous attempts to Tier 2 SemanticJudge.
	decision, err := e.judge.Judge(ctx, input, t1.SanitizedVisibleText)
	if err != nil || !decision.Verdict.Valid() {
		return Result{
			Verdict:              t1.FallbackVerdict,
			Reason:               t1.Reason,
			Source:               SourceTier1Fallback,
			SanitizedVisibleText: t1.SanitizedVisibleText,
		}
	}

	reason := decision.Reason
	if reason == "" {
		reason = "jev_classified_" + string(decision.Verdict)
	}

	var modelPtr *string
	if decision.Model != "" {
		m := decision.Model
		modelPtr = &m
	}

	var confPtr *float64
	if decision.Confidence != nil {
		c := *decision.Confidence
		confPtr = &c
	}

	return Result{
		Verdict:              decision.Verdict,
		Reason:               reason,
		Source:               SourceTier2Jev,
		JudgeModel:           modelPtr,
		Confidence:           confPtr,
		SanitizedVisibleText: t1.SanitizedVisibleText,
	}
}
