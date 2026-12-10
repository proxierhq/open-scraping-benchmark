package verdict

import (
	"context"
	"strings"
)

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

const (
	minJevSoftWallConfirmConfidence  = 0.55
	minJevRichMediaConfirmConfidence = 0.30
	strongRenderedBlankPassRunes     = 2000
	strongRenderedBlankPassBytes     = 100_000
	verifiedRichMediaMinBytes        = 500_000
	verifiedRichMediaMinRunes        = 100
)

func hasStrongRenderedPageEvidence(input Input, effectiveRunes int) bool {
	return input.HTTPStatus == 200 &&
		input.VisibleTextIsRendered &&
		strings.TrimSpace(SanitizeVisibleText(input.Title, 300)) != "" &&
		effectiveRunes >= strongRenderedBlankPassRunes &&
		input.BodyBytes >= strongRenderedBlankPassBytes
}

// hasVerifiedRichMediaPage identifies visually rich HTTP-200 pages (such as image
// galleries or pin grids) whose screenshot passed visual verification and whose DOM
// is large with a real title and non-trivial visible text, but whose text-to-HTML
// ratio triggered low_text_ratio_ambiguous or thin_content_ambiguous without any
// soft-wall or challenge signals.
func hasVerifiedRichMediaPage(input Input, tier1Reason string, effectiveRunes int, visualQuality, evidenceQuality EvidenceQuality) bool {
	return input.HTTPStatus == 200 &&
		visualQuality == EvidenceVerified &&
		evidenceQuality == EvidenceVerified &&
		strings.TrimSpace(SanitizeVisibleText(input.Title, 300)) != "" &&
		input.BodyBytes >= verifiedRichMediaMinBytes &&
		effectiveRunes >= verifiedRichMediaMinRunes &&
		(tier1Reason == "low_text_ratio_ambiguous" || tier1Reason == "thin_content_ambiguous")
}

// Evaluate classifies a scrape attempt and always returns a valid Result without
// failing the scrape attempt.
func (e *Engine) Evaluate(ctx context.Context, input Input) Result {
	t1 := ClassifyTier1(input)
	visualQuality, evidenceQuality := resolveEvidenceQualities(input, t1.UncappedRunes)
	strongRendered := hasStrongRenderedPageEvidence(input, t1.UncappedRunes)

	// Downgrade Tier 1 pass or ambiguous fallback to blocked when visual screenshot
	// sanity detects a blank canvas or empty-body shell — EXCEPT when Tier 1 already
	// confirmed strong rendered HTTP-200 DOM evidence (substantial visible text + real
	// title + zero WAF/soft-wall signals), where an Xvfb blank frame is a compositor
	// capture glitch rather than an anti-bot block.
	if (t1.Outcome == Tier1Pass || t1.Outcome == Tier1Ambiguous) && evidenceQuality.IsBlankOrEmptyBody() {
		if !(t1.Outcome == Tier1Pass && strongRendered) {
			wasPass := t1.Outcome == Tier1Pass || t1.FallbackVerdict == VerdictPass
			t1.Outcome = Tier1Ambiguous
			t1.FallbackVerdict = VerdictBlocked
			if wasPass {
				if evidenceQuality == EvidenceDegradedBlank {
					t1.Reason = "screenshot_blank_ambiguous"
				} else {
					t1.Reason = "screenshot_empty_body_ambiguous"
				}
			}
		}
	}

	// Clear Tier 1 decisions never invoke Tier 2.
	if t1.Outcome != Tier1Ambiguous {
		return Result{
			Verdict:              t1.FallbackVerdict,
			Reason:               t1.Reason,
			Source:               SourceTier1,
			EvidenceQuality:      evidenceQuality,
			SanitizedVisibleText: t1.SanitizedVisibleText,
		}
	}

	// Pure Tier 1 mode (`--judge=none`): resolve ambiguous attempts deterministically.
	if e == nil || e.judge == nil {
		return Result{
			Verdict:              t1.FallbackVerdict,
			Reason:               t1.Reason,
			Source:               SourceTier1,
			EvidenceQuality:      evidenceQuality,
			SanitizedVisibleText: t1.SanitizedVisibleText,
		}
	}

	// Escalate ambiguous attempts to Tier 2 SemanticJudge with Tier 1 context and
	// precomputed evidence_quality (avoiding redundant screenshot re-decoding).
	judgeInput := input
	judgeInput.Tier1Reason = t1.Reason
	judgeInput.EvidenceQuality = evidenceQuality

	decision, err := e.judge.Judge(ctx, judgeInput, t1.SanitizedVisibleText)
	if err != nil || !decision.Verdict.Valid() {
		return Result{
			Verdict:              t1.FallbackVerdict,
			Reason:               t1.Reason,
			Source:               SourceTier1Fallback,
			EvidenceQuality:      evidenceQuality,
			SanitizedVisibleText: t1.SanitizedVisibleText,
		}
	}

	finalVerdict := decision.Verdict
	reason := decision.Reason
	if reason == "" {
		reason = "jev_classified_" + string(finalVerdict)
	}

	// Enforce hard evidence & consistency guards on Tier 2 pass verdicts.
	hasConf := decision.HasConfidence || decision.Confidence != nil
	confVal := 0.0
	if decision.Confidence != nil {
		confVal = *decision.Confidence
	}
	if finalVerdict == VerdictPass {
		isChallengeFlag := decision.IsBlockedOrChallenge != nil && *decision.IsBlockedOrChallenge
		minConf := minJevSoftWallConfirmConfidence
		if hasVerifiedRichMediaPage(input, t1.Reason, t1.UncappedRunes, visualQuality, evidenceQuality) {
			minConf = minJevRichMediaConfirmConfidence
		}

		switch {
		case evidenceQuality == EvidenceDegradedBlank && !strongRendered:
			finalVerdict = VerdictBlocked
			reason = "evidence_blank_downgraded"
		case evidenceQuality == EvidenceDegradedEmptyBody && !strongRendered:
			finalVerdict = VerdictBlocked
			reason = "evidence_empty_body_downgraded"
		case isChallengeFlag:
			finalVerdict = VerdictBlocked
			reason = "jev_challenge_flag_override"
		case t1.UncappedRunes == 0 && visualQuality != EvidenceVerified:
			// Empty visible text cannot pass unless the screenshot itself was visually verified.
			finalVerdict = VerdictBlocked
			reason = "jev_empty_shell_override"
		case hasConf && confVal < minConf && !strongRendered && isSoftThinOrDegradedEvidence(t1.Reason, t1.UncappedRunes, evidenceQuality):
			finalVerdict = VerdictBlocked
			reason = "jev_low_confidence_override"
		}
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
	} else if decision.HasConfidence {
		c := 0.0
		confPtr = &c
	}

	return Result{
		Verdict:              finalVerdict,
		Reason:               reason,
		Source:               SourceTier2Jev,
		EvidenceQuality:      evidenceQuality,
		JudgeModel:           modelPtr,
		Confidence:           confPtr,
		SanitizedVisibleText: t1.SanitizedVisibleText,
	}
}

func isSoftThinOrDegradedEvidence(tier1Reason string, uncappedRunes int, eq EvidenceQuality) bool {
	if uncappedRunes < minHTMLPassRunes || eq.IsMismatch() {
		return true
	}
	switch tier1Reason {
	case "http_200_soft_block_ambiguous",
		"http_403_ambiguous",
		"unknown_status_block_signals",
		"thin_content_ambiguous",
		"unknown_status_thin_html_ambiguous",
		"empty_body_ambiguous",
		"empty_structured_text_ambiguous",
		"low_text_ratio_ambiguous",
		"missing_title_small_body_ambiguous",
		"small_body_ambiguous",
		"screenshot_blank_ambiguous",
		"screenshot_empty_body_ambiguous":
		return true
	default:
		return false
	}
}
