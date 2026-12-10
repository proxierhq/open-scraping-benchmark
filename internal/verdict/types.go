package verdict

// Verdict is the final persisted scrape classification stored in `bench.attempts.verdict`.
type Verdict string

const (
	VerdictPass    Verdict = "pass"
	VerdictBlocked Verdict = "blocked"
	VerdictError   Verdict = "error"
)

// Valid reports whether v is a supported persisted verdict.
func (v Verdict) Valid() bool {
	switch v {
	case VerdictPass, VerdictBlocked, VerdictError:
		return true
	default:
		return false
	}
}

// Tier1Outcome is the deterministic Tier 1 classification prior to optional Tier 2 escalation.
type Tier1Outcome string

const (
	Tier1Pass      Tier1Outcome = "pass"
	Tier1Blocked   Tier1Outcome = "blocked"
	Tier1Error     Tier1Outcome = "error"
	Tier1Ambiguous Tier1Outcome = "ambiguous"
)

// VerdictSource identifies which component produced the final verdict.
type VerdictSource string

const (
	SourceTier1         VerdictSource = "tier1"
	SourceTier2Jev      VerdictSource = "tier2_jev"
	SourceTier1Fallback VerdictSource = "tier1_fallback"
	SourceAdminOverride VerdictSource = "admin_override"
)

// Input captures the normalized attempt telemetry evaluated by the verdict engine.
// It intentionally excludes raw HTML and proxy credentials.
type Input struct {
	TargetURL           string
	FinalURL            string
	HTTPStatus          int
	Title               string
	ContentType         string
	BodyBytes           int64
	VisibleTextSample     string
	VisibleTextChars      int
	VisibleTextIsRendered bool
	ContenderKind         string
	HeadersSubset         map[string]string
	ErrorKind           string
	ErrorMessage        string
	IsLiveUnknownDomain bool
	ScreenshotBytes     []byte
	EvidenceQuality     EvidenceQuality
	Tier1Reason         string
}

// Tier1Result holds the deterministic Tier 1 classification and its deterministic
// fallback verdict when Tier 1 returns Tier1Ambiguous.
type Tier1Result struct {
	Outcome              Tier1Outcome
	FallbackVerdict      Verdict
	Reason               string
	SanitizedVisibleText string
	UncappedRunes        int
}

// Result is the final output of the hybrid verdict engine.
// SanitizedVisibleText is excluded from JSON serialization (`json:"-"`) so it is
// never leaked on public API responses; persistence layers store it explicitly in
// `bench.attempts.visible_text_sample` for internal/admin review only.
type Result struct {
	Verdict              Verdict         `json:"verdict"`
	Reason               string          `json:"verdict_reason"`
	Source               VerdictSource   `json:"verdict_source"`
	EvidenceQuality      EvidenceQuality `json:"evidence_quality,omitempty"`
	JudgeModel           *string         `json:"judge_model,omitempty"`
	Confidence           *float64        `json:"confidence,omitempty"`
	SanitizedVisibleText string          `json:"-"`
}
