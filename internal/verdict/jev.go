package verdict

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	DefaultJevBaseURL   = "https://api.typesafe.ai/v1/systemone"
	DefaultJevTimeout   = 3 * time.Second
	MaxJevTimeout       = 3 * time.Second
	DefaultJevDailyCap  = 5000
	maxJevResponseBytes = 1 << 20 // 1 MiB response cap
	maxStateURLRunes    = 500
	maxStateTitleRunes  = 250
	maxHeaderValueRunes = 200
)

var (
	// ErrDailyBudgetExceeded is returned when the UTC daily Jev call budget has been exhausted.
	ErrDailyBudgetExceeded = errors.New("jev daily call budget exceeded")
	// ErrRedirectsDisabled is returned if the upstream endpoint attempts an HTTP redirect.
	ErrRedirectsDisabled = errors.New("jev client redirects are not allowed")
)

// JudgeDecision is the structured classification returned by a Tier 2 SemanticJudge.
type JudgeDecision struct {
	Verdict              Verdict
	Confidence           *float64
	HasConfidence        bool
	IsBlockedOrChallenge *bool
	Model                string
	Reason               string
}

// SemanticJudge classifies Tier 1 ambiguous scrape attempts using an optional Tier 2 judge.
type SemanticJudge interface {
	Judge(ctx context.Context, input Input, sanitizedText string) (JudgeDecision, error)
}

// JevConfig configures a JevJudge client targeting TypeSafe AI's SystemOne endpoint.
type JevConfig struct {
	APIKey     string
	Model      string
	BaseURL    string
	Timeout    time.Duration
	DailyCap   int
	HTTPClient *http.Client
	Now        func() time.Time
}

// JevJudge calls TypeSafe AI's SystemOne API directly over net/http with a pinned
// model ID, strict timeout, disabled redirects, and a UTC-day call budget cap.
type JevJudge struct {
	apiKey     string
	model      string
	baseURL    string
	timeout    time.Duration
	dailyCap   int
	httpClient *http.Client
	now        func() time.Time

	budgetMu     sync.Mutex
	budgetByDay  map[string]int
	prunedBefore string
}

// NewJevJudge validates JevConfig and returns a ready JevJudge.
// It rejects empty API keys, empty models, and floating `*-latest` model aliases.
func NewJevJudge(cfg JevConfig) (*JevJudge, error) {
	apiKey := strings.TrimSpace(cfg.APIKey)
	if apiKey == "" {
		return nil, errors.New("jev api key is required")
	}
	if strings.ContainsAny(apiKey, "\r\n") {
		return nil, errors.New("jev api key contains invalid newline characters")
	}

	model := strings.TrimSpace(cfg.Model)
	if model == "" {
		return nil, errors.New("jev model must be an explicit pinned model ID")
	}
	if strings.IndexFunc(model, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) != -1 {
		return nil, errors.New("jev model contains invalid whitespace or control characters")
	}
	lowerModel := strings.ToLower(model)
	if lowerModel == "latest" || strings.HasSuffix(lowerModel, "-latest") {
		return nil, fmt.Errorf("jev model %q must be an explicit pinned model ID (floating *-latest aliases are not allowed)", model)
	}

	baseURL := strings.TrimSpace(cfg.BaseURL)
	if baseURL == "" {
		baseURL = DefaultJevBaseURL
	}
	parsedURL, err := url.Parse(baseURL)
	if err != nil || parsedURL.Host == "" {
		return nil, errors.New("jev base URL must be a valid absolute URL")
	}
	switch strings.ToLower(parsedURL.Scheme) {
	case "http", "https":
	default:
		return nil, fmt.Errorf("jev base URL has unsupported scheme %q", parsedURL.Scheme)
	}

	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = DefaultJevTimeout
	}
	if timeout < 0 {
		return nil, errors.New("jev timeout must be positive")
	}
	if timeout > MaxJevTimeout {
		return nil, fmt.Errorf("jev timeout %s exceeds maximum %s", timeout, MaxJevTimeout)
	}

	dailyCap := cfg.DailyCap
	if dailyCap == 0 {
		dailyCap = DefaultJevDailyCap
	}
	if dailyCap < 0 {
		return nil, errors.New("jev daily call cap must be positive")
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	var cloned http.Client
	if cfg.HTTPClient != nil {
		cloned = *cfg.HTTPClient
	}
	cloned.Timeout = timeout
	cloned.CheckRedirect = func(*http.Request, []*http.Request) error {
		return ErrRedirectsDisabled
	}

	return &JevJudge{
		apiKey:      apiKey,
		model:       model,
		baseURL:     baseURL,
		timeout:     timeout,
		dailyCap:    dailyCap,
		httpClient:  &cloned,
		now:         nowFn,
		budgetByDay: make(map[string]int),
	}, nil
}

// Model returns the pinned model ID configured on this JevJudge.
func (j *JevJudge) Model() string {
	return j.model
}

// DailyUsage reports the current UTC day's call count and configured daily cap.
func (j *JevJudge) DailyUsage() (used int, cap int, utcDay string) {
	j.budgetMu.Lock()
	defer j.budgetMu.Unlock()

	today := j.now().UTC().Format("2006-01-02")
	return j.budgetByDay[today], j.dailyCap, today
}

func (j *JevJudge) reserveBudget() error {
	j.budgetMu.Lock()
	defer j.budgetMu.Unlock()

	nowUTC := j.now().UTC()
	today := nowUTC.Format("2006-01-02")
	if j.prunedBefore != "" && today < j.prunedBefore {
		return ErrDailyBudgetExceeded
	}
	used := j.budgetByDay[today]
	if used >= j.dailyCap {
		return ErrDailyBudgetExceeded
	}
	j.budgetByDay[today] = used + 1

	// Prune very old day keys (>14 days old) while advancing prunedBefore so a
	// backward clock jump into a pruned day can never replenish an exhausted budget.
	if len(j.budgetByDay) > 14 {
		cutoff := nowUTC.AddDate(0, 0, -14).Format("2006-01-02")
		if cutoff > j.prunedBefore {
			j.prunedBefore = cutoff
		}
		for day := range j.budgetByDay {
			if day < j.prunedBefore {
				delete(j.budgetByDay, day)
			}
		}
	}
	return nil
}

// Judge evaluates an ambiguous attempt via TypeSafe AI's SystemOne API.
func (j *JevJudge) Judge(ctx context.Context, input Input, sanitizedText string) (JudgeDecision, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return JudgeDecision{}, err
	}
	if err := j.reserveBudget(); err != nil {
		return JudgeDecision{}, err
	}

	reqBody := buildJevRequest(j.model, input, sanitizedText)
	payload, err := json.Marshal(reqBody)
	if err != nil {
		return JudgeDecision{}, errors.New("marshal jev request payload failed")
	}

	reqCtx, cancel := context.WithTimeout(ctx, j.timeout)
	defer cancel()

	httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodPost, j.baseURL, bytes.NewReader(payload))
	if err != nil {
		return JudgeDecision{}, errors.New("build jev http request failed")
	}
	httpReq.Header.Set("Authorization", "Bearer "+j.apiKey)
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")

	resp, err := j.httpClient.Do(httpReq)
	if err != nil {
		return JudgeDecision{}, j.sanitizeTransportError(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Drain a small prefix to enable connection reuse without retaining or leaking body text.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return JudgeDecision{}, fmt.Errorf("jev api returned HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJevResponseBytes+1))
	if err != nil {
		return JudgeDecision{}, errors.New("read jev response body failed")
	}
	if len(body) > maxJevResponseBytes {
		return JudgeDecision{}, fmt.Errorf("jev response exceeded %d bytes", maxJevResponseBytes)
	}

	var parsed jevResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return JudgeDecision{}, errors.New("decode jev response json failed")
	}

	return j.parseDecision(parsed)
}

func (j *JevJudge) parseDecision(resp jevResponse) (JudgeDecision, error) {
	if resp.Answers.Verdict == nil {
		return JudgeDecision{}, errors.New("jev response missing verdict answer")
	}

	choice := Verdict(strings.ToLower(strings.TrimSpace(resp.Answers.Verdict.Choice)))
	if !choice.Valid() {
		return JudgeDecision{}, errors.New("jev response returned unsupported verdict choice")
	}

	var confPtr *float64
	if resp.Answers.Verdict.Confidence != nil && isValidProbability(*resp.Answers.Verdict.Confidence) {
		c := *resp.Answers.Verdict.Confidence
		confPtr = &c
	} else if len(resp.Answers.Verdict.Probabilities) > 0 {
		if p, ok := lookupProbability(resp.Answers.Verdict.Probabilities, string(choice)); ok {
			confPtr = &p
		}
	}

	var blockedPtr *bool
	if resp.Answers.IsBlockedOrChallenge != nil && resp.Answers.IsBlockedOrChallenge.Noul.Valid {
		v := resp.Answers.IsBlockedOrChallenge.Noul.Value
		blockedPtr = &v
	}

	return JudgeDecision{
		Verdict:              choice,
		Confidence:           confPtr,
		HasConfidence:        confPtr != nil,
		IsBlockedOrChallenge: blockedPtr,
		Model:                j.model,
		Reason:               "jev_classified_" + string(choice),
	}, nil
}

func (j *JevJudge) sanitizeTransportError(err error) error {
	if errors.Is(err, ErrRedirectsDisabled) {
		return ErrRedirectsDisabled
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("jev request timed out: %w", context.DeadlineExceeded)
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return fmt.Errorf("jev request timed out: %w", context.DeadlineExceeded)
	}
	return errors.New("jev request failed")
}

func isValidProbability(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0 && v <= 1
}

func lookupProbability(probs map[string]float64, key string) (float64, bool) {
	for k, v := range probs {
		if strings.EqualFold(strings.TrimSpace(k), key) && isValidProbability(v) {
			return v, true
		}
	}
	return 0, false
}

// --- Jev SystemOne JSON request/response wire types ---

type jevRequest struct {
	Model     string                 `json:"model"`
	State     jevState               `json:"state"`
	Questions map[string]jevQuestion `json:"questions"`
}

type jevState struct {
	TargetURL         string            `json:"target_url"`
	FinalURL          string            `json:"final_url,omitempty"`
	HTTPStatus        int               `json:"http_status"`
	Title             string            `json:"title,omitempty"`
	ContentType       string            `json:"content_type,omitempty"`
	BodyBytes         int64             `json:"body_bytes"`
	HeadersSubset     map[string]string `json:"headers_subset,omitempty"`
	VisibleTextSample string            `json:"visible_text_sample,omitempty"`
	VisibleTextChars  int               `json:"visible_text_chars"`
	VisibleTextRatio  *float64          `json:"visible_text_ratio,omitempty"`
	Tier1Reason       string            `json:"tier1_reason,omitempty"`
	EvidenceQuality   string            `json:"evidence_quality,omitempty"`
}

type jevQuestion struct {
	Type         string            `json:"type"`
	Instructions string            `json:"instructions"`
	Criteria     map[string]string `json:"criteria,omitempty"`
}

type jevResponse struct {
	Model   string     `json:"model"`
	Answers jevAnswers `json:"answers"`
}

type jevAnswers struct {
	Verdict              *jevChoiceAnswer `json:"verdict"`
	IsBlockedOrChallenge *jevNoulAnswer   `json:"is_blocked_or_challenge"`
}

type jevChoiceAnswer struct {
	Choice        string             `json:"choice"`
	Confidence    *float64           `json:"confidence"`
	Probabilities map[string]float64 `json:"probabilities"`
}

type jevNoulAnswer struct {
	Noul       noulValue `json:"noul"`
	Confidence *float64  `json:"confidence"`
}

// noulValue decodes TypeSafe AI's noul answer from JSON probability number
// (0.0..1.0, e.g. 0.98), bool, string ("true"/"false"/"yes"/"no"), or null.
type noulValue struct {
	Valid bool
	Value bool
	Score *float64
}

func (n *noulValue) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		n.Valid = false
		n.Value = false
		n.Score = nil
		return nil
	}
	var f float64
	if err := json.Unmarshal(data, &f); err == nil {
		if !isValidProbability(f) {
			return fmt.Errorf("noul score out of [0,1] range")
		}
		score := f
		n.Valid = true
		n.Score = &score
		n.Value = f >= 0.5
		return nil
	}
	var b bool
	if err := json.Unmarshal(data, &b); err == nil {
		n.Valid = true
		n.Value = b
		n.Score = nil
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		switch strings.ToLower(strings.TrimSpace(s)) {
		case "true", "yes":
			n.Valid = true
			n.Value = true
			n.Score = nil
		case "false", "no":
			n.Valid = true
			n.Value = false
			n.Score = nil
		default:
			n.Valid = false
			n.Value = false
			n.Score = nil
		}
		return nil
	}
	return fmt.Errorf("invalid noul value")
}

func buildJevRequest(model string, input Input, sanitizedText string) jevRequest {
	sourceText := input.VisibleTextSample
	if sourceText == "" {
		sourceText = sanitizedText
	}
	safeText := SanitizeVisibleText(sourceText, jevTextSampleMaxRunes)

	visibleTextChars := utf8.RuneCountInString(SanitizeVisibleText(sourceText, math.MaxInt))
	if input.VisibleTextChars > visibleTextChars {
		visibleTextChars = input.VisibleTextChars
	}

	var visibleTextRatio *float64
	if input.BodyBytes > 0 {
		ratio := math.Round((float64(visibleTextChars)/float64(input.BodyBytes))*1e6) / 1e6
		visibleTextRatio = &ratio
	}

	_, evidenceQuality := resolveEvidenceQualities(input, visibleTextChars)

	return jevRequest{
		Model: model,
		State: jevState{
			TargetURL:         sanitizeStateURL(input.TargetURL, false),
			FinalURL:          sanitizeStateURL(input.FinalURL, false),
			HTTPStatus:        input.HTTPStatus,
			Title:             SanitizeVisibleText(input.Title, maxStateTitleRunes),
			ContentType:       SanitizeVisibleText(input.ContentType, 120),
			BodyBytes:         input.BodyBytes,
			HeadersSubset:     filterSafeHeaders(input.HeadersSubset),
			VisibleTextSample: safeText,
			VisibleTextChars:  visibleTextChars,
			VisibleTextRatio:  visibleTextRatio,
			Tier1Reason:       SanitizeVisibleText(input.Tier1Reason, 120),
			EvidenceQuality:   string(evidenceQuality),
		},
		Questions: map[string]jevQuestion{
			"verdict": {
				Type: "choice",
				Instructions: "You are judging whether an automated web scraping engine reached the real target page without being stopped by anti-bot defenses. " +
					"Evaluate the HTTP status, page metadata, visible text sample, visible text count/ratio, Tier 1 reason, and screenshot evidence_quality. " +
					"Classify as pass whenever the scraper reached the genuine site and retrieved the real page that an ordinary unauthenticated human browser receives — including legitimate application-level resource states such as a private, invite-only, restricted, or banned community, subreddit, profile, or repository notice rendered inside the real site UI (e.g. 'r/foo is private', 'This community is private and only approved members can view', 'This account is private'), empty listing/search results, or pages with routine cookie preference banners, GDPR notices, or header 'Sign in / Log in' links alongside real site content. " +
					"Classify as blocked ONLY when anti-bot defenses or access walls intercepted the request: WAF/network-security denials, CAPTCHAs, human-verification challenges (e.g. 'prove your humanity', 'complete the challenge below', 'verify you are human'), button-click interstitials (e.g. 'continue shopping', 'verify device'), site-wide forced login/consent walls that hide public content behind an auth wall, rate-limit walls, or unrendered/blank/empty-body shells (empty or thin visible_text_sample with degraded_blank/degraded_empty_body).",
				Criteria: map[string]string{
					string(VerdictPass):    "Scraper bypassed anti-bot defenses and retrieved the genuine target page an unauthenticated human browser receives — including real site pages with substantive content, legitimate private/restricted/banned/empty resource notices rendered inside the real site UI (e.g. a private subreddit or private profile), or pages showing a routine cookie banner or header sign-in button alongside real site content.",
					string(VerdictBlocked): "Request was blocked or challenged by a WAF, CAPTCHA, human-verification or anti-bot challenge (e.g. 'prove your humanity', 'blocked by network security'), button-click interstitial (e.g. 'continue shopping', 'verify device'), site-wide forced login/consent wall hiding public content, rate-limit wall, or returned an unrendered/blank/empty-body shell without substantive page content (empty visible_text_sample or degraded_blank/degraded_empty_body).",
					string(VerdictError):   "Attempt failed due to transport failure, broken origin, 404/410 missing resource, or non-anti-bot server error.",
				},
			},
			"is_blocked_or_challenge": {
				Type:         "noul",
				Instructions: "True ONLY if the response is an anti-bot block, WAF/network-security denial, CAPTCHA, human-verification challenge, button-click interstitial, site-wide forced login/consent wall hiding public content, or unrendered blank/empty-body challenge shell. False for real target pages that an unauthenticated human browser normally sees, including private/restricted/banned community or profile notices rendered inside the real site UI, or pages that merely display a cookie banner or header sign-in link.",
			},
		},
	}
}

// safeJudgeHeaderAllowlist restricts headers forwarded to the external Tier 2 judge
// so credentials, cookies, or authorization headers are never sent off-box.
var safeJudgeHeaderAllowlist = map[string]bool{
	"server":            true,
	"content-type":      true,
	"cf-mitigated":      true,
	"cf-ray":            true,
	"x-datadome":        true,
	"x-amzn-waf-action": true,
	"x-kpsdk-ct":        true,
	"x-kpsdk-cd":        true,
	"x-kpsdk-v":         true,
	"x-px-blocked":      true,
	"x-px-captcha":      true,
	"x-iinfo":           true,
	"retry-after":       true,
	"location":          true,
	"cache-control":     true,
	"www-authenticate":  true,
}

func filterSafeHeaders(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	keys := make([]string, 0, len(in))
	for k := range in {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	grouped := make(map[string][]string)
	for _, k := range keys {
		lk := strings.ToLower(strings.TrimSpace(k))
		if !safeJudgeHeaderAllowlist[lk] {
			continue
		}
		var cleanVal string
		if lk == "location" {
			cleanVal = sanitizeStateURL(in[k], true)
		} else {
			cleanVal = SanitizeVisibleText(in[k], maxHeaderValueRunes)
		}
		if cleanVal != "" && !slices.Contains(grouped[lk], cleanVal) {
			grouped[lk] = append(grouped[lk], cleanVal)
		}
	}
	if len(grouped) == 0 {
		return nil
	}
	out := make(map[string]string, len(grouped))
	for lk, vals := range grouped {
		slices.Sort(vals)
		out[lk] = SanitizeVisibleText(strings.Join(vals, ", "), maxHeaderValueRunes)
	}
	return out
}

// sanitizeStateURL parses the full untruncated input first, strips userinfo,
// query parameters, and fragments, validates HTTP(S) scheme/host (requiring an
// absolute URL unless allowRelative is true for Location headers), and only then
// applies the length limit so long credentials can never be truncated into a host.
func sanitizeStateURL(raw string, allowRelative bool) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if strings.IndexFunc(trimmed, func(r rune) bool { return r == 0 || unicode.IsControl(r) || unicode.IsSpace(r) }) != -1 {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "" {
		if !allowRelative || u.Host != "" || !strings.HasPrefix(u.Path, "/") {
			return ""
		}
	} else if (scheme != "http" && scheme != "https") || u.Host == "" {
		return ""
	}
	u.User = nil
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	u.RawFragment = ""
	return SanitizeVisibleText(u.String(), maxStateURLRunes)
}
