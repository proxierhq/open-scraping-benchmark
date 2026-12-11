package verdict

import (
	"fmt"
	"math"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"
)

const (
	minHTMLPassRunes             = 200
	minHTMLPassBodyBytes         = 512
	minHTMLNoTitleBodyBytes      = 2048
	minHTMLTextRatioBodyBytes    = 8192
	minHTMLVisibleTextRatio      = 0.005 // 0.5% visible text vs raw HTML bytes on large shells
	strongRenderedTextPassRunes  = 2000  // modern 1-3 MB pages with >=2000 visible chars and a title are not sparse challenge shells
	jevTextSampleMaxRunes        = 2000  // wider window forwarded to Tier 2 judge so it sees past cookie banners/navbars
	maxGenericCaptchaPassRunes   = 500   // rich HTTP 200 articles mentioning CAPTCHA are not interstitials
	maxInterstitialPhraseRunes   = 600   // tight size cap for generic interstitial/device-verify phrases
	maxImpervaInterruptionRunes  = 1200  // covers Imperva ~550-800 rune interruption interstitials without hitting long articles
	tier1InspectTextMaxRunes     = 2000  // wider window for Tier 1 phrase matching (DB stays capped at 500)
	minThinFallbackPassRunes     = 80    // ambiguous shells under 80 runes must default to blocked
	minLowRatioFallbackPassRunes = 300   // low-ratio shells with thin text default to blocked
	minLowRatioFallbackPassRatio = 0.002 // extremely sparse HTML shells (<0.2% visible text) default to blocked
	minLiveUnknownPassRunes      = 350
	minLiveUnknownPassBodyBytes  = 4096
)

// ClassifyTier1 evaluates a scrape attempt using pure deterministic rules without
// making any external network calls.
func ClassifyTier1(input Input) Tier1Result {
	sanitized := SanitizeVisibleText(input.VisibleTextSample, DefaultVisibleTextMaxRunes)
	inspectText := SanitizeVisibleText(input.VisibleTextSample, tier1InspectTextMaxRunes)
	uncappedText := SanitizeVisibleText(input.VisibleTextSample, math.MaxInt)
	uncappedRunes := utf8.RuneCountInString(uncappedText)
	if input.VisibleTextChars > uncappedRunes {
		uncappedRunes = input.VisibleTextChars
	}
	textRunes := utf8.RuneCountInString(sanitized)

	lowerTitle := strings.ToLower(SanitizeVisibleText(input.Title, 300))
	lowerText := strings.ToLower(inspectText)
	lowerFinalURL := strings.ToLower(strings.TrimSpace(input.FinalURL))
	lowerContentType := normalizeMediaType(input.ContentType)
	headers := normalizeHeaders(input.HeadersSubset)

	makeResult := func(outcome Tier1Outcome, fallback Verdict, reason string) Tier1Result {
		return Tier1Result{
			Outcome:              outcome,
			FallbackVerdict:      fallback,
			Reason:               reason,
			SanitizedVisibleText: sanitized,
			UncappedRunes:        uncappedRunes,
		}
	}

	// 1. Explicit adapter / transport error takes precedence.
	if kind := strings.TrimSpace(input.ErrorKind); kind != "" {
		return makeResult(Tier1Error, VerdictError, classifyErrorKind(kind))
	}
	if input.HTTPStatus <= 0 {
		// CLI-only adapters (such as Obscura `--dump html`) cannot report an HTTP
		// status code. When non-empty HTML is returned with no error_kind, inspect
		// it for hard WAF/CAPTCHA walls first (preserving challenge-size safeguards)
		// and route valid or thin HTML to Tier 2 instead of failing with no_http_status.
		if input.HTTPStatus == 0 && isHTMLContentType(lowerContentType) && input.BodyBytes > 0 && uncappedRunes > 0 {
			if reason, matched := matchHardWAFOrCaptcha(input, headers, lowerTitle, lowerText, lowerFinalURL, lowerContentType, uncappedRunes); matched {
				return makeResult(Tier1Blocked, VerdictBlocked, reason)
			}
			if hasSoftWallSignals(lowerTitle, lowerText) || (uncappedRunes < maxGenericCaptchaPassRunes && hasBlockSignals(lowerTitle, lowerText)) {
				return makeResult(Tier1Ambiguous, VerdictBlocked, "unknown_status_block_signals")
			}
			hasTitle := lowerTitle != ""
			if input.BodyBytes >= minHTMLPassBodyBytes && (uncappedRunes >= minHTMLPassRunes || hasTitle) {
				return makeResult(Tier1Ambiguous, VerdictPass, "unknown_status_html_content")
			}
			fallback := VerdictPass
			if uncappedRunes < minThinFallbackPassRunes || (!hasTitle && input.BodyBytes < 1024) {
				fallback = VerdictBlocked
			}
			return makeResult(Tier1Ambiguous, fallback, "unknown_status_thin_html_ambiguous")
		}
		return makeResult(Tier1Error, VerdictError, "no_http_status")
	}

	// 2. Proxy auth failure is always an infra/proxy error, not a target block.
	if input.HTTPStatus == 407 {
		return makeResult(Tier1Error, VerdictError, "http_407_proxy_auth_required")
	}

	// 3. Hard WAF / CAPTCHA / bot-wall signatures.
	// Checked before generic status buckets so 403/503/429/200/202 WAF challenges
	// receive specific vendor/challenge reasons rather than generic HTTP errors.
	if reason, matched := matchHardWAFOrCaptcha(input, headers, lowerTitle, lowerText, lowerFinalURL, lowerContentType, uncappedRunes); matched {
		// Avoid misclassifying a normal 404/410 page unless an explicit WAF mitigation header fired.
		if (input.HTTPStatus != 404 && input.HTTPStatus != 410) || hasExplicitWAFHeader(headers) {
			return makeResult(Tier1Blocked, VerdictBlocked, reason)
		}
	}

	// 4. Non-2xx HTTP status classification.
	status := input.HTTPStatus
	switch {
	case status == 429:
		return makeResult(Tier1Blocked, VerdictBlocked, "http_429_rate_limited")
	case status == 403:
		if hasBlockSignals(lowerTitle, lowerText) || textRunes < minHTMLPassRunes || (input.BodyBytes > 0 && input.BodyBytes < minHTMLNoTitleBodyBytes) {
			return makeResult(Tier1Blocked, VerdictBlocked, "http_403_forbidden")
		}
		return makeResult(Tier1Ambiguous, VerdictBlocked, "http_403_ambiguous")
	case status == 401:
		return makeResult(Tier1Blocked, VerdictBlocked, "http_401_unauthorized")
	case status == 406:
		return makeResult(Tier1Blocked, VerdictBlocked, "http_406_not_acceptable")
	case status == 451:
		return makeResult(Tier1Blocked, VerdictBlocked, "http_451_unavailable_for_legal_reasons")
	case status == 404:
		return makeResult(Tier1Error, VerdictError, "http_404_not_found")
	case status == 410:
		return makeResult(Tier1Error, VerdictError, "http_410_gone")
	case status >= 400 && status < 500:
		return makeResult(Tier1Error, VerdictError, fmt.Sprintf("http_%d_client_error", status))
	case status >= 500 && status < 600:
		return makeResult(Tier1Error, VerdictError, classify5xxReason(status))
	case status >= 300 && status < 400:
		return makeResult(Tier1Error, VerdictError, fmt.Sprintf("http_%d_redirect", status))
	case status < 200 || status >= 600:
		return makeResult(Tier1Error, VerdictError, fmt.Sprintf("http_%d_unexpected_status", status))
	}

	// 5. HTTP 2xx evaluation.
	if status == 204 {
		return makeResult(Tier1Error, VerdictError, "http_204_no_content")
	}

	// Soft-wall keywords on HTTP 2xx -> ambiguous.
	if hasSoftWallSignals(lowerTitle, lowerText) {
		return makeResult(Tier1Ambiguous, VerdictBlocked, "http_200_soft_block_ambiguous")
	}

	// Reject clearly non-document binary responses as ambiguous (e.g. image/octet-stream).
	if lowerContentType != "" && !isAllowedDocumentContentType(lowerContentType) {
		return makeResult(Tier1Ambiguous, VerdictError, "unexpected_content_type_ambiguous")
	}

	if input.BodyBytes == 0 && uncappedRunes == 0 {
		return makeResult(Tier1Ambiguous, VerdictBlocked, "empty_body_ambiguous")
	}

	// JSON / XML structured content passes without requiring an HTML <title>,
	// but requires actual non-empty visible content (never pass 0-text payloads).
	if isStructuredContentType(lowerContentType) {
		if uncappedRunes == 0 {
			return makeResult(Tier1Ambiguous, VerdictBlocked, "empty_structured_text_ambiguous")
		}
		trimmedStruct := strings.TrimSpace(sanitized)
		looksStructured := strings.HasPrefix(trimmedStruct, "{") ||
			strings.HasPrefix(trimmedStruct, "[") ||
			strings.HasPrefix(trimmedStruct, "<")
		if !looksStructured && uncappedRunes < 20 {
			return makeResult(Tier1Ambiguous, VerdictPass, "thin_content_ambiguous")
		}
		if !looksStructured && input.IsLiveUnknownDomain && uncappedRunes < minThinFallbackPassRunes && input.BodyBytes > 0 && input.BodyBytes < 256 {
			return makeResult(Tier1Ambiguous, VerdictPass, "live_unknown_borderline_ambiguous")
		}
		return makeResult(Tier1Pass, VerdictPass, "ok_structured_content")
	}

	// HTML & plain-text content thresholds.
	if isShortUnavailableOrErrorPage(lowerTitle, lowerText, input.BodyBytes, uncappedRunes) {
		return makeResult(Tier1Ambiguous, VerdictBlocked, "http_200_soft_block_ambiguous")
	}
	hasTitle := lowerTitle != ""
	isHTML := isHTMLContentType(lowerContentType)

	if uncappedRunes < minHTMLPassRunes {
		fallback := VerdictPass
		lowRatio := isHTML && input.BodyBytes >= minHTMLTextRatioBodyBytes && float64(uncappedRunes)/float64(input.BodyBytes) < minHTMLVisibleTextRatio
		if uncappedRunes == 0 ||
			(isHTML && (uncappedRunes < minThinFallbackPassRunes ||
				(!hasTitle && input.BodyBytes > 0 && input.BodyBytes < 1024) ||
				lowRatio)) {
			fallback = VerdictBlocked
		}
		return makeResult(Tier1Ambiguous, fallback, "thin_content_ambiguous")
	}

	// Low visible-text-to-body density on large HTML shells (e.g. heavy JS challenge
	// wrappers with minimal rendered text) escalates to Tier 2 as ambiguous.
	// Skip escalation when the page already carries substantial visible text (>=2000 chars)
	// alongside a real title AND text provenance is rendered DOM text (or an HTTP-only client
	// that has no JS renderer): modern 1-3 MB React/Next.js pages routinely embed large inline
	// JSON/SVG state without being challenge shells, while hidden-DOM HTML fallback on a browser
	// must NOT bypass low-ratio inspection.
	provenStrongText := uncappedRunes >= strongRenderedTextPassRunes && hasTitle &&
		(input.VisibleTextIsRendered || input.ContenderKind == "http" || (input.ContenderKind == "" && len(input.ScreenshotBytes) == 0))
	if isHTML && input.BodyBytes >= minHTMLTextRatioBodyBytes && !provenStrongText {
		ratio := float64(uncappedRunes) / float64(input.BodyBytes)
		if ratio < minHTMLVisibleTextRatio {
			fallback := VerdictPass
			if uncappedRunes < minLowRatioFallbackPassRunes || ratio < minLowRatioFallbackPassRatio || !hasTitle {
				fallback = VerdictBlocked
			}
			return makeResult(Tier1Ambiguous, fallback, "low_text_ratio_ambiguous")
		}
	}

	if isHTML && !hasTitle && input.BodyBytes > 0 && input.BodyBytes < minHTMLNoTitleBodyBytes {
		fallback := VerdictPass
		if uncappedRunes < 250 {
			fallback = VerdictBlocked
		}
		return makeResult(Tier1Ambiguous, fallback, "missing_title_small_body_ambiguous")
	}

	if input.BodyBytes > 0 && input.BodyBytes < minHTMLPassBodyBytes {
		fallback := VerdictPass
		if isHTML && (uncappedRunes < 250 || !hasTitle) {
			fallback = VerdictBlocked
		}
		return makeResult(Tier1Ambiguous, fallback, "small_body_ambiguous")
	}

	if input.IsLiveUnknownDomain {
		if uncappedRunes < minLiveUnknownPassRunes || (input.BodyBytes > 0 && input.BodyBytes < minLiveUnknownPassBodyBytes) || (isHTML && !hasTitle) {
			fallback := VerdictPass
			lowRatio := isHTML && input.BodyBytes >= minHTMLTextRatioBodyBytes && float64(uncappedRunes)/float64(input.BodyBytes) < minHTMLVisibleTextRatio
			if isHTML && (uncappedRunes < minThinFallbackPassRunes || (!hasTitle && uncappedRunes < minLiveUnknownPassRunes) || lowRatio) {
				fallback = VerdictBlocked
			}
			return makeResult(Tier1Ambiguous, fallback, "live_unknown_borderline_ambiguous")
		}
	}

	if hasChallengePhraseSignals(lowerTitle, lowerText, uncappedRunes) {
		return makeResult(Tier1Ambiguous, VerdictPass, "http_200_challenge_phrase_ambiguous")
	}

	return makeResult(Tier1Pass, VerdictPass, "ok_content_threshold")
}

func matchHardWAFOrCaptcha(input Input, headers map[string]string, lowerTitle, lowerText, lowerFinalURL, lowerContentType string, uncappedRunes int) (string, bool) {
	combined := lowerTitle + "\n" + lowerText
	server := headers["server"]
	location := headers["location"]
	isNonOKStatus := input.HTTPStatus != 0 && input.HTTPStatus != 200
	isChallengeSized := isNonOKStatus || uncappedRunes < maxGenericCaptchaPassRunes

	// 1. Cloudflare Turnstile (specific marker takes precedence over generic Cloudflare challenge).
	if (containsAny(combined, "cf-turnstile", "challenges.cloudflare.com/turnstile") && isChallengeSized) ||
		strings.Contains(lowerFinalURL, "challenges.cloudflare.com/turnstile") {
		return "captcha_turnstile", true
	}

	// 2. Cloudflare challenge / block.
	if headers["cf-mitigated"] != "" ||
		containsAny(lowerFinalURL, "/cdn-cgi/challenge-platform", "__cf_chl_") ||
		containsAny(location, "/cdn-cgi/challenge-platform", "__cf_chl_") ||
		strings.Contains(lowerTitle, "attention required!") ||
		strings.Contains(lowerTitle, "attention required | cloudflare") ||
		(strings.Contains(lowerTitle, "just a moment") && (input.HTTPStatus == 403 || input.HTTPStatus == 503 || input.HTTPStatus == 429 ||
			strings.Contains(server, "cloudflare") ||
			containsAny(lowerText, "checking", "verify you are human", "cloudflare", "security of your connection", "ray id", "enable javascript and cookies"))) ||
		(strings.Contains(lowerText, "sorry, you have been blocked") && (containsAny(combined, "cloudflare", "ray id") || input.HTTPStatus == 403 || input.HTTPStatus == 503)) ||
		containsAny(lowerText, "checking if the site connection is secure", "verify you are human by completing the action below") ||
		(strings.Contains(server, "cloudflare") && (input.HTTPStatus == 403 || input.HTTPStatus == 503 || input.HTTPStatus == 429) &&
			containsAny(combined, "cloudflare ray id", "enable javascript and cookies to continue", "checking your browser")) {
		return cloudflareReason(input.HTTPStatus), true
	}

	// 3. DDoS-Guard.
	if (strings.Contains(combined, "ddos-guard") && (input.HTTPStatus == 403 || input.HTTPStatus == 503 || input.HTTPStatus == 429 ||
		containsAny(combined, "checking your browser", "ddos protection", "access denied"))) ||
		(strings.Contains(server, "ddos-guard") && (input.HTTPStatus == 403 || input.HTTPStatus == 503 || input.HTTPStatus == 429)) {
		if input.HTTPStatus == 503 {
			return "http_503_ddos_guard_challenge", true
		}
		return "waf_ddos_guard_challenge", true
	}

	// 4. DataDome.
	if containsAny(combined, "geo.captcha-delivery.com", "captcha-delivery.com") ||
		containsAny(lowerFinalURL, "geo.captcha-delivery.com", "captcha-delivery.com") ||
		containsAny(location, "geo.captcha-delivery.com", "captcha-delivery.com") {
		return "waf_datadome_interstitial", true
	}
	if ddVal, hasDD := headers["x-datadome"]; hasDD {
		isDataDomeLowDensity := input.BodyBytes >= minHTMLTextRatioBodyBytes &&
			float64(uncappedRunes)/float64(input.BodyBytes) < minHTMLVisibleTextRatio
		if input.HTTPStatus == 401 || input.HTTPStatus == 403 || input.HTTPStatus == 429 || input.HTTPStatus == 503 ||
			containsAny(ddVal, "block", "captcha", "interstitial") ||
			(isChallengeSized && containsAny(combined, "datadome", "captcha", "access denied", "blocked", "verify you are human")) ||
			uncappedRunes < 40 ||
			(uncappedRunes < minHTMLPassRunes && isDataDomeLowDensity) ||
			isBareDataDomeShell(lowerTitle, input.TargetURL, input.FinalURL, input.BodyBytes, uncappedRunes) {
			return "waf_datadome_interstitial", true
		}
	}
	if strings.Contains(combined, "datadome") &&
		(isNonOKStatus || containsAny(combined, "captcha", "blocked", "verify", "access denied", "interstitial", "human") || uncappedRunes < 250 ||
			isBareDataDomeShell(lowerTitle, input.TargetURL, input.FinalURL, input.BodyBytes, uncappedRunes)) {
		return "waf_datadome_interstitial", true
	}

	// 5. Akamai Bot Manager / EdgeSuite Access Denied.
	if strings.Contains(lowerFinalURL, "errors.edgesuite.net") ||
		((strings.Contains(combined, "access denied") || strings.Contains(lowerText, "you don't have permission to access")) &&
			(strings.Contains(lowerText, "reference #") || containsAny(combined, "edgesuite", "akamai") || strings.Contains(server, "akamai"))) {
		return "waf_akamai_block", true
	}

	// 6. PerimeterX / HUMAN Security.
	if headers["x-px-blocked"] != "" || headers["x-px-captcha"] != "" ||
		containsAny(combined, "px-captcha", "_pxcaptcha") ||
		containsAny(lowerFinalURL, "px-captcha", "_pxcaptcha") ||
		(containsAny(combined, "press & hold", "press and hold") &&
			(isNonOKStatus || containsAny(combined, "human", "bot", "confirm", "verify", "perimeterx", "blocked") || uncappedRunes < 300)) ||
		(strings.Contains(combined, "perimeterx") && containsAny(combined, "blocked", "captcha", "human", "access", "verify")) {
		return "waf_perimeterx_challenge", true
	}

	// 7. Imperva / Incapsula.
	// Note: x-iinfo is attached to ordinary Imperva-fronted origin responses (including
	// routine 503 maintenance pages), so require challenge-specific evidence rather than
	// treating 503 + x-iinfo alone as a WAF block.
	if containsAny(combined, "_incapsula_resource", "incapsula incident id", "powered by incapsula", "request unsuccessful. incapsula") ||
		strings.Contains(lowerFinalURL, "_incapsula_resource") ||
		(strings.Contains(combined, "imperva") && containsAny(combined, "incident id", "blocked", "access denied", "captcha")) ||
		(headers["x-iinfo"] != "" && (containsAny(combined, "incapsula", "request unsuccessful", "incident id") ||
			((input.HTTPStatus == 403 || input.HTTPStatus == 429) && isChallengeSized))) {
		return "waf_imperva_block", true
	}

	// 8. Kasada.
	if hasHeaderPrefix(headers, "x-kpsdk") &&
		(input.HTTPStatus == 401 || input.HTTPStatus == 403 || input.HTTPStatus == 429 || input.HTTPStatus == 503 ||
			uncappedRunes < minHTMLPassRunes || (input.BodyBytes > 0 && input.BodyBytes < minHTMLNoTitleBodyBytes) ||
			(isChallengeSized && containsAny(combined, "challenge", "verify", "blocked"))) {
		return "waf_kasada_challenge", true
	}
	if strings.Contains(combined, "149e9513-01fa-4fb0-aad4-566afd725d1b") ||
		strings.Contains(lowerFinalURL, "149e9513-01fa-4fb0-aad4-566afd725d1b") ||
		(strings.Contains(combined, "kpsdk") && containsAny(combined, "ips.js", "challenge", "blocked")) {
		return "waf_kasada_challenge", true
	}

	// 9. AWS WAF.
	// Require explicit AWS WAF challenge markers (ordinary API Gateway/Lambda 202 JSON
	// responses carry x-amzn-requestid without being WAF challenges).
	if headers["x-amzn-waf-action"] != "" ||
		containsAny(combined, "aws-waf-captcha", "awswafcaptcha", "captcha.awswaf.com", "token.awswaf.com", "awswaf") ||
		containsAny(lowerFinalURL, "awswaf", "captcha.awswaf.com", "token.awswaf.com") ||
		(input.HTTPStatus == 202 && isHTMLContentType(lowerContentType) && headers["x-amzn-errortype"] != "" && uncappedRunes < 120 && input.BodyBytes < minHTMLNoTitleBodyBytes) {
		return "waf_aws_challenge", true
	}

	// 9b. Amazon continue-shopping & robot-check interstitials.
	// Require corroborating Amazon origin/title/bot context on "click the button below to
	// continue shopping" so an unrelated shop's short cart page is not hard-blocked.
	hasAmazonBotMarker := containsAny(combined,
		"not a robot",
		"/errors/validatecaptcha",
		"opfcaptcha",
	) || containsAny(lowerFinalURL, "/errors/validatecaptcha", "opfcaptcha") ||
		containsAny(location, "/errors/validatecaptcha", "opfcaptcha")
	hasAmazonOriginContext := hasAmazonBotMarker ||
		strings.Contains(lowerTitle, "amazon") ||
		strings.Contains(lowerText, "amazon.com") ||
		strings.Contains(lowerFinalURL, "amazon.") ||
		strings.Contains(strings.ToLower(input.TargetURL), "amazon.")

	if containsAny(combined,
		"enter the characters you see below",
		"type the characters you see in this image",
		"sorry, we just need to make sure you're not a robot",
		"sorry, we just need to make sure you\u2019re not a robot",
		"/errors/validatecaptcha",
		"opfcaptcha",
	) || containsAny(lowerFinalURL, "/errors/validatecaptcha", "opfcaptcha") ||
		containsAny(location, "/errors/validatecaptcha", "opfcaptcha") ||
		(strings.Contains(combined, "click the button below to continue shopping") &&
			hasAmazonOriginContext &&
			(uncappedRunes < maxInterstitialPhraseRunes || hasAmazonBotMarker)) {
		return "bot_wall_amazon_interstitial", true
	}

	// 10. Generic CAPTCHA and explicit bot-wall interstitials.
	// Require interstitial/challenge sizing (or non-200 status / actual challenge vendor host)
	// so rich HTTP 200 articles discussing CAPTCHA technologies (e.g. /guides/hcaptcha)
	// are not falsely blocked.
	if containsAny(lowerFinalURL, "hcaptcha.com/") ||
		(isChallengeSized && (containsAny(combined, "h-captcha", "hcaptcha.com") ||
			(strings.Contains(combined, "hcaptcha") && (isNonOKStatus || containsAny(combined, "verify", "challenge", "human", "captcha", "robot", "continue"))))) {
		return "captcha_hcaptcha", true
	}
	if containsAny(lowerFinalURL, "google.com/recaptcha", "recaptcha.net/") ||
		(isChallengeSized && containsAny(combined, "g-recaptcha", "recaptcha/api")) {
		return "captcha_recaptcha", true
	}
	if containsAny(lowerFinalURL, "arkoselabs.com/", "funcaptcha.com/") ||
		(isChallengeSized && containsAny(combined, "arkoselabs", "funcaptcha")) {
		return "captcha_arkose", true
	}
	if isChallengeSized && strings.Contains(combined, "geetest") {
		return "captcha_geetest", true
	}
	if containsAny(lowerTitle,
		"verify you are human",
		"please verify you are a human",
		"confirm you are human",
		"are you a robot",
		"robot or human",
	) || (isChallengeSized && containsAny(lowerText,
		"verify you are human",
		"please verify you are a human",
		"confirm you are human",
		"are you a robot",
		"robot or human",
	)) {
		return "bot_wall_human_verification", true
	}
	isStructured := isStructuredContentType(lowerContentType)
	if isChallengeSized &&
		!isStructured &&
		strings.Contains(lowerText, "are you a person or a robot") &&
		hasCaptchaEndpointPath(lowerFinalURL) {
		return "bot_wall_human_verification", true
	}
	if strings.Contains(lowerTitle, "enable javascript and cookies to continue") ||
		(isChallengeSized && strings.Contains(lowerText, "enable javascript and cookies to continue")) {
		return "bot_wall_js_cookie_challenge", true
	}
	// Generic challenge/interstitial signatures require title match, non-200 status, or
	// corroborating challenge text so short ordinary editorial pages are never hard-blocked.
	if lowerTitle == "client challenge" ||
		(strings.Contains(combined, "client challenge") &&
			(isNonOKStatus ||
				(uncappedRunes < maxInterstitialPhraseRunes &&
					containsAny(combined, "a required part of this site", "browser extension", "javascript", "cookies", "security check", "verify")))) {
		return "bot_wall_interstitial", true
	}
	if strings.Contains(combined, "the requested content will be available after verification") ||
		(strings.Contains(combined, "verifying the device") &&
			(isNonOKStatus || lowerTitle == "verifying the device" || lowerTitle == "verifying the device..." ||
				(uncappedRunes < maxInterstitialPhraseRunes &&
					containsAny(combined, "verifying the device...", "please wait", "check your browser", "checking your browser", "security check")))) {
		return "bot_wall_interstitial", true
	}
	if strings.Contains(combined, "pardon our interruption") &&
		(isNonOKStatus || lowerTitle == "pardon our interruption" ||
			containsAny(combined, "something about your browser", "think you were a bot", "disabled cookies", "browser does not support javascript")) {
		return "bot_wall_interstitial", true
	}
	if containsAny(lowerTitle,
		"unusual traffic from your computer network",
		"detected unusual traffic",
	) || (isChallengeSized && containsAny(lowerText,
		"unusual traffic from your computer network",
		"detected unusual traffic",
	)) {
		return "bot_wall_interstitial", true
	}

	return "", false
}

// isBareDataDomeShell detects DataDome challenge/interstitial shells where the page
// title is empty or matches the normalized target/final host (exact host such as
// "etsy.com" or dot-stripped host such as "etsycom"), avoiding arbitrary dotted strings
// like "v2.1" release notes.
func isBareDataDomeShell(lowerTitle, targetURL, finalURL string, bodyBytes int64, uncappedRunes int) bool {
	isLowDensity := bodyBytes >= minHTMLTextRatioBodyBytes &&
		float64(uncappedRunes)/float64(bodyBytes) < minHTMLVisibleTextRatio
	isThinOrLowDensity := uncappedRunes < maxGenericCaptchaPassRunes || isLowDensity

	if lowerTitle == "" {
		return isThinOrLowDensity
	}
	if strings.ContainsAny(lowerTitle, " \t") {
		return false
	}

	// Compare strictly against normalized hostnames from TargetURL and FinalURL.
	for _, raw := range []string{targetURL, finalURL} {
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil {
			continue
		}
		host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
		if host == "" {
			continue
		}
		bareHost := strings.TrimPrefix(host, "www.")
		strippedHost := strings.ReplaceAll(bareHost, ".", "")
		strippedFull := strings.ReplaceAll(host, ".", "")

		// Punctuation-stripped brand/domain slugs (e.g. "etsycom") are characteristic
		// of DataDome interstitial shells rather than real page titles.
		if strings.Contains(bareHost, ".") && (lowerTitle == strippedHost || lowerTitle == strippedFull) {
			return true
		}

		if (lowerTitle == host || lowerTitle == bareHost) && isThinOrLowDensity {
			return true
		}
	}

	return false
}

func cloudflareReason(status int) string {
	switch status {
	case 403:
		return "http_403_cloudflare_challenge"
	case 503:
		return "http_503_cloudflare_challenge"
	default:
		return "waf_cloudflare_challenge"
	}
}

func hasExplicitWAFHeader(headers map[string]string) bool {
	return headers["cf-mitigated"] != "" ||
		headers["x-amzn-waf-action"] != "" ||
		headers["x-px-blocked"] != "" ||
		headers["x-px-captcha"] != ""
}

func hasBlockSignals(lowerTitle, lowerText string) bool {
	combined := lowerTitle + "\n" + lowerText
	return containsAny(combined,
		"forbidden",
		"access denied",
		"blocked",
		"not authorized",
		"permission denied",
		"captcha",
		"bot",
		"firewall",
		"waf",
		"security",
		"rate limit",
		"too many requests",
		"unusual traffic",
	)
}

func hasSoftWallSignals(lowerTitle, lowerText string) bool {
	combined := lowerTitle + "\n" + lowerText
	return containsAny(combined,
		"access denied",
		"request blocked",
		"temporarily blocked",
		"unusual activity",
		"suspicious activity",
		"rate limit exceeded",
		"too many requests",
		"security check",
		"browser check",
		"robot check",
		"automated queries",
		"javascript is required",
		"please enable javascript",
		"please enable cookies",
		"cookies are disabled",
		"sign in to continue",
		"log in to continue",
	)
}

func hasCaptchaEndpointPath(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return false
	}
	p := strings.TrimRight(strings.ToLower(u.Path), "/")
	return p == "/captcha" ||
		strings.HasSuffix(p, "/captcha") ||
		p == "/captcha.html" ||
		strings.HasSuffix(p, "/captcha.html") ||
		strings.Contains(p, "/px/captcha/") ||
		strings.HasSuffix(p, "/px/captcha") ||
		strings.Contains(p, "/px/captcha-v2/") ||
		strings.HasSuffix(p, "/px/captcha-v2")
}

func hasChallengePhraseSignals(lowerTitle, lowerText string, uncappedRunes int) bool {
	if uncappedRunes >= maxGenericCaptchaPassRunes {
		return false
	}
	if strings.Contains(lowerText, "are you a person or a robot") &&
		containsAny(lowerText,
			"some scripts and bots are remarkably lifelike",
			"try checking you have javascript and cookies turned on",
			"complete the security check",
		) {
		return true
	}
	if containsAny(lowerText,
		"por seguridad, completa este paso",
		"estamos haciendo una revisión de seguridad",
		"estamos haciendo una revision de seguridad",
	) && (strings.Contains(lowerTitle, "seguridad") ||
		containsAny(lowerText, "recaptcha", "captcha", "no soy un robot", "trace id", "trace-id")) {
		return true
	}
	if strings.Contains(lowerText, "para continuar, ingresa a tu cuenta") &&
		containsAny(lowerText, "trace-id:", "trace id:") {
		return true
	}
	if containsAny(lowerText,
		"confirm you're a real fan",
		"confirm you\u2019re a real fan",
	) && containsAny(lowerText, "click-happy bot", "100% authenticity") {
		return true
	}
	return false
}

func isShortUnavailableOrErrorPage(lowerTitle, lowerText string, bodyBytes int64, uncappedRunes int) bool {
	isErrorOrEmptyTitle := lowerTitle == "" ||
		lowerTitle == "error" ||
		lowerTitle == "page unavailable" ||
		lowerTitle == "unavailable" ||
		strings.HasPrefix(lowerTitle, "we're sorry") ||
		strings.HasPrefix(lowerTitle, "we\u2019re sorry") ||
		strings.HasPrefix(lowerTitle, "this page is currently unavailable")
	if bodyBytes > 0 && bodyBytes < 20_000 &&
		uncappedRunes < 350 &&
		isErrorOrEmptyTitle &&
		strings.Contains(lowerText, "this page is currently unavailable") &&
		containsAny(lowerText, "please try again", "we're sorry", "we\u2019re sorry") {
		return true
	}
	return false
}

func classifyErrorKind(kind string) string {
	norm := normalizeToken(kind)
	if norm == "" {
		return "transport_error"
	}
	switch norm {
	case "timeout", "deadline_exceeded", "context_deadline_exceeded", "read_timeout", "connect_timeout", "navigation_timeout":
		return "transport_timeout"
	case "dns", "dns_error", "nxdomain", "lookup_error":
		return "transport_dns_error"
	case "tls", "ssl", "tls_error", "certificate_error":
		return "transport_tls_error"
	case "connection_refused", "connection_reset", "eof", "network", "network_error":
		return "transport_connection_error"
	case "proxy", "proxy_error", "proxy_auth", "proxy_connect_error":
		return "proxy_error"
	}
	if strings.HasPrefix(norm, "transport_") ||
		strings.HasPrefix(norm, "adapter_") ||
		strings.HasPrefix(norm, "browser_") ||
		strings.HasPrefix(norm, "proxy_") {
		return norm
	}
	return "transport_" + norm
}

func classify5xxReason(status int) string {
	switch status {
	case 500:
		return "http_500_internal_server_error"
	case 502:
		return "http_502_bad_gateway"
	case 503:
		return "http_503_service_unavailable"
	case 504:
		return "http_504_gateway_timeout"
	default:
		return fmt.Sprintf("http_%d_server_error", status)
	}
}

func normalizeMediaType(ct string) string {
	trimmed := strings.ToLower(strings.TrimSpace(ct))
	if idx := strings.IndexByte(trimmed, ';'); idx != -1 {
		trimmed = strings.TrimSpace(trimmed[:idx])
	}
	return trimmed
}

func isHTMLContentType(mediaType string) bool {
	return mediaType == "" || mediaType == "text/html" || mediaType == "application/xhtml+xml"
}

func isStructuredContentType(mediaType string) bool {
	return mediaType == "application/json" ||
		strings.HasSuffix(mediaType, "+json") ||
		mediaType == "application/xml" ||
		mediaType == "text/xml" ||
		strings.HasSuffix(mediaType, "+xml")
}

func isAllowedDocumentContentType(mediaType string) bool {
	if isHTMLContentType(mediaType) || isStructuredContentType(mediaType) {
		return true
	}
	return mediaType == "text/plain" || mediaType == "text/csv" || mediaType == "text/markdown"
}

func normalizeHeaders(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	keys := make([]string, 0, len(in))
	for k := range in {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	grouped := make(map[string][]string, len(in))
	for _, k := range keys {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "" {
			continue
		}
		v := strings.ToLower(strings.TrimSpace(in[k]))
		if v == "" {
			continue
		}
		if !slices.Contains(grouped[lk], v) {
			grouped[lk] = append(grouped[lk], v)
		}
	}
	out := make(map[string]string, len(grouped))
	for lk, vals := range grouped {
		slices.Sort(vals)
		out[lk] = strings.Join(vals, ", ")
	}
	return out
}

func hasHeaderPrefix(headers map[string]string, prefix string) bool {
	for k, v := range headers {
		if strings.HasPrefix(k, prefix) && v != "" {
			return true
		}
	}
	return false
}

func containsAny(s string, needles ...string) bool {
	for _, needle := range needles {
		if strings.Contains(s, needle) {
			return true
		}
	}
	return false
}

func normalizeToken(raw string) string {
	raw = strings.ToLower(strings.TrimSpace(raw))
	var b strings.Builder
	b.Grow(len(raw))
	lastUnderscore := false
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') {
			b.WriteByte(ch)
			lastUnderscore = false
		} else if !lastUnderscore && b.Len() > 0 {
			b.WriteByte('_')
			lastUnderscore = true
		}
	}
	return strings.Trim(b.String(), "_")
}
