package verdict

import (
	"strings"
	"testing"
)

func TestClassifyTier1Fixtures(t *testing.T) {
	richHTMLText := strings.Repeat("Latest technology news, engineering benchmarks, and open-source scraper measurements. ", 5)

	tests := []struct {
		name         string
		input        Input
		wantOutcome  Tier1Outcome
		wantFallback Verdict
		wantReason   string
	}{
		{
			name: "clear HTML pass",
			input: Input{
				TargetURL:         "https://example.com/articles",
				FinalURL:          "https://example.com/articles",
				HTTPStatus:        200,
				Title:             "Example Tech News",
				ContentType:       "text/html; charset=utf-8",
				BodyBytes:         48210,
				VisibleTextSample: richHTMLText,
				HeadersSubset:     map[string]string{"server": "nginx"},
			},
			wantOutcome:  Tier1Pass,
			wantFallback: VerdictPass,
			wantReason:   "ok_content_threshold",
		},
		{
			name: "JSON API pass without title",
			input: Input{
				TargetURL:         "https://api.example.com/v1/items",
				FinalURL:          "https://api.example.com/v1/items",
				HTTPStatus:        200,
				ContentType:       "application/json; charset=utf-8",
				BodyBytes:         1420,
				VisibleTextSample: `{"items":[{"id":1,"name":"Widget","price":19.99}]}`,
			},
			wantOutcome:  Tier1Pass,
			wantFallback: VerdictPass,
			wantReason:   "ok_structured_content",
		},
		{
			name: "XML feed pass",
			input: Input{
				TargetURL:         "https://example.com/feed.xml",
				FinalURL:          "https://example.com/feed.xml",
				HTTPStatus:        200,
				ContentType:       "application/rss+xml",
				BodyBytes:         2048,
				VisibleTextSample: `<rss><channel><title>Updates</title><item><title>Release 1.0</title></item></channel></rss>`,
			},
			wantOutcome:  Tier1Pass,
			wantFallback: VerdictPass,
			wantReason:   "ok_structured_content",
		},
		{
			name: "Cloudflare 403 challenge",
			input: Input{
				TargetURL:         "https://protected.example.com/",
				FinalURL:          "https://protected.example.com/",
				HTTPStatus:        403,
				Title:             "Just a moment...",
				ContentType:       "text/html; charset=UTF-8",
				BodyBytes:         8420,
				VisibleTextSample: "Checking if the site connection is secure. Enable JavaScript and cookies to continue.",
				HeadersSubset:     map[string]string{"cf-mitigated": "challenge", "server": "cloudflare"},
			},
			wantOutcome:  Tier1Blocked,
			wantFallback: VerdictBlocked,
			wantReason:   "http_403_cloudflare_challenge",
		},
		{
			name: "Cloudflare 503 challenge is blocked not error",
			input: Input{
				TargetURL:         "https://protected.example.com/",
				FinalURL:          "https://protected.example.com/",
				HTTPStatus:        503,
				Title:             "Just a moment...",
				ContentType:       "text/html",
				BodyBytes:         6120,
				VisibleTextSample: "Checking your browser before accessing protected.example.com. Cloudflare Ray ID: 8a1b2c3d",
				HeadersSubset:     map[string]string{"server": "cloudflare"},
			},
			wantOutcome:  Tier1Blocked,
			wantFallback: VerdictBlocked,
			wantReason:   "http_503_cloudflare_challenge",
		},
		{
			name: "Cloudflare Turnstile widget",
			input: Input{
				TargetURL:         "https://turnstile.example.com/",
				FinalURL:          "https://turnstile.example.com/",
				HTTPStatus:        403,
				Title:             "Just a moment...",
				ContentType:       "text/html",
				BodyBytes:         9100,
				VisibleTextSample: "Verify you are human cf-turnstile widget loading",
				HeadersSubset:     map[string]string{"cf-mitigated": "challenge"},
			},
			wantOutcome:  Tier1Blocked,
			wantFallback: VerdictBlocked,
			wantReason:   "captcha_turnstile",
		},
		{
			name: "DataDome interstitial via captcha-delivery",
			input: Input{
				TargetURL:         "https://shop.example.com/item/1",
				FinalURL:          "https://geo.captcha-delivery.com/captcha/?initialCid=abc",
				HTTPStatus:        403,
				Title:             "shop.example.com",
				ContentType:       "text/html",
				BodyBytes:         3200,
				VisibleTextSample: "DataDome verification required to continue browsing.",
				HeadersSubset:     map[string]string{"x-datadome": "protected"},
			},
			wantOutcome:  Tier1Blocked,
			wantFallback: VerdictBlocked,
			wantReason:   "waf_datadome_interstitial",
		},
		{
			name: "DataDome header on healthy 200 rich page does not false positive",
			input: Input{
				TargetURL:         "https://shop.example.com/catalog",
				FinalURL:          "https://shop.example.com/catalog",
				HTTPStatus:        200,
				Title:             "Shop Catalog - All Products",
				ContentType:       "text/html",
				BodyBytes:         64000,
				VisibleTextSample: richHTMLText,
				HeadersSubset:     map[string]string{"x-datadome": "protected"},
			},
			wantOutcome:  Tier1Pass,
			wantFallback: VerdictPass,
			wantReason:   "ok_content_threshold",
		},
		{
			name: "Akamai Access Denied",
			input: Input{
				TargetURL:         "https://retail.example.com/",
				FinalURL:          "https://retail.example.com/",
				HTTPStatus:        403,
				Title:             "Access Denied",
				ContentType:       "text/html",
				BodyBytes:         412,
				VisibleTextSample: "You don't have permission to access \"http://retail.example.com/\" on this server. Reference #18.4f2a1002.1700000000.abcdef errors.edgesuite.net",
				HeadersSubset:     map[string]string{"server": "AkamaiGHost"},
			},
			wantOutcome:  Tier1Blocked,
			wantFallback: VerdictBlocked,
			wantReason:   "waf_akamai_block",
		},
		{
			name: "PerimeterX Press and Hold challenge",
			input: Input{
				TargetURL:         "https://market.example.com/listing",
				FinalURL:          "https://market.example.com/listing",
				HTTPStatus:        403,
				Title:             "Access to this page has been denied",
				ContentType:       "text/html",
				BodyBytes:         7800,
				VisibleTextSample: "Before we continue... Press & Hold to confirm you are a human (and not a bot). px-captcha",
			},
			wantOutcome:  Tier1Blocked,
			wantFallback: VerdictBlocked,
			wantReason:   "waf_perimeterx_challenge",
		},
		{
			name: "Imperva Incapsula block",
			input: Input{
				TargetURL:         "https://travel.example.com/flights",
				FinalURL:          "https://travel.example.com/flights",
				HTTPStatus:        200,
				Title:             "Incapsula incident",
				ContentType:       "text/html",
				BodyBytes:         1180,
				VisibleTextSample: "Request unsuccessful. Incapsula incident ID: 1234567890-987654321 _Incapsula_Resource",
			},
			wantOutcome:  Tier1Blocked,
			wantFallback: VerdictBlocked,
			wantReason:   "waf_imperva_block",
		},
		{
			name: "Kasada 429 challenge",
			input: Input{
				TargetURL:         "https://tickets.example.com/events",
				FinalURL:          "https://tickets.example.com/events",
				HTTPStatus:        429,
				ContentType:       "text/html",
				BodyBytes:         0,
				VisibleTextSample: "",
				HeadersSubset:     map[string]string{"x-kpsdk-ct": "06wK1234567890", "x-kpsdk-v": "j-0.0.0"},
			},
			wantOutcome:  Tier1Blocked,
			wantFallback: VerdictBlocked,
			wantReason:   "waf_kasada_challenge",
		},
		{
			name: "AWS WAF captcha challenge",
			input: Input{
				TargetURL:         "https://portal.example.com/",
				FinalURL:          "https://portal.example.com/",
				HTTPStatus:        405,
				Title:             "Human Verification",
				ContentType:       "text/html",
				BodyBytes:         4500,
				VisibleTextSample: "aws-waf-captcha puzzle required before continuing",
				HeadersSubset:     map[string]string{"x-amzn-waf-action": "captcha"},
			},
			wantOutcome:  Tier1Blocked,
			wantFallback: VerdictBlocked,
			wantReason:   "waf_aws_challenge",
		},
		{
			name: "generic HTTP 429 rate limit",
			input: Input{
				TargetURL:         "https://api.example.com/search",
				FinalURL:          "https://api.example.com/search",
				HTTPStatus:        429,
				Title:             "429 Too Many Requests",
				ContentType:       "text/plain",
				BodyBytes:         48,
				VisibleTextSample: "Too Many Requests - please retry later",
				HeadersSubset:     map[string]string{"retry-after": "60"},
			},
			wantOutcome:  Tier1Blocked,
			wantFallback: VerdictBlocked,
			wantReason:   "http_429_rate_limited",
		},
		{
			name: "generic HTTP 403 forbidden with block signals",
			input: Input{
				TargetURL:         "https://secure.example.com/",
				FinalURL:          "https://secure.example.com/",
				HTTPStatus:        403,
				Title:             "403 Forbidden",
				ContentType:       "text/html",
				BodyBytes:         520,
				VisibleTextSample: "403 Forbidden - Access denied by web application firewall.",
			},
			wantOutcome:  Tier1Blocked,
			wantFallback: VerdictBlocked,
			wantReason:   "http_403_forbidden",
		},
		{
			name: "DDoS-Guard 503 challenge is blocked not error",
			input: Input{
				TargetURL:         "https://guarded.example.com/",
				FinalURL:          "https://guarded.example.com/",
				HTTPStatus:        503,
				Title:             "DDoS-Guard",
				ContentType:       "text/html",
				BodyBytes:         2200,
				VisibleTextSample: "Checking your browser before accessing guarded.example.com. DDoS-Guard protection.",
				HeadersSubset:     map[string]string{"Server": "ddos-guard"},
			},
			wantOutcome:  Tier1Blocked,
			wantFallback: VerdictBlocked,
			wantReason:   "http_503_ddos_guard_challenge",
		},
		{
			name: "generic hCaptcha bot wall",
			input: Input{
				TargetURL:         "https://form.example.com/",
				FinalURL:          "https://form.example.com/",
				HTTPStatus:        200,
				Title:             "Verification",
				ContentType:       "text/html",
				BodyBytes:         4100,
				VisibleTextSample: "Please solve the hCaptcha challenge to continue.",
			},
			wantOutcome:  Tier1Blocked,
			wantFallback: VerdictBlocked,
			wantReason:   "captcha_hcaptcha",
		},
		{
			name: "generic reCAPTCHA bot wall",
			input: Input{
				TargetURL:         "https://search.example.com/",
				FinalURL:          "https://search.example.com/",
				HTTPStatus:        200,
				Title:             "Security Check",
				ContentType:       "text/html",
				BodyBytes:         3900,
				VisibleTextSample: "Complete the g-recaptcha check before viewing results.",
			},
			wantOutcome:  Tier1Blocked,
			wantFallback: VerdictBlocked,
			wantReason:   "captcha_recaptcha",
		},
		{
			name: "generic human verification interstitial",
			input: Input{
				TargetURL:         "https://store.example.com/",
				FinalURL:          "https://store.example.com/",
				HTTPStatus:        200,
				Title:             "Robot or human?",
				ContentType:       "text/html",
				BodyBytes:         3200,
				VisibleTextSample: "Verify you are human to access store.example.com.",
			},
			wantOutcome:  Tier1Blocked,
			wantFallback: VerdictBlocked,
			wantReason:   "bot_wall_human_verification",
		},
		{
			name: "generic JS and cookies challenge",
			input: Input{
				TargetURL:         "https://portal2.example.com/",
				FinalURL:          "https://portal2.example.com/",
				HTTPStatus:        403,
				Title:             "Please wait",
				ContentType:       "text/html",
				BodyBytes:         1900,
				VisibleTextSample: "Enable JavaScript and cookies to continue.",
			},
			wantOutcome:  Tier1Blocked,
			wantFallback: VerdictBlocked,
			wantReason:   "bot_wall_js_cookie_challenge",
		},
		{
			name: "transport timeout error",
			input: Input{
				TargetURL:    "https://slow.example.com/",
				HTTPStatus:   0,
				ErrorKind:    "timeout",
				ErrorMessage: "context deadline exceeded after 30000ms",
			},
			wantOutcome:  Tier1Error,
			wantFallback: VerdictError,
			wantReason:   "transport_timeout",
		},
		{
			name: "HTTP 404 not found is error",
			input: Input{
				TargetURL:         "https://example.com/missing-page",
				FinalURL:          "https://example.com/missing-page",
				HTTPStatus:        404,
				Title:             "404 Not Found",
				ContentType:       "text/html",
				BodyBytes:         1200,
				VisibleTextSample: "The requested page could not be found.",
			},
			wantOutcome:  Tier1Error,
			wantFallback: VerdictError,
			wantReason:   "http_404_not_found",
		},
		{
			name: "HTTP 503 origin outage without WAF markers is error",
			input: Input{
				TargetURL:         "https://down.example.com/",
				FinalURL:          "https://down.example.com/",
				HTTPStatus:        503,
				Title:             "503 Service Temporarily Unavailable",
				ContentType:       "text/html",
				BodyBytes:         612,
				VisibleTextSample: "Service temporarily unavailable due to scheduled maintenance.",
				HeadersSubset:     map[string]string{"server": "nginx"},
			},
			wantOutcome:  Tier1Error,
			wantFallback: VerdictError,
			wantReason:   "http_503_service_unavailable",
		},
		{
			name: "ambiguous thin content HTTP 200",
			input: Input{
				TargetURL:         "https://spa.example.com/",
				FinalURL:          "https://spa.example.com/",
				HTTPStatus:        200,
				Title:             "App",
				ContentType:       "text/html",
				BodyBytes:         980,
				VisibleTextSample: "Loading application...",
			},
			wantOutcome:  Tier1Ambiguous,
			wantFallback: VerdictBlocked,
			wantReason:   "thin_content_ambiguous",
		},
		{
			name: "ambiguous HTTP 200 soft-wall keywords",
			input: Input{
				TargetURL:         "https://news.example.com/story",
				FinalURL:          "https://news.example.com/story",
				HTTPStatus:        200,
				Title:             "Security Check",
				ContentType:       "text/html",
				BodyBytes:         4500,
				VisibleTextSample: "We detected unusual activity from your network. Please enable cookies and refresh to continue reading.",
			},
			wantOutcome:  Tier1Ambiguous,
			wantFallback: VerdictBlocked,
			wantReason:   "http_200_soft_block_ambiguous",
		},
		{
			name: "live unknown domain with borderline text marked ambiguous for Tier 2 double-check",
			input: Input{
				TargetURL:           "https://unknown-site.example.org/",
				FinalURL:            "https://unknown-site.example.org/",
				HTTPStatus:          200,
				Title:               "Unknown Site",
				ContentType:         "text/html",
				BodyBytes:           2400,
				VisibleTextSample:   strings.Repeat("Short homepage blurb with minimal content. ", 5), // ~215 chars (< 350)
				IsLiveUnknownDomain: true,
			},
			wantOutcome:  Tier1Ambiguous,
			wantFallback: VerdictPass,
			wantReason:   "live_unknown_borderline_ambiguous",
		},
		{
			name: "live unknown domain with rich content passes directly",
			input: Input{
				TargetURL:           "https://rich-unknown.example.org/",
				FinalURL:            "https://rich-unknown.example.org/",
				HTTPStatus:          200,
				Title:               "Rich Unknown Site",
				ContentType:         "text/html",
				BodyBytes:           42000,
				VisibleTextSample:   richHTMLText, // > 350 chars
				IsLiveUnknownDomain: true,
			},
			wantOutcome:  Tier1Pass,
			wantFallback: VerdictPass,
			wantReason:   "ok_content_threshold",
		},
		{
			name: "503 maintenance carrying x-iinfo is origin error not Imperva WAF block",
			input: Input{
				TargetURL:         "https://shop.example.com/",
				FinalURL:          "https://shop.example.com/",
				HTTPStatus:        503,
				Title:             "Scheduled Maintenance",
				ContentType:       "text/html",
				BodyBytes:         1400,
				VisibleTextSample: "Our site is down for scheduled maintenance. Please check back in 15 minutes.",
				HeadersSubset:     map[string]string{"x-iinfo": "10-123456-0 0NNN RT(1700000000 0) q(0 0 0 0)"},
			},
			wantOutcome:  Tier1Error,
			wantFallback: VerdictError,
			wantReason:   "http_503_service_unavailable",
		},
		{
			name: "202 JSON response with ordinary x-amzn-requestid is not AWS WAF block",
			input: Input{
				TargetURL:         "https://api.example.com/jobs",
				FinalURL:          "https://api.example.com/jobs",
				HTTPStatus:        202,
				ContentType:       "application/json",
				BodyBytes:         28,
				VisibleTextSample: `{"status":"accepted","id":1}`,
				HeadersSubset:     map[string]string{"x-amzn-requestid": "12345678-1234-1234-1234-1234567890ab"},
			},
			wantOutcome:  Tier1Pass,
			wantFallback: VerdictPass,
			wantReason:   "ok_structured_content",
		},
		{
			name: "rich HTTP 200 article titled hCaptcha integration guide passes without false block",
			input: Input{
				TargetURL:         "https://docs.example.com/guides/hcaptcha",
				FinalURL:          "https://docs.example.com/guides/hcaptcha",
				HTTPStatus:        200,
				Title:             "hCaptcha integration guide",
				ContentType:       "text/html",
				BodyBytes:         32000,
				VisibleTextSample: strings.Repeat("This engineering tutorial explains how hCaptcha works alongside frontend form validation and server verification endpoints. ", 6),
			},
			wantOutcome:  Tier1Pass,
			wantFallback: VerdictPass,
			wantReason:   "ok_content_threshold",
		},
		{
			name: "valid small 200 application/json empty object passes cleanly",
			input: Input{
				TargetURL:         "https://api.example.com/v1/empty",
				FinalURL:          "https://api.example.com/v1/empty",
				HTTPStatus:        200,
				ContentType:       "application/json",
				BodyBytes:         2,
				VisibleTextSample: "{}",
			},
			wantOutcome:  Tier1Pass,
			wantFallback: VerdictPass,
			wantReason:   "ok_structured_content",
		},
		{
			name: "200 application/json with zero visible text does not pass outright",
			input: Input{
				TargetURL:         "https://api.example.com/v1/blank",
				FinalURL:          "https://api.example.com/v1/blank",
				HTTPStatus:        200,
				ContentType:       "application/json",
				BodyBytes:         32,
				VisibleTextSample: "",
			},
			wantOutcome:  Tier1Ambiguous,
			wantFallback: VerdictBlocked,
			wantReason:   "empty_structured_text_ambiguous",
		},
		{
			name: "valid small 200 application/json empty object passes on unknown live domain too",
			input: Input{
				TargetURL:           "https://api.unknown.example.com/v1/empty",
				FinalURL:            "https://api.unknown.example.com/v1/empty",
				HTTPStatus:          200,
				ContentType:         "application/json",
				BodyBytes:           2,
				VisibleTextSample:   "{}",
				IsLiveUnknownDomain: true,
			},
			wantOutcome:  Tier1Pass,
			wantFallback: VerdictPass,
			wantReason:   "ok_structured_content",
		},
		{
			name: "explicit verification title blocks even with 500+ runes of boilerplate text",
			input: Input{
				TargetURL:         "https://shop.example.com/",
				FinalURL:          "https://shop.example.com/",
				HTTPStatus:        200,
				Title:             "Please verify you are a human",
				ContentType:       "text/html",
				BodyBytes:         24000,
				VisibleTextSample: strings.Repeat("Footer privacy terms accessibility policy information for visitors. ", 10),
			},
			wantOutcome:  Tier1Blocked,
			wantFallback: VerdictBlocked,
			wantReason:   "bot_wall_human_verification",
		},
		{
			name: "low visible-text-to-body ratio on 100KB HTML shell with 400 runes is marked ambiguous",
			input: Input{
				TargetURL:         "https://shell.example.com/",
				FinalURL:          "https://shell.example.com/",
				HTTPStatus:        200,
				Title:             "Shop",
				ContentType:       "text/html",
				BodyBytes:         100000,
				VisibleTextSample: strings.Repeat("a", 400), // 400 / 100000 = 0.004 < 0.005
			},
			wantOutcome:  Tier1Ambiguous,
			wantFallback: VerdictPass,
			wantReason:   "low_text_ratio_ambiguous",
		},
		{
			name: "unknown status zero with empty body is error",
			input: Input{
				HTTPStatus: 0,
				BodyBytes:  0,
			},
			wantOutcome:  Tier1Error,
			wantFallback: VerdictError,
			wantReason:   "no_http_status",
		},
		{
			name: "unknown status zero with WAF challenge HTML is blocked",
			input: Input{
				HTTPStatus:        0,
				Title:             "Just a moment...",
				ContentType:       "text/html",
				BodyBytes:         4096,
				VisibleTextSample: "Checking if the site connection is secure. Enable JavaScript and cookies to continue. Cloudflare Ray ID: abc123",
			},
			wantOutcome:  Tier1Blocked,
			wantFallback: VerdictBlocked,
			wantReason:   "waf_cloudflare_challenge",
		},
		{
			name: "unknown status zero with valid HTML content is ambiguous fallback pass",
			input: Input{
				HTTPStatus:        0,
				Title:             "Example Domain",
				ContentType:       "text/html; charset=utf-8",
				BodyBytes:         2375,
				VisibleTextSample: "This domain is for use in documentation examples without needing permission.",
			},
			wantOutcome:  Tier1Ambiguous,
			wantFallback: VerdictPass,
			wantReason:   "unknown_status_html_content",
		},
		{
			name: "unknown status zero with non-HTML image/png stays no_http_status error",
			input: Input{
				HTTPStatus:        0,
				Title:             "PNG",
				ContentType:       "image/png",
				BodyBytes:         4096,
				VisibleTextSample: "binary image payload decoded text sample",
			},
			wantOutcome:  Tier1Error,
			wantFallback: VerdictError,
			wantReason:   "no_http_status",
		},
		{
			name: "unknown status zero with valid thin 460-byte HTML routes to Tier 2 ambiguous",
			input: Input{
				HTTPStatus:        0,
				Title:             "Tiny Page",
				ContentType:       "text/html; charset=utf-8",
				BodyBytes:         460,
				VisibleTextSample: "Welcome to our minimal status page with a clean summary of today's live metrics and release notes.",
			},
			wantOutcome:  Tier1Ambiguous,
			wantFallback: VerdictPass,
			wantReason:   "unknown_status_thin_html_ambiguous",
		},
		{
			name: "unknown status zero preserves challenge-size safeguard on rich hCaptcha guide article",
			input: Input{
				TargetURL:         "https://docs.example.com/guides/hcaptcha",
				FinalURL:          "https://docs.example.com/guides/hcaptcha",
				HTTPStatus:        0,
				Title:             "Integrating hCaptcha into Your Web Application",
				ContentType:       "text/html; charset=utf-8",
				BodyBytes:         24000,
				VisibleTextSample: "This comprehensive engineering guide explains how to integrate hCaptcha widget endpoints and verify tokens server-side with hcaptcha.com API keys. " + strings.Repeat("Detailed technical documentation covering frontend callbacks, accessibility considerations, backend verification retries, and latency budgets. ", 8),
			},
			wantOutcome:  Tier1Ambiguous,
			wantFallback: VerdictPass,
			wantReason:   "unknown_status_html_content",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ClassifyTier1(tc.input)
			if got.Outcome != tc.wantOutcome {
				t.Errorf("Outcome = %q, want %q (reason=%q)", got.Outcome, tc.wantOutcome, got.Reason)
			}
			if got.FallbackVerdict != tc.wantFallback {
				t.Errorf("FallbackVerdict = %q, want %q", got.FallbackVerdict, tc.wantFallback)
			}
			if got.Reason != tc.wantReason {
				t.Errorf("Reason = %q, want %q", got.Reason, tc.wantReason)
			}
		})
	}
}

func TestNormalizeHeadersDeterministicAcrossCaseDuplicates(t *testing.T) {
	input := Input{
		TargetURL:         "https://protected.example.com/",
		FinalURL:          "https://protected.example.com/",
		HTTPStatus:        200,
		Title:             "Page",
		ContentType:       "text/html",
		BodyBytes:         20000,
		VisibleTextSample: strings.Repeat("Regular visible article paragraph content. ", 15),
		HeadersSubset: map[string]string{
			"CF-Mitigated": "challenge",
			"cf-mitigated": "",
			"Server":       "cloudflare",
			"server":       "nginx",
		},
	}

	// Run repeatedly to confirm Go map randomization never changes the normalized header or verdict.
	first := ClassifyTier1(input)
	firstNorm := normalizeHeaders(input.HeadersSubset)
	if first.Outcome != Tier1Blocked || first.Reason != "waf_cloudflare_challenge" {
		t.Fatalf("unexpected verdict with case-variant cf-mitigated: %+v", first)
	}
	if firstNorm["server"] != "cloudflare, nginx" {
		t.Fatalf("normalized duplicate server = %q, want %q", firstNorm["server"], "cloudflare, nginx")
	}
	for range 50 {
		got := ClassifyTier1(input)
		if got.Outcome != first.Outcome || got.Reason != first.Reason {
			t.Fatalf("non-deterministic verdict across runs: got %+v, want %+v", got, first)
		}
		norm := normalizeHeaders(input.HeadersSubset)
		if norm["server"] != firstNorm["server"] || norm["cf-mitigated"] != firstNorm["cf-mitigated"] {
			t.Fatalf("non-deterministic header normalization: got %+v, want %+v", norm, firstNorm)
		}
	}
}
