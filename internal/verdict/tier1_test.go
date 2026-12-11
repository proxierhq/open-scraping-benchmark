package verdict

import (
	"strings"
	"testing"
	"unicode/utf8"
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
		{
			name: "DataDome passive header on rich HTTP 200 page mentioning blocked or captcha passes Tier 1",
			input: Input{
				TargetURL:         "https://shop.example.com/c/jewelry",
				FinalURL:          "https://shop.example.com/c/jewelry",
				HTTPStatus:        200,
				Title:             "Jewelry & Handcrafted Rings - Shop",
				ContentType:       "text/html; charset=utf-8",
				BodyBytes:         48000,
				VisibleTextSample: "Browse color-blocked scarves, verify ring sizing in our guide, and learn how captcha settings protect seller messages. " + strings.Repeat("Handcrafted sterling silver rings, gold necklaces, gemstone earrings, and customer reviews with shipping details. ", 8),
				HeadersSubset:     map[string]string{"x-datadome": "protected"},
			},
			wantOutcome:  Tier1Pass,
			wantFallback: VerdictPass,
			wantReason:   "ok_content_threshold",
		},
		{
			name: "Kasada passive header on rich HTTP 200 page mentioning challenge verify or blocked passes Tier 1",
			input: Input{
				TargetURL:         "https://homes.example.com/buy/sydney",
				FinalURL:          "https://homes.example.com/buy/sydney",
				HTTPStatus:        200,
				Title:             "Homes for Sale in Sydney",
				ContentType:       "text/html; charset=utf-8",
				BodyBytes:         52000,
				VisibleTextSample: "Compare neighborhood listings, verify inspection times, check sun-blocked courtyards, and take our renovation challenge checklist. " + strings.Repeat("Three-bedroom apartment with balcony, parking space, proximity to transit, floor plans, and auction dates. ", 8),
				HeadersSubset:     map[string]string{"x-kpsdk-ct": "06wK1234567890", "x-kpsdk-v": "j-0.0.0"},
			},
			wantOutcome:  Tier1Pass,
			wantFallback: VerdictPass,
			wantReason:   "ok_content_threshold",
		},
		{
			name: "DataDome explicit challenge header value still blocks rich HTTP 200 page",
			input: Input{
				TargetURL:         "https://shop.example.com/c/jewelry",
				FinalURL:          "https://shop.example.com/c/jewelry",
				HTTPStatus:        200,
				Title:             "Jewelry - Shop",
				ContentType:       "text/html; charset=utf-8",
				BodyBytes:         48000,
				VisibleTextSample: strings.Repeat("Handcrafted sterling silver rings, gold necklaces, gemstone earrings, and customer reviews with shipping details. ", 8),
				HeadersSubset:     map[string]string{"x-datadome": "captcha"},
			},
			wantOutcome:  Tier1Blocked,
			wantFallback: VerdictBlocked,
			wantReason:   "waf_datadome_interstitial",
		},
		{
			name: "DataDome challenge-sized HTTP 200 interstitial with passive header still blocks",
			input: Input{
				TargetURL:         "https://shop.example.com/c/jewelry",
				FinalURL:          "https://shop.example.com/c/jewelry",
				HTTPStatus:        200,
				Title:             "shop.example.com",
				ContentType:       "text/html; charset=utf-8",
				BodyBytes:         4200,
				VisibleTextSample: "Your request was blocked while we verify you are human. Please complete the security captcha below to continue browsing the catalog and restore normal session access immediately. If you are using a VPN or automated tool, disable it and reload this page to finish the check.",
				HeadersSubset:     map[string]string{"x-datadome": "protected"},
			},
			wantOutcome:  Tier1Blocked,
			wantFallback: VerdictBlocked,
			wantReason:   "waf_datadome_interstitial",
		},
		{
			name: "Kasada challenge-sized HTTP 200 interstitial with passive header still blocks",
			input: Input{
				TargetURL:         "https://homes.example.com/buy/sydney",
				FinalURL:          "https://homes.example.com/buy/sydney",
				HTTPStatus:        200,
				Title:             "Security Verification",
				ContentType:       "text/html; charset=utf-8",
				BodyBytes:         4200,
				VisibleTextSample: "Please wait while we verify your browser session and complete the automated challenge before continuing to the requested property listings page. Your request is temporarily held while JavaScript telemetry finishes checking this connection and issuing a valid browser token.",
				HeadersSubset:     map[string]string{"x-kpsdk-ct": "06wK1234567890"},
			},
			wantOutcome:  Tier1Blocked,
			wantFallback: VerdictBlocked,
			wantReason:   "waf_kasada_challenge",
		},
		{
			name: "DataDome non-200 rich body with passive header still blocks",
			input: Input{
				TargetURL:         "https://shop.example.com/c/jewelry",
				FinalURL:          "https://shop.example.com/c/jewelry",
				HTTPStatus:        403,
				Title:             "Jewelry - Shop",
				ContentType:       "text/html; charset=utf-8",
				BodyBytes:         48000,
				VisibleTextSample: strings.Repeat("Handcrafted sterling silver rings, gold necklaces, gemstone earrings, and customer reviews with shipping details. ", 8),
				HeadersSubset:     map[string]string{"x-datadome": "protected"},
			},
			wantOutcome:  Tier1Blocked,
			wantFallback: VerdictBlocked,
			wantReason:   "waf_datadome_interstitial",
		},
		{
			name: "Kasada non-200 rich body with passive header still blocks",
			input: Input{
				TargetURL:         "https://homes.example.com/buy/sydney",
				FinalURL:          "https://homes.example.com/buy/sydney",
				HTTPStatus:        429,
				Title:             "Homes for Sale in Sydney",
				ContentType:       "text/html; charset=utf-8",
				BodyBytes:         52000,
				VisibleTextSample: strings.Repeat("Three-bedroom apartment with balcony, parking space, proximity to transit, floor plans, and auction dates. ", 8),
				HeadersSubset:     map[string]string{"x-kpsdk-ct": "06wK1234567890"},
			},
			wantOutcome:  Tier1Blocked,
			wantFallback: VerdictBlocked,
			wantReason:   "waf_kasada_challenge",
		},
		{
			name: "DataDome thin HTTP 200 shell with passive header still blocks",
			input: Input{
				TargetURL:         "https://shop.example.com/c/jewelry",
				FinalURL:          "https://shop.example.com/c/jewelry",
				HTTPStatus:        200,
				Title:             "Shop",
				ContentType:       "text/html; charset=utf-8",
				BodyBytes:         12000,
				VisibleTextSample: "Loading...",
				HeadersSubset:     map[string]string{"x-datadome": "protected"},
			},
			wantOutcome:  Tier1Blocked,
			wantFallback: VerdictBlocked,
			wantReason:   "waf_datadome_interstitial",
		},
		{
			name: "Kasada thin HTTP 200 shell with passive header still blocks",
			input: Input{
				TargetURL:         "https://homes.example.com/buy/sydney",
				FinalURL:          "https://homes.example.com/buy/sydney",
				HTTPStatus:        200,
				Title:             "Homes",
				ContentType:       "text/html; charset=utf-8",
				BodyBytes:         12000,
				VisibleTextSample: "Loading...",
				HeadersSubset:     map[string]string{"x-kpsdk-ct": "06wK1234567890"},
			},
			wantOutcome:  Tier1Blocked,
			wantFallback: VerdictBlocked,
			wantReason:   "waf_kasada_challenge",
		},
		{
			name: "Amazon continue-shopping interstitial is blocked",
			input: Input{
				TargetURL:         "https://www.amazon.com/dp/B09V3KXJPB",
				FinalURL:          "https://www.amazon.com/dp/B09V3KXJPB",
				HTTPStatus:        200,
				Title:             "Amazon.com",
				ContentType:       "text/html; charset=utf-8",
				BodyBytes:         7800,
				VisibleTextSample: "Click the button below to continue shopping. Continue shopping Conditions of Use Privacy Notice",
			},
			wantOutcome:  Tier1Blocked,
			wantFallback: VerdictBlocked,
			wantReason:   "bot_wall_amazon_interstitial",
		},
		{
			name: "Amazon robot-check captcha interstitial is blocked",
			input: Input{
				TargetURL:         "https://www.amazon.com/dp/B09V3KXJPB",
				FinalURL:          "https://www.amazon.com/errors/validateCaptcha",
				HTTPStatus:        200,
				Title:             "Amazon.com",
				ContentType:       "text/html; charset=utf-8",
				BodyBytes:         6400,
				VisibleTextSample: "Sorry, we just need to make sure you're not a robot. Enter the characters you see below.",
			},
			wantOutcome:  Tier1Blocked,
			wantFallback: VerdictBlocked,
			wantReason:   "bot_wall_amazon_interstitial",
		},
		{
			name: "Amazon opfcaptcha image prompt is blocked",
			input: Input{
				TargetURL:         "https://www.amazon.com/s?k=laptop",
				FinalURL:          "https://www.amazon.com/s?k=laptop",
				HTTPStatus:        200,
				Title:             "Robot Check",
				ContentType:       "text/html",
				BodyBytes:         8200,
				VisibleTextSample: "Type the characters you see in this image to verify access (opfcaptcha).",
			},
			wantOutcome:  Tier1Blocked,
			wantFallback: VerdictBlocked,
			wantReason:   "bot_wall_amazon_interstitial",
		},
		{
			name: "Amazon empty white body shell falls back to blocked",
			input: Input{
				TargetURL:         "https://www.amazon.com/dp/B09V3KXJPB",
				FinalURL:          "https://www.amazon.com/dp/B09V3KXJPB",
				HTTPStatus:        200,
				Title:             "Amazon.com",
				ContentType:       "text/html",
				BodyBytes:         48000,
				VisibleTextSample: "",
			},
			wantOutcome:  Tier1Ambiguous,
			wantFallback: VerdictBlocked,
			wantReason:   "thin_content_ambiguous",
		},
		{
			name: "Imperva 600-rune Pardon Our Interruption page is blocked not pass",
			input: Input{
				TargetURL:   "https://store.example.com/deals",
				FinalURL:    "https://store.example.com/deals",
				HTTPStatus:  200,
				Title:       "Store",
				ContentType: "text/html; charset=utf-8",
				BodyBytes:   18500,
				VisibleTextSample: "Pardon Our Interruption. As you were browsing something about your browser made us think you were a bot. " +
					strings.Repeat("There are a few reasons this might happen including browser extensions, cookies disabled, or rapid navigation. ", 5),
			},
			wantOutcome:  Tier1Blocked,
			wantFallback: VerdictBlocked,
			wantReason:   "bot_wall_interstitial",
		},
		{
			name: "Akamai Client Challenge over 500 runes is blocked",
			input: Input{
				TargetURL:         "https://airline.example.com/flights",
				FinalURL:          "https://airline.example.com/flights",
				HTTPStatus:        200,
				Title:             "Client Challenge",
				ContentType:       "text/html; charset=utf-8",
				BodyBytes:         22000,
				VisibleTextSample: strings.Repeat("Client Challenge verification is required before viewing flight schedules and fare calendars. ", 7),
			},
			wantOutcome:  Tier1Blocked,
			wantFallback: VerdictBlocked,
			wantReason:   "bot_wall_interstitial",
		},
		{
			name: "CarGurus Verifying the device interstitial over 500 runes is blocked",
			input: Input{
				TargetURL:   "https://www.cargurus.com/Cars/inventorylisting",
				FinalURL:    "https://www.cargurus.com/Cars/inventorylisting",
				HTTPStatus:  200,
				Title:       "CarGurus",
				ContentType: "text/html",
				BodyBytes:   14000,
				VisibleTextSample: "Verifying the device... Please wait while we check your browser. " +
					strings.Repeat("Automated session telemetry verification is running before loading vehicle inventory results. ", 5), // ~525 runes (> 500, < 600)
			},
			wantOutcome:  Tier1Blocked,
			wantFallback: VerdictBlocked,
			wantReason:   "bot_wall_interstitial",
		},
		{
			name: "requested content available after verification over 500 runes is blocked",
			input: Input{
				TargetURL:         "https://shop.example.com/products",
				FinalURL:          "https://shop.example.com/products",
				HTTPStatus:        200,
				Title:             "Verification",
				ContentType:       "text/html",
				BodyBytes:         19000,
				VisibleTextSample: strings.Repeat("Please wait for the browser check to complete. ", 10) + "The requested content will be available after verification.", // ~529 runes (> 500, < 600)
			},
			wantOutcome:  Tier1Blocked,
			wantFallback: VerdictBlocked,
			wantReason:   "bot_wall_interstitial",
		},
		{
			name: "DataDome bare brand-slug title trap etsycom is blocked",
			input: Input{
				TargetURL:         "https://www.etsy.com/listing/12345",
				FinalURL:          "https://www.etsy.com/listing/12345",
				HTTPStatus:        200,
				Title:             "etsycom",
				ContentType:       "text/html; charset=utf-8",
				BodyBytes:         9600,
				VisibleTextSample: strings.Repeat("Browser telemetry initialization placeholder script content without real storefront listings. ", 4),
				HeadersSubset:     map[string]string{"x-datadome": "protected"},
			},
			wantOutcome:  Tier1Blocked,
			wantFallback: VerdictBlocked,
			wantReason:   "waf_datadome_interstitial",
		},
		{
			name: "DataDome bare host title with thin content is blocked",
			input: Input{
				TargetURL:         "https://www.etsy.com/listing/12345",
				FinalURL:          "https://www.etsy.com/listing/12345",
				HTTPStatus:        200,
				Title:             "etsy.com",
				ContentType:       "text/html; charset=utf-8",
				BodyBytes:         8400,
				VisibleTextSample: strings.Repeat("Please complete the check to continue browsing this storefront page. ", 4),
				HeadersSubset:     map[string]string{"x-datadome": "protected"},
			},
			wantOutcome:  Tier1Blocked,
			wantFallback: VerdictBlocked,
			wantReason:   "waf_datadome_interstitial",
		},
		{
			name: "F5 Shape empty JS shell falls back to blocked",
			input: Input{
				TargetURL:         "https://retailer.example.com/shoes",
				FinalURL:          "https://retailer.example.com/shoes",
				HTTPStatus:        200,
				Title:             "Retailer",
				ContentType:       "text/html",
				BodyBytes:         38000,
				VisibleTextSample: "Please wait...",
			},
			wantOutcome:  Tier1Ambiguous,
			wantFallback: VerdictBlocked,
			wantReason:   "thin_content_ambiguous",
		},
		{
			name: "thin_content_ambiguous under 80 runes falls back to blocked",
			input: Input{
				TargetURL:         "https://shell.example.com/",
				FinalURL:          "https://shell.example.com/",
				HTTPStatus:        200,
				Title:             "Storefront",
				ContentType:       "text/html",
				BodyBytes:         3200,
				VisibleTextSample: "Short shell message with sixty five characters of text right here.",
			},
			wantOutcome:  Tier1Ambiguous,
			wantFallback: VerdictBlocked,
			wantReason:   "thin_content_ambiguous",
		},
		{
			name: "low_text_ratio_ambiguous with thin 220-rune text falls back to blocked",
			input: Input{
				TargetURL:         "https://shell.example.com/",
				FinalURL:          "https://shell.example.com/",
				HTTPStatus:        200,
				Title:             "Shop",
				ContentType:       "text/html",
				BodyBytes:         120000,
				VisibleTextSample: strings.Repeat("Header nav ", 20), // ~220 runes, ratio ~0.0018 < 0.002
			},
			wantOutcome:  Tier1Ambiguous,
			wantFallback: VerdictBlocked,
			wantReason:   "low_text_ratio_ambiguous",
		},
		{
			name: "small_body_ambiguous with thin text falls back to blocked",
			input: Input{
				TargetURL:         "https://tiny.example.com/",
				FinalURL:          "https://tiny.example.com/",
				HTTPStatus:        200,
				Title:             "Tiny",
				ContentType:       "text/html",
				BodyBytes:         400,
				VisibleTextSample: strings.Repeat("x", 210),
			},
			wantOutcome:  Tier1Ambiguous,
			wantFallback: VerdictBlocked,
			wantReason:   "small_body_ambiguous",
		},
		{
			name: "genuine rich product listing passes Tier 1 without false block",
			input: Input{
				TargetURL:   "https://www.example-shop.com/p/ergonomic-chair",
				FinalURL:    "https://www.example-shop.com/p/ergonomic-chair",
				HTTPStatus:  200,
				Title:       "Ergonomic Mesh Office Chair - In Stock | Example Shop",
				ContentType: "text/html; charset=utf-8",
				BodyBytes:   68400,
				VisibleTextSample: "Ergonomic Mesh Office Chair. $349.00. In stock and ready to ship within 24 hours. " +
					"Adjustable lumbar support, breathable mesh backrest, synchronized tilt mechanism, 5-year warranty. " +
					"Dimensions: 26 in W x 25 in D x 39-43 in H. Weight capacity: 300 lbs. Free standard shipping and 30-day returns. " +
					"Customer Reviews (4.8/5 across 312 verified buyers): Comfortable all day for remote engineering work and easy 15-minute assembly.",
			},
			wantOutcome:  Tier1Pass,
			wantFallback: VerdictPass,
			wantReason:   "ok_content_threshold",
		},
		{
			name: "rich editorial article mentioning client challenge passes without false hard-block",
			input: Input{
				TargetURL:   "https://blog.example.com/consulting/client-challenge-case-study",
				FinalURL:    "https://blog.example.com/consulting/client-challenge-case-study",
				HTTPStatus:  200,
				Title:       "Solving Complex Enterprise Problems: A Client Challenge Retrospective",
				ContentType: "text/html; charset=utf-8",
				BodyBytes:   42000,
				VisibleTextSample: "In this retrospective we examine how our engineering team approached a major client challenge during a multi-region database migration. " +
					strings.Repeat("Detailed architecture notes covering replication lag, schema rollouts, canary traffic shifts, and latency verification across production clusters. ", 6),
			},
			wantOutcome:  Tier1Pass,
			wantFallback: VerdictPass,
			wantReason:   "ok_content_threshold",
		},
		{
			name: "genuine rich shopping cart saying click the button below to continue shopping passes",
			input: Input{
				TargetURL:   "https://shop.example.com/cart",
				FinalURL:    "https://shop.example.com/cart",
				HTTPStatus:  200,
				Title:       "Your Shopping Cart - Example Shop",
				ContentType: "text/html; charset=utf-8",
				BodyBytes:   54000,
				VisibleTextSample: "Your shopping cart is currently empty. Click the button below to continue shopping our seasonal catalog and curated member deals. " +
					strings.Repeat("Recommended categories: laptops, mechanical keyboards, studio monitors, standing desks, and ergonomic seating with free 2-day delivery and 30-day returns. ", 5),
			},
			wantOutcome:  Tier1Pass,
			wantFallback: VerdictPass,
			wantReason:   "ok_content_threshold",
		},
		{
			name: "release notes titled v2.1 under 500 runes with x-datadome header is not hard-blocked",
			input: Input{
				TargetURL:         "https://docs.example.com/releases/v2.1",
				FinalURL:          "https://docs.example.com/releases/v2.1",
				HTTPStatus:        200,
				Title:             "v2.1",
				ContentType:       "text/html; charset=utf-8",
				BodyBytes:         8400,
				VisibleTextSample: "Release v2.1 introduces streaming query exports, improved connection pooling diagnostics, faster cold-start worker initialization, and updated TLS cipher defaults. Upgrade notes: run schema migrations before restarting worker nodes and check metrics.",
				HeadersSubset:     map[string]string{"x-datadome": "protected"},
			},
			wantOutcome:  Tier1Pass,
			wantFallback: VerdictPass,
			wantReason:   "ok_content_threshold",
		},
		{
			name: "short unrelated shop cart saying click the button below to continue shopping is not hard-blocked",
			input: Input{
				TargetURL:         "https://boutique.example.com/cart",
				FinalURL:          "https://boutique.example.com/cart",
				HTTPStatus:        200,
				Title:             "Shopping Bag | Boutique",
				ContentType:       "text/html; charset=utf-8",
				BodyBytes:         6400,
				VisibleTextSample: "Your shopping bag is currently empty. Click the button below to continue shopping our ceramic mugs, linen aprons, and handmade tableware. Free local pickup is available Tuesday through Saturday from 10am to 6pm at our studio storefront.",
			},
			wantOutcome:  Tier1Pass,
			wantFallback: VerdictPass,
			wantReason:   "ok_content_threshold",
		},
		{
			name: "short editorial page mentioning client challenge is not hard-blocked",
			input: Input{
				TargetURL:         "https://studio.example.com/notes/client-challenge",
				FinalURL:          "https://studio.example.com/notes/client-challenge",
				HTTPStatus:        200,
				Title:             "Quarterly Consulting Notes",
				ContentType:       "text/html; charset=utf-8",
				BodyBytes:         5200,
				VisibleTextSample: "Last month we helped a regional logistics firm work through a tricky client challenge involving warehouse routing, pallet scheduling, and seasonal staffing forecasts across four distribution depots in northern Europe.",
			},
			wantOutcome:  Tier1Pass,
			wantFallback: VerdictPass,
			wantReason:   "ok_content_threshold",
		},
		{
			name: "short editorial page mentioning verifying the device is not hard-blocked",
			input: Input{
				TargetURL:         "https://handbook.example.com/hardware-checklist",
				FinalURL:          "https://handbook.example.com/hardware-checklist",
				HTTPStatus:        200,
				Title:             "Lab Hardware Onboarding Checklist",
				ContentType:       "text/html; charset=utf-8",
				BodyBytes:         5200,
				VisibleTextSample: "Before issuing a bench laptop to a new engineer, complete the serial inventory log and finish verifying the device firmware version, battery cycle count, and disk encryption status in the asset register.",
			},
			wantOutcome:  Tier1Pass,
			wantFallback: VerdictPass,
			wantReason:   "ok_content_threshold",
		},
		{
			name: "short editorial page mentioning pardon our interruption is not hard-blocked",
			input: Input{
				TargetURL:         "https://blog.example.com/community-update",
				FinalURL:          "https://blog.example.com/community-update",
				HTTPStatus:        200,
				Title:             "Scheduled Forum Theme Update",
				ContentType:       "text/html; charset=utf-8",
				BodyBytes:         5200,
				VisibleTextSample: "Pardon our interruption during last night's forum typography update. All community threads, search indexes, and bookmark folders are back online with improved keyboard navigation and dark theme contrast.",
			},
			wantOutcome:  Tier1Pass,
			wantFallback: VerdictPass,
			wantReason:   "ok_content_threshold",
		},
		{
			name: "short 80-rune v2.1 release note with x-datadome header is not hard-blocked",
			input: Input{
				TargetURL:         "https://docs.example.com/releases/v2.1",
				FinalURL:          "https://docs.example.com/releases/v2.1",
				HTTPStatus:        200,
				Title:             "v2.1",
				ContentType:       "text/html; charset=utf-8",
				BodyBytes:         2400,
				VisibleTextSample: "Release v2.1 adds streaming CSV export, fixes timeout accounting, and cuts RAM.",
				HeadersSubset:     map[string]string{"x-datadome": "protected"},
			},
			wantOutcome:  Tier1Ambiguous,
			wantFallback: VerdictBlocked,
			wantReason:   "thin_content_ambiguous",
		},
		{
			name: "long technical tutorial mentioning verifying the device passes without false hard-block",
			input: Input{
				TargetURL:   "https://docs.example.com/security/webauthn",
				FinalURL:    "https://docs.example.com/security/webauthn",
				HTTPStatus:  200,
				Title:       "Hardware Security Keys and Device Attestation Guide",
				ContentType: "text/html; charset=utf-8",
				BodyBytes:   38000,
				VisibleTextSample: "When verifying the device attestation signature on your backend, validate the challenge nonce, origin, and authenticator counter. " +
					strings.Repeat("Step-by-step code examples showing CBOR parsing, certificate chain validation, replay protection, and key rotation workflows for production services. ", 6),
			},
			wantOutcome:  Tier1Pass,
			wantFallback: VerdictPass,
			wantReason:   "ok_content_threshold",
		},
		{
			name: "long news article mentioning pardon our interruption passes without false hard-block",
			input: Input{
				TargetURL:   "https://news.example.com/media/broadcast-history",
				FinalURL:    "https://news.example.com/media/broadcast-history",
				HTTPStatus:  200,
				Title:       "The Evolution of Live Broadcast Standards",
				ContentType: "text/html; charset=utf-8",
				BodyBytes:   65000,
				VisibleTextSample: "Classic television anchors often opened emergency updates with the phrase pardon our interruption before reading breaking bulletins. " +
					strings.Repeat("Broadcast historians trace how satellite feeds, digital encoding, captioning pipelines, and regional studio handoffs evolved over five decades of live reporting. ", 18),
			},
			wantOutcome:  Tier1Pass,
			wantFallback: VerdictPass,
			wantReason:   "ok_content_threshold",
		},
		{
			name: "short 2-row CSV on live test preserves pass fallback",
			input: Input{
				TargetURL:           "https://data.example.org/export.csv",
				FinalURL:            "https://data.example.org/export.csv",
				HTTPStatus:          200,
				ContentType:         "text/csv; charset=utf-8",
				BodyBytes:           44,
				VisibleTextSample:   "id,name,price\n1,Widget,19.99\n2,Gadget,29.99",
				IsLiveUnknownDomain: true,
			},
			wantOutcome:  Tier1Ambiguous,
			wantFallback: VerdictPass,
			wantReason:   "thin_content_ambiguous",
		},
		{
			name: "valid JSON string response on live test preserves pass fallback",
			input: Input{
				TargetURL:           "https://api.example.org/v1/health",
				FinalURL:            "https://api.example.org/v1/health",
				HTTPStatus:          200,
				ContentType:         "application/json",
				BodyBytes:           9,
				VisibleTextSample:   `"healthy"`,
				IsLiveUnknownDomain: true,
			},
			wantOutcome:  Tier1Ambiguous,
			wantFallback: VerdictPass,
			wantReason:   "thin_content_ambiguous",
		},
		{
			name: "valid longer JSON string response on live test preserves pass fallback",
			input: Input{
				TargetURL:           "https://api.example.org/v1/status",
				FinalURL:            "https://api.example.org/v1/status",
				HTTPStatus:          200,
				ContentType:         "application/json",
				BodyBytes:           25,
				VisibleTextSample:   `"service_status_ok_v2026"`,
				IsLiveUnknownDomain: true,
			},
			wantOutcome:  Tier1Ambiguous,
			wantFallback: VerdictPass,
			wantReason:   "live_unknown_borderline_ambiguous",
		},
		{
			name: "short text/plain response on live test preserves pass fallback",
			input: Input{
				TargetURL:           "https://status.example.org/healthz.txt",
				FinalURL:            "https://status.example.org/healthz.txt",
				HTTPStatus:          200,
				ContentType:         "text/plain",
				BodyBytes:           17,
				VisibleTextSample:   "status=ok\nv=1.2.3",
				IsLiveUnknownDomain: true,
			},
			wantOutcome:  Tier1Ambiguous,
			wantFallback: VerdictPass,
			wantReason:   "thin_content_ambiguous",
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

func TestClassifyTier1InspectsWiderWindowWhileCappingPersistedSample(t *testing.T) {
	// Place a hard interstitial phrase after rune 650 (beyond the 500-rune DB sample cap,
	// but well inside the 2000-rune Tier 1 inspection window).
	prefix := strings.Repeat("Navigation menu header category item link. ", 16) // ~688 runes
	text := prefix + "Sorry, we just need to make sure you're not a robot."

	got := ClassifyTier1(Input{
		TargetURL:         "https://www.amazon.com/dp/B09V3KXJPB",
		FinalURL:          "https://www.amazon.com/dp/B09V3KXJPB",
		HTTPStatus:        200,
		Title:             "Amazon.com",
		ContentType:       "text/html",
		BodyBytes:         14000,
		VisibleTextSample: text,
	})
	if got.Outcome != Tier1Blocked || got.Reason != "bot_wall_amazon_interstitial" {
		t.Fatalf("got (%q, %q), want (blocked, bot_wall_amazon_interstitial)", got.Outcome, got.Reason)
	}
	if n := utf8.RuneCountInString(got.SanitizedVisibleText); n > DefaultVisibleTextMaxRunes {
		t.Fatalf("SanitizedVisibleText runes = %d, exceeds DefaultVisibleTextMaxRunes=%d", n, DefaultVisibleTextMaxRunes)
	}
	if got.UncappedRunes <= DefaultVisibleTextMaxRunes {
		t.Fatalf("UncappedRunes = %d, want > %d", got.UncappedRunes, DefaultVisibleTextMaxRunes)
	}
}

func TestClassifyTier1AuditHardeningWallsAndSafeNegatives(t *testing.T) {
	t.Run("human verification person or robot interstitial escalates to Tier 2 without hard-blocking help pages", func(t *testing.T) {
		exactPath := ClassifyTier1(Input{
			TargetURL:   "https://travel.example.net/flights",
			FinalURL:    "https://travel.example.net/sttc/px/captcha-v2/",
			HTTPStatus:  200,
			Title:       "Travel Search",
			ContentType: "text/html",
			BodyBytes:   7800,
			VisibleTextSample: "Are you a person or a robot? Complete this verification step to continue viewing flight results " +
				"and pricing details for your selected route. Your browser will resume automatically once verification completes.",
		})
		if exactPath.Outcome != Tier1Ambiguous || exactPath.FallbackVerdict != VerdictPass || exactPath.Reason != "http_200_challenge_phrase_ambiguous" {
			t.Fatalf("exact /px/captcha-v2/ got (%q, %q, %q), want (ambiguous, pass, http_200_challenge_phrase_ambiguous)", exactPath.Outcome, exactPath.FallbackVerdict, exactPath.Reason)
		}

		// Nested help pages under /px/captcha-v2/, /help/captcha, or prefixed /help/px/... must not match.
		for _, helpURL := range []string{
			"https://travel.example.net/px/captcha-v2/help",
			"https://travel.example.net/help/captcha",
			"https://travel.example.net/px/captcha-v2/help/captcha.html",
			"https://travel.example.net/help/px/captcha-v2",
			"https://travel.example.net/docs/px/captcha/index.html",
		} {
			helpPage := ClassifyTier1(Input{
				TargetURL:   helpURL,
				FinalURL:    helpURL,
				HTTPStatus:  200,
				Title:       "Verification Help",
				ContentType: "text/html",
				BodyBytes:   5400,
				VisibleTextSample: "Are you a person or a robot? This help page explains why travelers occasionally see automated traffic prompts " +
					"and how to refresh a browser tab cleanly if a page stalls during checkout or flight search.",
			})
			if helpPage.Outcome != Tier1Pass {
				t.Fatalf("%s got (%q, %q), want pass", helpURL, helpPage.Outcome, helpPage.Reason)
			}
		}

		copyOnly := ClassifyTier1(Input{
			TargetURL:   "https://travel.example.net/flights",
			FinalURL:    "https://travel.example.net/flights",
			HTTPStatus:  200,
			Title:       "Travel Search",
			ContentType: "text/html",
			BodyBytes:   7800,
			VisibleTextSample: "Are you a person or a robot? Please don't take this personally - some scripts and bots are remarkably lifelike these days! " +
				"Still having problems accessing the page? Try checking you have JavaScript and cookies turned on and that your browser isn't blocking them from loading.",
		})
		if copyOnly.Outcome != Tier1Ambiguous || copyOnly.FallbackVerdict != VerdictPass || copyOnly.Reason != "http_200_challenge_phrase_ambiguous" {
			t.Fatalf("copy-only got (%q, %q, %q), want (ambiguous, pass, http_200_challenge_phrase_ambiguous)", copyOnly.Outcome, copyOnly.FallbackVerdict, copyOnly.Reason)
		}
	})

	t.Run("long article quoting person or robot phrase in title or body still passes", func(t *testing.T) {
		body := strings.Repeat("Editorial analysis of automated web traffic and accessibility standards. ", 12) +
			"Are you a person or a robot? This prompt is commonly displayed by interstitial gates."
		got := ClassifyTier1(Input{
			TargetURL:         "https://blog.example.org/bot-prompts",
			FinalURL:          "https://blog.example.org/bot-prompts",
			HTTPStatus:        200,
			Title:             "Are You a Person or a Robot? How Online Identity Works",
			ContentType:       "text/html",
			BodyBytes:         24000,
			VisibleTextSample: body,
		})
		if got.Outcome != Tier1Pass {
			t.Fatalf("got (%q, %q), want pass", got.Outcome, got.Reason)
		}
	})

	t.Run("short editorial article with person or robot title still passes", func(t *testing.T) {
		baseBody := "Accessible sign-up flows should avoid brittle visual puzzles that lock out screen-reader users. " +
			"Are you a person or a robot? This short guide summarizes practical form labels, keyboard focus order, " +
			"and clear error messaging so everyday visitors can finish forms without unnecessary friction or confusion."
		cases := []struct {
			name string
			url  string
			body string
		}{
			{
				name: "ordinary path",
				url:  "https://blog.example.org/accessible-forms",
				body: baseBody,
			},
			{
				name: "captcha-prefixed editorial slug",
				url:  "https://blog.example.org/captcha-accessibility",
				body: baseBody,
			},
			{
				name: "px captcha-prefixed editorial slug",
				url:  "https://blog.example.org/px/captcha-accessibility",
				body: baseBody,
			},
			{
				name: "captcha.html-prefixed editorial slug",
				url:  "https://blog.example.org/captcha.html-accessibility",
				body: baseBody,
			},
			{
				name: "query string mentioning /captcha/",
				url:  "https://blog.example.org/accessible-forms?next=/captcha/",
				body: baseBody,
			},
			{
				name: "prose mentioning human verification",
				url:  "https://blog.example.org/accessible-forms",
				body: baseBody + " These practices make human verification more accessible.",
			},
			{
				name: "help page discussing JavaScript and cookies",
				url:  "https://help.example.org/browser-settings",
				body: baseBody + " Modern browsers let you enable JavaScript and cookies in site settings.",
			},
			{
				name: "help page mentioning PerimeterX",
				url:  "https://help.example.org/bot-vendors",
				body: "Form design guidelines explain how modern sites protect sign-in endpoints without breaking screen readers. " +
					"Are you a person or a robot? This short note discusses PerimeterX deployments, keyboard focus order, " +
					"and clear form labels so everyday visitors can finish flows without unnecessary friction.",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				title := "Are You a Person or a Robot? A Guide to Accessible Forms"
				if tc.name == "help page mentioning PerimeterX" {
					title = "Are You a Person or a Robot? Bot Vendor Notes"
				}
				got := ClassifyTier1(Input{
					TargetURL:         tc.url,
					FinalURL:          tc.url,
					HTTPStatus:        200,
					Title:             title,
					ContentType:       "text/html",
					BodyBytes:         4800,
					VisibleTextSample: tc.body,
				})
				if got.Outcome != Tier1Pass {
					t.Fatalf("got (%q, %q), want pass", got.Outcome, got.Reason)
				}
			})
		}
		t.Run("help page with exact question headline explaining how to enable JavaScript and cookies", func(t *testing.T) {
			got := ClassifyTier1(Input{
				TargetURL:         "https://help.example.org/faq/robot-prompt",
				FinalURL:          "https://help.example.org/faq/robot-prompt",
				HTTPStatus:        200,
				Title:             "Are You a Person or a Robot?",
				ContentType:       "text/html",
				BodyBytes:         4800,
				VisibleTextSample: baseBody + " Here is how to enable JavaScript and cookies in your browser.",
			})
			if got.Outcome != Tier1Pass {
				t.Fatalf("got (%q, %q), want pass", got.Outcome, got.Reason)
			}
		})
		t.Run("structured JSON translation payload mentioning robot prompt and PerimeterX still passes", func(t *testing.T) {
			payload := `{"prompt":"Are you a person or a robot?","vendor":"PerimeterX","note":"Some scripts and bots are remarkably lifelike."}`
			got := ClassifyTier1(Input{
				TargetURL:         "https://api.example.org/i18n/challenges.json",
				FinalURL:          "https://api.example.org/i18n/challenges.json",
				HTTPStatus:        200,
				ContentType:       "application/json; charset=utf-8",
				BodyBytes:         int64(len(payload)),
				VisibleTextSample: payload,
			})
			if got.Outcome != Tier1Pass || got.Reason != "ok_structured_content" {
				t.Fatalf("got (%q, %q), want (pass, ok_structured_content)", got.Outcome, got.Reason)
			}
		})
	})

	t.Run("short support article quoting unavailable-page copy still passes", func(t *testing.T) {
		body := "When a regional catalog cache refreshes, visitors may briefly see the message " +
			"\"This page is currently unavailable. Please try again later.\" Refreshing after a few seconds " +
			"or clearing stale query parameters restores the product listing page."
		got := ClassifyTier1(Input{
			TargetURL:         "https://help.example.org/unavailable-message",
			FinalURL:          "https://help.example.org/unavailable-message",
			HTTPStatus:        200,
			Title:             "Troubleshooting Unavailable Pages",
			ContentType:       "text/html",
			BodyBytes:         4200,
			VisibleTextSample: body,
		})
		if got.Outcome != Tier1Pass {
			t.Fatalf("got (%q, %q), want pass", got.Outcome, got.Reason)
		}
	})

	t.Run("markdown support doc quoting unavailable-page copy still passes", func(t *testing.T) {
		body := "# Storefront Availability\n\nWhen cache nodes warm up, callers may see the error " +
			"\"This page is currently unavailable. Please try again later.\" Retry after ten seconds " +
			"or verify the target storefront path is valid before escalating."
		got := ClassifyTier1(Input{
			TargetURL:         "https://docs.example.org/unavailable.md",
			FinalURL:          "https://docs.example.org/unavailable.md",
			HTTPStatus:        200,
			ContentType:       "text/markdown; charset=utf-8",
			BodyBytes:         1024,
			VisibleTextSample: body,
		})
		if got.Outcome != Tier1Pass {
			t.Fatalf("markdown doc got (%q, %q), want pass", got.Outcome, got.Reason)
		}
	})

	t.Run("structured JSON API containing unavailable translation strings still passes", func(t *testing.T) {
		payload := `{"errors":{"unavailable":"This page is currently unavailable. Please try again later."}}`
		got := ClassifyTier1(Input{
			TargetURL:         "https://api.example.org/i18n/en.json",
			FinalURL:          "https://api.example.org/i18n/en.json",
			HTTPStatus:        200,
			ContentType:       "application/json; charset=utf-8",
			BodyBytes:         int64(len(payload)),
			VisibleTextSample: payload,
		})
		if got.Outcome != Tier1Pass || got.Reason != "ok_structured_content" {
			t.Fatalf("got (%q, %q), want (pass, ok_structured_content)", got.Outcome, got.Reason)
		}
	})

	t.Run("spanish product listing with footer account link still passes", func(t *testing.T) {
		body := strings.Repeat("Zapatillas deportivas talla 42 envio gratis devolucion sin costo reseñas verificadas. ", 15) +
			"Para continuar, ingresa a tu cuenta para ver tus pedidos."
		got := ClassifyTier1(Input{
			TargetURL:         "https://shop.example.mx/producto/123",
			FinalURL:          "https://shop.example.mx/producto/123",
			HTTPStatus:        200,
			Title:             "Zapatillas Deportivas — Tienda",
			ContentType:       "text/html",
			BodyBytes:         48000,
			VisibleTextSample: body,
		})
		if got.Outcome != Tier1Pass {
			t.Fatalf("spanish listing with footer account link got (%q, %q), want pass", got.Outcome, got.Reason)
		}
	})

	t.Run("spanish security captcha and trace-id login gate escalate to Tier 2 without hard-blocking FAQs", func(t *testing.T) {
		captcha := ClassifyTier1(Input{
			TargetURL:   "https://shop.example.mx/items",
			FinalURL:    "https://shop.example.mx/items",
			HTTPStatus:  200,
			Title:       "Seguridad — Tienda",
			ContentType: "text/html",
			BodyBytes:   12000,
			VisibleTextSample: "Por seguridad, completa este paso para continuar navegando en la tienda. " +
				"No soy un robot reCAPTCHA. Si el problema persiste, comparte este codigo de referencia con soporte. " +
				"Trace ID: 31b5fec9-af8c-4289-ba69-1c15b8ba7350",
		})
		if captcha.Outcome != Tier1Ambiguous || captcha.FallbackVerdict != VerdictPass || captcha.Reason != "http_200_challenge_phrase_ambiguous" {
			t.Fatalf("spanish captcha got (%q, %q, %q), want (ambiguous, pass, http_200_challenge_phrase_ambiguous)", captcha.Outcome, captcha.FallbackVerdict, captcha.Reason)
		}

		review := ClassifyTier1(Input{
			TargetURL:   "https://shop.example.mx/items",
			FinalURL:    "https://shop.example.mx/items",
			HTTPStatus:  200,
			Title:       "Seguridad — Tienda",
			ContentType: "text/html",
			BodyBytes:   5250,
			VisibleTextSample: "Estamos haciendo una revisión de seguridad. Solo toma unos segundos verificar tu conexion " +
				"antes de mostrarte el catalogo completo de productos disponibles. Protegido por reCAPTCHA y politicas de privacidad.",
		})
		if review.Outcome != Tier1Ambiguous || review.FallbackVerdict != VerdictPass || review.Reason != "http_200_challenge_phrase_ambiguous" {
			t.Fatalf("spanish review got (%q, %q, %q), want (ambiguous, pass, http_200_challenge_phrase_ambiguous)", review.Outcome, review.FallbackVerdict, review.Reason)
		}

		loginWall := ClassifyTier1(Input{
			TargetURL:   "https://shop.example.mx/items",
			FinalURL:    "https://shop.example.mx/items",
			HTTPStatus:  200,
			Title:       "Tienda",
			ContentType: "text/html",
			BodyBytes:   12000,
			VisibleTextSample: "¡Hola! Para continuar, ingresa a tu cuenta. Soy nuevo o ya tengo cuenta registrada en la tienda. " +
				"Necesitamos confirmar tu sesion antes de mostrar los resultados solicitados. trace-id: 2274ddd7-390e-434a-96ea-23b4b52e6939",
		})
		if loginWall.Outcome != Tier1Ambiguous || loginWall.FallbackVerdict != VerdictPass || loginWall.Reason != "http_200_challenge_phrase_ambiguous" {
			t.Fatalf("spanish login gate got (%q, %q, %q), want (ambiguous, pass, http_200_challenge_phrase_ambiguous)", loginWall.Outcome, loginWall.FallbackVerdict, loginWall.Reason)
		}
	})

	t.Run("real fan bot spinner escalates to Tier 2 without hard-blocking FAQs", func(t *testing.T) {
		got := ClassifyTier1(Input{
			TargetURL:   "https://tickets.example.com/concerts",
			FinalURL:    "https://tickets.example.com/concerts",
			HTTPStatus:  200,
			Title:       "Tickets",
			ContentType: "text/html",
			BodyBytes:   12000,
			VisibleTextSample: "We're big on 100% authenticity. Confirm you're a real fan, not a click-happy bot trying to beat the crowd. " +
				"Please wait a moment while our checkout queue verifies your browser session before loading event listings.",
		})
		if got.Outcome != Tier1Ambiguous || got.FallbackVerdict != VerdictPass || got.Reason != "http_200_challenge_phrase_ambiguous" {
			t.Fatalf("got (%q, %q, %q), want (ambiguous, pass, http_200_challenge_phrase_ambiguous)", got.Outcome, got.FallbackVerdict, got.Reason)
		}
	})

	t.Run("ordinary ticket giveaway with real fan and word both still passes", func(t *testing.T) {
		body := "Enter our summer concert ticket sweepstakes by answering two quick album questions. " +
			"Confirm you're a real fan and submit both answers before Friday evening for a chance to win " +
			"front-row passes, backstage merchandise bundles, and early venue entry."
		got := ClassifyTier1(Input{
			TargetURL:         "https://tickets.example.com/giveaway",
			FinalURL:          "https://tickets.example.com/giveaway",
			HTTPStatus:        200,
			Title:             "Summer Concert Trivia Giveaway",
			ContentType:       "text/html",
			BodyBytes:         5200,
			VisibleTextSample: body,
		})
		if got.Outcome != Tier1Pass {
			t.Fatalf("got (%q, %q), want pass", got.Outcome, got.Reason)
		}
	})

	t.Run("ticketing help page explaining real fan and not a bot prompt still passes", func(t *testing.T) {
		body := "During high-demand ticket drops, checkout may display a prompt asking you to confirm you're a real fan " +
			"and prove you are not a bot. Avoid refreshing multiple tabs at once and disable aggressive extensions " +
			"so your checkout session completes smoothly."
		got := ClassifyTier1(Input{
			TargetURL:         "https://help.tickets.example.com/queue-prompts",
			FinalURL:          "https://help.tickets.example.com/queue-prompts",
			HTTPStatus:        200,
			Title:             "Understanding Queue Prompts",
			ContentType:       "text/html",
			BodyBytes:         4600,
			VisibleTextSample: body,
		})
		if got.Outcome != Tier1Pass {
			t.Fatalf("got (%q, %q), want pass", got.Outcome, got.Reason)
		}
	})

	t.Run("short unavailable page escalates as ambiguous without affecting rich product or widget-error pages", func(t *testing.T) {
		unavail := ClassifyTier1(Input{
			TargetURL:         "https://retail.example.com/c/electronics",
			FinalURL:          "https://retail.example.com/c/electronics",
			HTTPStatus:        200,
			Title:             "",
			ContentType:       "text/html",
			BodyBytes:         7429,
			VisibleTextSample: "skip to main content skip to footer Ship to 33860 We're sorry! This page is currently unavailable. Please try again later.",
		})
		if unavail.Outcome != Tier1Ambiguous || unavail.FallbackVerdict != VerdictBlocked || unavail.Reason != "http_200_soft_block_ambiguous" {
			t.Fatalf("short unavailable got (%q, %q, %q), want (ambiguous, blocked, http_200_soft_block_ambiguous)", unavail.Outcome, unavail.FallbackVerdict, unavail.Reason)
		}

		widgetErrorMarket := ClassifyTier1(Input{
			TargetURL:         "https://finance.example.com/markets/",
			FinalURL:          "https://finance.example.com/markets/",
			HTTPStatus:        200,
			Title:             "Markets Overview",
			ContentType:       "text/html",
			BodyBytes:         53_000,
			VisibleTextSample: "Markets Overview S&P 500 5820.14 Dow 30 43120.50 Nasdaq 18920.11 Currency Converter: Oops! Something went wrong. Please try again. " + strings.Repeat("Global equity quotes and bond yields updated live. ", 10),
		})
		if widgetErrorMarket.Outcome != Tier1Pass {
			t.Fatalf("market overview with widget error got (%q, %q), want pass", widgetErrorMarket.Outcome, widgetErrorMarket.Reason)
		}

		outOfStockProduct := ClassifyTier1(Input{
			TargetURL:         "https://store.example.com/dp/B00001",
			FinalURL:          "https://store.example.com/dp/B00001",
			HTTPStatus:        200,
			Title:             "Example Laptop 16-inch - Electronics",
			ContentType:       "text/html",
			BodyBytes:         1_150_000,
			VisibleTextChars:  2800,
			VisibleTextSample: "Visit the Brand Store Example Laptop 16-inch 4.7 out of 5 stars (384). Currently unavailable. We don't know when or if this item will be back in stock. " + strings.Repeat("Detailed technical specifications and customer reviews. ", 10),
		})
		if outOfStockProduct.Outcome != Tier1Pass {
			t.Fatalf("out-of-stock product got (%q, %q), want pass", outOfStockProduct.Outcome, outOfStockProduct.Reason)
		}
	})

	t.Run("reddit prove your humanity is hard blocked while private subreddit escalates to tier2", func(t *testing.T) {
		botWall := ClassifyTier1(Input{
			TargetURL:         "https://reddit.com/r/scrape",
			FinalURL:          "https://www.reddit.com/r/scrape/",
			HTTPStatus:        200,
			Title:             "Reddit - Prove your humanity",
			ContentType:       "text/html",
			BodyBytes:         169_810,
			VisibleTextSample: "Prove your humanity We're committed to safety and security. But not for bots. Complete the challenge below and let us know you're a real person.",
		})
		if botWall.Outcome != Tier1Blocked || botWall.Reason != "bot_wall_human_verification" {
			t.Fatalf("reddit bot wall got (%q, %q), want (blocked, bot_wall_human_verification)", botWall.Outcome, botWall.Reason)
		}

		privateSub := ClassifyTier1(Input{
			TargetURL:         "https://reddit.com/r/scrape",
			FinalURL:          "https://www.reddit.com/r/scrape/",
			HTTPStatus:        200,
			Title:             "Reddit - The heart of the internet",
			ContentType:       "text/html",
			BodyBytes:         398_973,
			VisibleTextSample: "Skip to main content Sign Up Log In Expand user menu Browse Other Communities Sign up r/scrape is private Like r/peeling but with tools This community is private and only approved members can view and take part in its discussions.",
		})
		if privateSub.Outcome != Tier1Ambiguous {
			t.Fatalf("private subreddit got (%q, %q), want ambiguous for Tier 2 Jev", privateSub.Outcome, privateSub.Reason)
		}

		richEditorial := ClassifyTier1(Input{
			TargetURL:         "https://news.example.com/essays/prove-your-humanity",
			FinalURL:          "https://news.example.com/essays/prove-your-humanity",
			HTTPStatus:        200,
			Title:             "Why modern websites make you prove your humanity online",
			ContentType:       "text/html",
			BodyBytes:         12_000,
			VisibleTextSample: strings.Repeat("Long editorial essay examining how web authentication evolved over two decades. ", 12),
		})
		if richEditorial.Outcome != Tier1Pass {
			t.Fatalf("rich editorial with 'prove your humanity' title got (%q, %q), want pass", richEditorial.Outcome, richEditorial.Reason)
		}
	})
}
