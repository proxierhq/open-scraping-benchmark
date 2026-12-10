package verdict

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

type spyJudge struct {
	calls    atomic.Int32
	decision JudgeDecision
	err      error
}

func (s *spyJudge) Judge(_ context.Context, _ Input, _ string) (JudgeDecision, error) {
	s.calls.Add(1)
	return s.decision, s.err
}

func TestEnginePureTier1Mode(t *testing.T) {
	engine := NewEngine(nil)

	res := engine.Evaluate(context.Background(), Input{
		TargetURL:         "https://spa.example.com/",
		FinalURL:          "https://spa.example.com/",
		HTTPStatus:        200,
		Title:             "App",
		ContentType:       "text/html",
		BodyBytes:         900,
		VisibleTextSample: "Loading...",
	})

	if res.Verdict != VerdictBlocked {
		t.Errorf("Verdict = %q, want blocked", res.Verdict)
	}
	if res.Source != SourceTier1 {
		t.Errorf("Source = %q, want tier1", res.Source)
	}
	if res.Reason != "thin_content_ambiguous" {
		t.Errorf("Reason = %q, want thin_content_ambiguous", res.Reason)
	}
	if res.JudgeModel != nil || res.Confidence != nil {
		t.Errorf("JudgeModel/Confidence must be nil in pure Tier 1 mode")
	}
	if res.SanitizedVisibleText != "Loading..." {
		t.Errorf("SanitizedVisibleText = %q, want Loading...", res.SanitizedVisibleText)
	}

	// Ensure SanitizedVisibleText is never marshaled into JSON responses.
	rawJSON, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("json.Marshal(Result) error: %v", err)
	}
	if strings.Contains(string(rawJSON), "Loading...") {
		t.Fatalf("Result JSON leaked SanitizedVisibleText: %s", rawJSON)
	}
}

func TestEngineSkipsTier2OnClearOutcomes(t *testing.T) {
	spy := &spyJudge{
		decision: JudgeDecision{Verdict: VerdictPass, Model: "jev-1.14.0"},
	}
	engine := NewEngine(spy)

	richText := strings.Repeat("Detailed technical content and product specifications for benchmark evaluation. ", 5)

	clearInputs := []struct {
		name        string
		input       Input
		wantVerdict Verdict
	}{
		{
			name: "clear HTML pass",
			input: Input{
				TargetURL:         "https://example.com/",
				FinalURL:          "https://example.com/",
				HTTPStatus:        200,
				Title:             "Example Home",
				ContentType:       "text/html",
				BodyBytes:         32000,
				VisibleTextSample: richText,
			},
			wantVerdict: VerdictPass,
		},
		{
			name: "clear JSON pass",
			input: Input{
				TargetURL:         "https://api.example.com/data",
				HTTPStatus:        200,
				ContentType:       "application/json",
				BodyBytes:         800,
				VisibleTextSample: `{"status":"ok","items":[1,2,3]}`,
			},
			wantVerdict: VerdictPass,
		},
		{
			name: "clear Cloudflare 403 block",
			input: Input{
				TargetURL:         "https://cf.example.com/",
				HTTPStatus:        403,
				Title:             "Just a moment...",
				ContentType:       "text/html",
				BodyBytes:         8000,
				VisibleTextSample: "Checking your browser",
				HeadersSubset:     map[string]string{"cf-mitigated": "challenge"},
			},
			wantVerdict: VerdictBlocked,
		},
		{
			name: "clear transport timeout error",
			input: Input{
				TargetURL: "https://timeout.example.com/",
				ErrorKind: "timeout",
			},
			wantVerdict: VerdictError,
		},
		{
			name: "clear HTTP 404 error",
			input: Input{
				TargetURL:  "https://example.com/404",
				HTTPStatus: 404,
			},
			wantVerdict: VerdictError,
		},
	}

	for _, tc := range clearInputs {
		t.Run(tc.name, func(t *testing.T) {
			res := engine.Evaluate(context.Background(), tc.input)
			if res.Verdict != tc.wantVerdict {
				t.Errorf("Verdict = %q, want %q", res.Verdict, tc.wantVerdict)
			}
			if res.Source != SourceTier1 {
				t.Errorf("Source = %q, want tier1", res.Source)
			}
		})
	}

	if spy.calls.Load() != 0 {
		t.Fatalf("Tier 2 judge was called %d times on clear Tier 1 outcomes, want 0", spy.calls.Load())
	}
}

func TestEngineInvokesJevOnAmbiguousPage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"model": "jev-1.14.0",
			"answers": {
				"verdict": {
					"choice": "pass",
					"confidence": 0.91
				},
				"is_blocked_or_challenge": {
					"noul": false
				}
			}
		}`))
	}))
	defer srv.Close()

	judge, err := NewJevJudge(JevConfig{
		APIKey:  "ts_test_key",
		Model:   "jev-1.14.0",
		BaseURL: srv.URL,
	})
	if err != nil {
		t.Fatalf("NewJevJudge error: %v", err)
	}

	engine := NewEngine(judge)
	res := engine.Evaluate(context.Background(), Input{
		TargetURL:         "https://minimal.example.com/",
		FinalURL:          "https://minimal.example.com/",
		HTTPStatus:        200,
		Title:             "Minimal Site",
		ContentType:       "text/html",
		BodyBytes:         700,
		VisibleTextSample: "Welcome to our concise minimalist status page. All systems operational.",
	})

	if res.Verdict != VerdictPass {
		t.Errorf("Verdict = %q, want pass", res.Verdict)
	}
	if res.Source != SourceTier2Jev {
		t.Errorf("Source = %q, want tier2_jev", res.Source)
	}
	if res.Reason != "jev_classified_pass" {
		t.Errorf("Reason = %q, want jev_classified_pass", res.Reason)
	}
	if res.JudgeModel == nil || *res.JudgeModel != "jev-1.14.0" {
		t.Errorf("JudgeModel = %v, want jev-1.14.0", res.JudgeModel)
	}
	if res.Confidence == nil || *res.Confidence != 0.91 {
		t.Errorf("Confidence = %v, want 0.91", res.Confidence)
	}
}

func TestEngineFallbackOnJevTimeoutAndBudgetExhaustion(t *testing.T) {
	t.Run("timeout falls back to tier1_fallback", func(t *testing.T) {
		unblock := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-unblock:
			case <-r.Context().Done():
			}
		}))
		defer func() {
			close(unblock)
			srv.Close()
		}()

		judge, err := NewJevJudge(JevConfig{
			APIKey:  "ts_test_key",
			Model:   "jev-1.14.0",
			BaseURL: srv.URL,
			Timeout: 80 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("NewJevJudge error: %v", err)
		}

		engine := NewEngine(judge)
		res := engine.Evaluate(context.Background(), Input{
			TargetURL:         "https://spa.example.com/",
			HTTPStatus:        200,
			Title:             "App",
			ContentType:       "text/html",
			BodyBytes:         800,
			VisibleTextSample: "Loading...",
		})

		if res.Verdict != VerdictBlocked {
			t.Errorf("Verdict = %q, want blocked fallback", res.Verdict)
		}
		if res.Source != SourceTier1Fallback {
			t.Errorf("Source = %q, want tier1_fallback", res.Source)
		}
		if res.Reason != "thin_content_ambiguous" {
			t.Errorf("Reason = %q, want thin_content_ambiguous", res.Reason)
		}
		if res.JudgeModel != nil || res.Confidence != nil {
			t.Errorf("JudgeModel/Confidence must be nil on fallback")
		}
	})

	t.Run("daily cap exceeded falls back to tier1_fallback", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"answers":{"verdict":{"choice":"pass","confidence":0.88}}}`))
		}))
		defer srv.Close()

		judge, err := NewJevJudge(JevConfig{
			APIKey:   "ts_test_key",
			Model:    "jev-1.14.0",
			BaseURL:  srv.URL,
			DailyCap: 1,
		})
		if err != nil {
			t.Fatalf("NewJevJudge error: %v", err)
		}

		engine := NewEngine(judge)
		ambiguousInput := Input{
			TargetURL:         "https://spa.example.com/",
			HTTPStatus:        200,
			Title:             "App",
			ContentType:       "text/html",
			BodyBytes:         800,
			VisibleTextSample: "Loading...",
		}

		first := engine.Evaluate(context.Background(), ambiguousInput)
		if first.Source != SourceTier2Jev || first.Verdict != VerdictPass {
			t.Fatalf("first call = (%q, %q), want (tier2_jev, pass)", first.Source, first.Verdict)
		}

		second := engine.Evaluate(context.Background(), ambiguousInput)
		if second.Source != SourceTier1Fallback || second.Verdict != VerdictBlocked {
			t.Fatalf("second call = (%q, %q), want (tier1_fallback, blocked)", second.Source, second.Verdict)
		}
		if second.JudgeModel != nil || second.Confidence != nil {
			t.Errorf("second call JudgeModel/Confidence must be nil on fallback")
		}
	})
}

func TestEngineVerifiedRichMediaLowConfidenceThreshold(t *testing.T) {
	richWebP := makeRichPopulatedWebP(t)
	blankWebP := makeBlankWhiteWebP(t)

	newEngineWithDecision := func(decision JudgeDecision) *Engine {
		return NewEngine(&spyJudge{decision: decision})
	}

	galleryText := "Skip to content Log in Sign up Architecture Drawing Gothic Portfolio Aesthetic Sketch Landscape Facade Interior Poster Model Ideas like this Modernist facade brutalist concrete courtyard gallery"
	if utf8.RuneCountInString(galleryText) < 120 {
		t.Fatalf("test fixture too short: %d", utf8.RuneCountInString(galleryText))
	}

	t.Run("verified rich-media gallery with moderate Jev pass confidence passes", func(t *testing.T) {
		conf := 0.45
		notBlocked := false
		eng := newEngineWithDecision(JudgeDecision{
			Verdict:              VerdictPass,
			Reason:               "jev_classified_pass",
			Model:                "jev-test",
			Confidence:           &conf,
			HasConfidence:        true,
			IsBlockedOrChallenge: &notBlocked,
		})
		res := eng.Evaluate(context.Background(), Input{
			TargetURL:             "https://gallery.example.com/ideas/architecture/",
			FinalURL:              "https://gallery.example.com/ideas/architecture/",
			HTTPStatus:            200,
			Title:                 "Architecture",
			ContentType:           "text/html",
			BodyBytes:             1_450_000,
			VisibleTextSample:     galleryText,
			VisibleTextChars:      378,
			VisibleTextIsRendered: true,
			ContenderKind:         "browser",
			ScreenshotBytes:       richWebP,
		})
		if res.Verdict != VerdictPass || res.Reason != "jev_classified_pass" || res.EvidenceQuality != EvidenceVerified {
			t.Fatalf("got (%q, %q, %q), want (pass, jev_classified_pass, verified)", res.Verdict, res.Reason, res.EvidenceQuality)
		}
	})

	t.Run("verified rich-media gallery with very low confidence still overrides to blocked", func(t *testing.T) {
		conf := 0.25
		notBlocked := false
		eng := newEngineWithDecision(JudgeDecision{
			Verdict:              VerdictPass,
			Reason:               "jev_classified_pass",
			Model:                "jev-test",
			Confidence:           &conf,
			HasConfidence:        true,
			IsBlockedOrChallenge: &notBlocked,
		})
		res := eng.Evaluate(context.Background(), Input{
			TargetURL:             "https://gallery.example.com/ideas/architecture/",
			HTTPStatus:            200,
			Title:                 "Architecture",
			ContentType:           "text/html",
			BodyBytes:             1_450_000,
			VisibleTextSample:     galleryText,
			VisibleTextChars:      378,
			VisibleTextIsRendered: true,
			ContenderKind:         "browser",
			ScreenshotBytes:       richWebP,
		})
		if res.Verdict != VerdictBlocked || res.Reason != "jev_low_confidence_override" {
			t.Fatalf("got (%q, %q), want (blocked, jev_low_confidence_override)", res.Verdict, res.Reason)
		}
	})

	t.Run("small broken shell with verified screenshot still overrides to blocked", func(t *testing.T) {
		conf := 0.38
		notBlocked := false
		eng := newEngineWithDecision(JudgeDecision{
			Verdict:              VerdictPass,
			Reason:               "jev_classified_pass",
			Model:                "jev-test",
			Confidence:           &conf,
			HasConfidence:        true,
			IsBlockedOrChallenge: &notBlocked,
		})
		res := eng.Evaluate(context.Background(), Input{
			TargetURL:             "https://auctions.example.com/tx",
			HTTPStatus:            200,
			Title:                 "Foreclosure Auctions in Texas",
			ContentType:           "text/html",
			BodyBytes:             52_815,
			VisibleTextSample:     "Save Clear Map - Properties Sort:Recommended",
			VisibleTextChars:      44,
			VisibleTextIsRendered: true,
			ContenderKind:         "browser",
			ScreenshotBytes:       richWebP,
		})
		if res.Verdict != VerdictBlocked || res.Reason != "jev_low_confidence_override" {
			t.Fatalf("got (%q, %q), want (blocked, jev_low_confidence_override)", res.Verdict, res.Reason)
		}
	})

	t.Run("large page without verified screenshot or with soft-wall signal still requires 0.55 confidence", func(t *testing.T) {
		conf := 0.45
		notBlocked := false
		eng := newEngineWithDecision(JudgeDecision{
			Verdict:              VerdictPass,
			Reason:               "jev_classified_pass",
			Model:                "jev-test",
			Confidence:           &conf,
			HasConfidence:        true,
			IsBlockedOrChallenge: &notBlocked,
		})

		noShot := eng.Evaluate(context.Background(), Input{
			TargetURL:         "https://gallery.example.com/ideas/architecture/",
			HTTPStatus:        200,
			Title:             "Architecture",
			ContentType:       "text/html",
			BodyBytes:         1_450_000,
			VisibleTextSample: galleryText,
			VisibleTextChars:  378,
			ContenderKind:     "http",
		})
		if noShot.Verdict != VerdictBlocked || noShot.Reason != "jev_low_confidence_override" {
			t.Fatalf("no-screenshot got (%q, %q), want (blocked, jev_low_confidence_override)", noShot.Verdict, noShot.Reason)
		}

		blankShot := eng.Evaluate(context.Background(), Input{
			TargetURL:             "https://gallery.example.com/ideas/architecture/",
			HTTPStatus:            200,
			Title:                 "Architecture",
			ContentType:           "text/html",
			BodyBytes:             1_450_000,
			VisibleTextSample:     galleryText,
			VisibleTextChars:      378,
			VisibleTextIsRendered: true,
			ContenderKind:         "browser",
			ScreenshotBytes:       blankWebP,
		})
		if blankShot.Verdict != VerdictBlocked || blankShot.Reason != "evidence_blank_downgraded" {
			t.Fatalf("blank screenshot got (%q, %q), want (blocked, evidence_blank_downgraded)", blankShot.Verdict, blankShot.Reason)
		}

		softWall := eng.Evaluate(context.Background(), Input{
			TargetURL:             "https://gallery.example.com/ideas/architecture/",
			HTTPStatus:            200,
			Title:                 "Architecture",
			ContentType:           "text/html",
			BodyBytes:             1_450_000,
			VisibleTextSample:     "Please sign in to continue viewing Architecture ideas. " + galleryText,
			VisibleTextChars:      420,
			VisibleTextIsRendered: true,
			ContenderKind:         "browser",
			ScreenshotBytes:       richWebP,
		})
		if softWall.Verdict != VerdictBlocked || softWall.Reason != "jev_low_confidence_override" {
			t.Fatalf("soft-wall got (%q, %q), want (blocked, jev_low_confidence_override)", softWall.Verdict, softWall.Reason)
		}
	})
}
