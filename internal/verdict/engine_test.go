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
