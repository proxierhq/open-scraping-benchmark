package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/proxierhq/open-scraping-benchmark/internal/metrics"
)

type stubStore struct {
	snap *LeaderboardSnapshot
	err  error
}

func floatPtr(v float64) *float64 { return &v }

func (s stubStore) LatestDailyLeaderboard(_ context.Context) (*LeaderboardSnapshot, error) {
	return s.snap, s.err
}

func TestRequireInternalToken(t *testing.T) {
	tests := []struct {
		name       string
		secret     string
		headerVal  string
		wantStatus int
	}{
		{
			name:       "empty configured secret fails closed even if header matches empty",
			secret:     "",
			headerVal:  "",
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "empty configured secret fails closed with non-empty header",
			secret:     "",
			headerVal:  "anything",
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "missing header rejected",
			secret:     "super-secret-token-value",
			headerVal:  "",
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "wrong token rejected",
			secret:     "super-secret-token-value",
			headerVal:  "wrong-token-value",
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "valid token allowed",
			secret:     "super-secret-token-value",
			headerVal:  "super-secret-token-value",
			wantStatus: http.StatusOK,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			handler := NewHandler(ServerOptions{
				InternalAPISecret: tc.secret,
				RunnerLocation:    "EU (Helsinki)",
				JudgeMode:         "none",
			})

			req := httptest.NewRequest(http.MethodGet, "/internal/v1/health", nil)
			if tc.headerVal != "" {
				req.Header.Set(InternalTokenHeader, tc.headerVal)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d (body=%s)", rec.Code, tc.wantStatus, rec.Body.String())
			}
		})
	}
}

func TestHealthz(t *testing.T) {
	handler := NewHandler(ServerOptions{})
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var payload map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if payload["status"] != "ok" {
		t.Errorf("status = %q, want ok", payload["status"])
	}
}

func TestLeaderboardEmptyAndPopulated(t *testing.T) {
	t.Run("empty when no completed daily runs exist", func(t *testing.T) {
		handler := NewHandler(ServerOptions{
			RunnerLocation: "EU (Helsinki)",
			JudgeMode:      "none",
			Store:          stubStore{snap: nil},
		})
		req := httptest.NewRequest(http.MethodGet, "/api/v1/leaderboard", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		var resp LeaderboardResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode leaderboard: %v", err)
		}
		if resp.RunID != nil {
			t.Errorf("RunID = %v, want nil", *resp.RunID)
		}
		if resp.RunnerLocation != "EU (Helsinki)" {
			t.Errorf("RunnerLocation = %q, want EU (Helsinki)", resp.RunnerLocation)
		}
		if len(resp.RankingCriteria) != 3 {
			t.Errorf("RankingCriteria len = %d, want 3", len(resp.RankingCriteria))
		}
		if resp.Contenders == nil || len(resp.Contenders) != 0 {
			t.Errorf("Contenders = %#v, want empty non-nil slice", resp.Contenders)
		}
	})

	t.Run("populated and sorted strictly by ranking criteria", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Second)
		memLow := 120.0
		memHigh := 340.0
		handler := NewHandler(ServerOptions{
			RunnerLocation: "EU (Helsinki)",
			JudgeMode:      "none",
			Store: stubStore{
				snap: &LeaderboardSnapshot{
					RunID:          "11111111-1111-1111-1111-111111111111",
					RunnerLocation: "EU (Helsinki)",
					JudgeMode:      "none",
					CompletedAt:    &now,
					Entries: []LeaderboardEntry{
						{
							ContenderRollup: metrics.ContenderRollup{
								ContenderSlug: "slower-high-mem",
								SuccessRate:   90.0,
								LatencyP50MS:  floatPtr(1200),
								MemoryP50MB:   &memHigh,
							},
						},
						{
							ContenderRollup: metrics.ContenderRollup{
								ContenderSlug: "fast-low-mem",
								SuccessRate:   90.0,
								LatencyP50MS:  floatPtr(1200),
								MemoryP50MB:   &memLow,
							},
						},
						{
							ContenderRollup: metrics.ContenderRollup{
								ContenderSlug: "top-success",
								SuccessRate:   95.0,
								LatencyP50MS:  floatPtr(2500),
								MemoryP50MB:   nil,
							},
						},
					},
				},
			},
		})

		req := httptest.NewRequest(http.MethodGet, "/api/v1/leaderboard", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		var resp LeaderboardResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode leaderboard: %v", err)
		}
		if len(resp.Contenders) != 3 {
			t.Fatalf("got %d contenders, want 3", len(resp.Contenders))
		}
		gotOrder := []string{
			resp.Contenders[0].ContenderSlug,
			resp.Contenders[1].ContenderSlug,
			resp.Contenders[2].ContenderSlug,
		}
		wantOrder := []string{"top-success", "fast-low-mem", "slower-high-mem"}
		for i := range wantOrder {
			if gotOrder[i] != wantOrder[i] {
				t.Errorf("rank[%d] = %q, want %q (full=%v)", i, gotOrder[i], wantOrder[i], gotOrder)
			}
		}
	})
}
