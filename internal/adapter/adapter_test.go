package adapter

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestClientRejectsRedirectsEvenWithCustomHTTPClient(t *testing.T) {
	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/scrape", http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()

	for _, tc := range []struct {
		name   string
		client *Client
	}{
		{
			name:   "default client",
			client: NewClient(nil),
		},
		{
			name: "custom caller-supplied client with permissive CheckRedirect",
			client: NewClient(&http.Client{
				CheckRedirect: func(*http.Request, []*http.Request) error {
					return nil
				},
			}),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.client.Scrape(context.Background(), redirector.URL, ScrapeRequest{
				URL:      "https://example.com/",
				ProxyURL: "http://secretuser:secretpass@proxy.example.com:8000",
			})
			if err == nil {
				t.Fatal("expected redirect error, got nil")
			}
			if !strings.Contains(err.Error(), "redirects are not allowed") {
				t.Errorf("error = %q, want redirect rejection message", err.Error())
			}
			if strings.Contains(err.Error(), "secretuser") || strings.Contains(err.Error(), "secretpass") {
				t.Errorf("error leaked proxy credentials: %q", err.Error())
			}
			if targetHits.Load() != 0 {
				t.Fatalf("redirect target was called %d times, want 0", targetHits.Load())
			}
		})
	}
}

func TestClientNon200OmitsResponseBody(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("echoed proxy=http://secretuser:secretpass@proxy.example.com:8000"))
	}))
	defer ts.Close()

	client := NewClient(ts.Client())
	_, err := client.Scrape(context.Background(), ts.URL, ScrapeRequest{
		URL:      "https://example.com/",
		ProxyURL: "http://secretuser:secretpass@proxy.example.com:8000",
	})
	if err == nil {
		t.Fatal("expected non-200 error, got nil")
	}
	if !strings.Contains(err.Error(), "HTTP 502") {
		t.Errorf("error = %q, want HTTP 502", err.Error())
	}
	if strings.Contains(err.Error(), "secretuser") || strings.Contains(err.Error(), "secretpass") || strings.Contains(err.Error(), "echoed") {
		t.Errorf("non-200 error leaked adapter response body: %q", err.Error())
	}
}

type failingReadCloser struct{ err error }

func (f failingReadCloser) Read([]byte) (int, error) { return 0, f.err }
func (f failingReadCloser) Close() error             { return nil }

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestClientStatusCheckedBeforeBodyReadAndReadErrorRedacted(t *testing.T) {
	t.Run("non-200 returns status without reading failing body", func(t *testing.T) {
		client := NewClient(&http.Client{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusInternalServerError,
					Body:       failingReadCloser{err: errors.New("malformed chunk trailer secretpass")},
				}, nil
			}),
		})

		_, err := client.Scrape(context.Background(), "http://127.0.0.1:9001", ScrapeRequest{
			URL: "https://example.com/",
		})
		if err == nil || !strings.Contains(err.Error(), "HTTP 500") {
			t.Fatalf("error = %v, want HTTP 500", err)
		}
		if strings.Contains(err.Error(), "secretpass") || strings.Contains(err.Error(), "trailer") {
			t.Fatalf("non-200 error leaked body read error text: %q", err.Error())
		}
	})

	t.Run("200 body read failure omits underlying adapter text", func(t *testing.T) {
		client := NewClient(&http.Client{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       failingReadCloser{err: errors.New("malformed chunk trailer secretpass")},
				}, nil
			}),
		})

		_, err := client.Scrape(context.Background(), "http://127.0.0.1:9001", ScrapeRequest{
			URL: "https://example.com/",
		})
		if err == nil {
			t.Fatal("expected body read error, got nil")
		}
		if strings.Contains(err.Error(), "secretpass") || strings.Contains(err.Error(), "trailer") {
			t.Fatalf("200 body read error leaked raw text: %q", err.Error())
		}
	})
}

func TestClientHealthInfoAndNormalizeToolVersion(t *testing.T) {
	if got := NormalizeToolVersion(" v1.65.2\n"); got != "1.65.2" {
		t.Fatalf("NormalizeToolVersion = %q, want 1.65.2", got)
	}
	if got := NormalizeToolVersion("V0.6.5"); got != "0.6.5" {
		t.Fatalf("NormalizeToolVersion = %q, want 0.6.5", got)
	}
	if got := NormalizeToolVersion("   "); got != "" {
		t.Fatalf("NormalizeToolVersion(blank) = %q, want empty", got)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","adapter":"playwright","tool_version":"v1.65.2"}`))
	}))
	defer srv.Close()

	client := NewClient(nil)
	info, err := client.HealthInfo(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("HealthInfo: %v", err)
	}
	if info.Status != "ok" || info.Adapter != "playwright" || info.ToolVersion != "1.65.2" {
		t.Fatalf("HealthInfo = %+v, want status=ok adapter=playwright tool_version=1.65.2", info)
	}
}
