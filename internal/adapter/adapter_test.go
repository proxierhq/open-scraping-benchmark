package adapter

import (
	"context"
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
