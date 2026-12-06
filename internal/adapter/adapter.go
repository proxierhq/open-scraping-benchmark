package adapter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/proxierhq/open-scraping-benchmark/internal/config"
)

const (
	DefaultTimeoutMS      = 30000
	DefaultMemoryScope    = "container_cgroup"
	maxResponseBodyBytes  = 16 << 20 // 16 MiB safety bound for response JSON + optional WebP
)

// ScrapeRequest defines the POST /scrape request contract sent to adapter containers.
type ScrapeRequest struct {
	URL               string `json:"url"`
	ProxyURL          string `json:"proxy_url,omitempty"`
	TimeoutMS         int    `json:"timeout_ms"`
	CaptureScreenshot bool   `json:"capture_screenshot"`
}

// ScrapeResponse defines the POST /scrape response contract returned by adapter containers.
// ScreenshotWebPB64 is optional (empty for HTTP-only and screenshot-less engines).
type ScrapeResponse struct {
	HTTPStatus        int               `json:"http_status"`
	FinalURL          string            `json:"final_url"`
	Title             string            `json:"title"`
	ContentType       string            `json:"content_type"`
	BodyBytes         int64             `json:"body_bytes"`
	VisibleTextSample string            `json:"visible_text_sample"`
	HeadersSubset     map[string]string `json:"headers_subset"`
	TimingMS          int               `json:"timing_ms"`
	PeakMemoryMB      *float64          `json:"peak_memory_mb,omitempty"`
	MemoryScope       string            `json:"memory_scope"`
	ErrorKind         string            `json:"error_kind"`
	ErrorMessage      string            `json:"error_message"`
	ScreenshotWebPB64 string            `json:"screenshot_webp_b64,omitempty"`
}

// Client invokes adapter HTTP endpoints over the private container network.
type Client struct {
	httpClient *http.Client
}

// NewClient constructs an adapter HTTP client that always rejects HTTP redirects
// so POST /scrape payloads (including proxy credentials) are never replayed to
// another host. If httpClient is nil, a default client with a 60s timeout is used.
func NewClient(httpClient *http.Client) *Client {
	var cloned http.Client
	if httpClient == nil {
		cloned = http.Client{
			Timeout: 60 * time.Second,
		}
	} else {
		cloned = *httpClient
	}
	cloned.CheckRedirect = func(*http.Request, []*http.Request) error {
		return errors.New("adapter redirects are not allowed")
	}
	return &Client{httpClient: &cloned}
}

// Health verifies an adapter's GET /healthz endpoint responds with 200 OK.
func (c *Client) Health(ctx context.Context, baseURL string) error {
	endpoint := strings.TrimRight(strings.TrimSpace(baseURL), "/") + "/healthz"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return fmt.Errorf("build adapter health request: %w", err)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("adapter health check failed: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("adapter health check returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// Scrape sends a POST /scrape request to the adapter and parses its response.
// Missing or empty screenshot_webp_b64 is treated as valid and optional.
func (c *Client) Scrape(ctx context.Context, baseURL string, scrapeReq ScrapeRequest) (*ScrapeResponse, error) {
	if strings.TrimSpace(scrapeReq.URL) == "" {
		return nil, errors.New("scrape request url is required")
	}
	if scrapeReq.TimeoutMS <= 0 {
		scrapeReq.TimeoutMS = DefaultTimeoutMS
	}

	payload, err := json.Marshal(scrapeReq)
	if err != nil {
		return nil, fmt.Errorf("marshal scrape request: %w", err)
	}

	endpoint := strings.TrimRight(strings.TrimSpace(baseURL), "/") + "/scrape"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("build scrape request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("adapter scrape request failed (proxy=%s): %w", config.ScrubProxyURL(scrapeReq.ProxyURL), err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("adapter scrape returned HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes+1))
	if err != nil {
		return nil, errors.New("read adapter scrape response body failed")
	}
	if len(body) > maxResponseBodyBytes {
		return nil, fmt.Errorf("adapter scrape response exceeded %d bytes", maxResponseBodyBytes)
	}

	var parsed ScrapeResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("decode adapter scrape response: %w", err)
	}
	if parsed.MemoryScope == "" {
		parsed.MemoryScope = DefaultMemoryScope
	}
	if parsed.HeadersSubset == nil {
		parsed.HeadersSubset = map[string]string{}
	}
	return &parsed, nil
}
