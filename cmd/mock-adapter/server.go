package main

import (
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/proxierhq/open-scraping-benchmark/internal/adapter"
)

const (
	defaultMockMinDelay = 80 * time.Millisecond
	defaultMockMaxDelay = 240 * time.Millisecond

	// Minimal valid 1x1 WebP image (44 bytes: RIFF + WEBP + VP8 keyframe).
	sampleWebPB64 = "UklGRiQAAABXRUJQVlA4IBgAAAAwAQCdASoBAAEAAwA0JaQAA3AA/vuUAAA="
)

var defaultCgroupPaths = []string{
	"/sys/fs/cgroup/memory.current",
	"/sys/fs/cgroup/memory/memory.usage_in_bytes",
}

// MockOptions configures deterministic delay bounds and cgroup memory sampling paths.
type MockOptions struct {
	MinDelay          time.Duration
	MaxDelay          time.Duration
	CgroupMemoryPaths []string
}

// MockServer implements the adapter HTTP contract with concurrency = 1.
type MockServer struct {
	mu          sync.Mutex
	minDelay    time.Duration
	maxDelay    time.Duration
	cgroupPaths []string
}

// NewMockServer constructs a MockServer with sensible defaults.
func NewMockServer(opts MockOptions) *MockServer {
	minDelay := opts.MinDelay
	maxDelay := opts.MaxDelay
	if minDelay <= 0 {
		minDelay = defaultMockMinDelay
	}
	if maxDelay < minDelay {
		maxDelay = minDelay
	}
	if opts.MinDelay == 0 && opts.MaxDelay == 0 {
		minDelay = defaultMockMinDelay
		maxDelay = defaultMockMaxDelay
	}

	paths := opts.CgroupMemoryPaths
	if len(paths) == 0 {
		paths = defaultCgroupPaths
	}

	return &MockServer{
		minDelay:    minDelay,
		maxDelay:    maxDelay,
		cgroupPaths: paths,
	}
}

// Handler returns the HTTP handler serving GET /healthz and POST /scrape.
func (s *MockServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{
			"status":  "ok",
			"adapter": "mock",
		})
	})
	mux.HandleFunc("POST /scrape", s.handleScrape)
	return mux
}

func (s *MockServer) handleScrape(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed to read request body"})
		return
	}

	var req adapter.ScrapeRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json request body"})
		return
	}

	parsedURL, err := url.Parse(strings.TrimSpace(req.URL))
	if err != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Host == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "valid http or https url is required"})
		return
	}

	// Enforce concurrency = 1 active attempt per adapter container.
	s.mu.Lock()
	defer s.mu.Unlock()

	start := time.Now()
	peakBytes, scope := s.sampleMemoryBytes()

	delay := s.deterministicDelay(parsedURL.String())
	timeout := time.Duration(req.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = time.Duration(adapter.DefaultTimeoutMS) * time.Millisecond
	}

	timedOut := false
	effectiveWait := delay
	if timeout < delay {
		effectiveWait = timeout
		timedOut = true
	}

	timer := time.NewTimer(effectiveWait)
	defer timer.Stop()

	select {
	case <-r.Context().Done():
		writeJSON(w, http.StatusRequestTimeout, map[string]string{"error": "request canceled"})
		return
	case <-timer.C:
	}

	if afterBytes, afterScope := s.sampleMemoryBytes(); afterBytes > peakBytes {
		peakBytes = afterBytes
		scope = afterScope
	}

	timingMS := int(time.Since(start).Milliseconds())
	if timingMS < 1 {
		timingMS = 1
	}

	peakMB := math.Round((float64(peakBytes)/(1024.0*1024.0))*100) / 100

	if timedOut {
		writeJSON(w, http.StatusOK, adapter.ScrapeResponse{
			HTTPStatus:    0,
			FinalURL:      parsedURL.String(),
			HeadersSubset: map[string]string{},
			TimingMS:      timingMS,
			PeakMemoryMB:  &peakMB,
			MemoryScope:   scope,
			ErrorKind:     "timeout",
			ErrorMessage:  fmt.Sprintf("mock scrape exceeded timeout_ms=%d", req.TimeoutMS),
		})
		return
	}

	host := parsedURL.Hostname()
	bodyBytes := deterministicBodyBytes(parsedURL.String())
	resp := adapter.ScrapeResponse{
		HTTPStatus:        http.StatusOK,
		FinalURL:          parsedURL.String(),
		Title:             fmt.Sprintf("%s — Mock Benchmark Page", host),
		ContentType:       "text/html; charset=utf-8",
		BodyBytes:         bodyBytes,
		VisibleTextSample: fmt.Sprintf("Mock deterministic content rendered for %s.", host),
		HeadersSubset: map[string]string{
			"content-type": "text/html; charset=utf-8",
			"server":       "mock-adapter",
		},
		TimingMS:     timingMS,
		PeakMemoryMB: &peakMB,
		MemoryScope:  scope,
		ErrorKind:    "",
		ErrorMessage: "",
	}
	if req.CaptureScreenshot {
		resp.ScreenshotWebPB64 = sampleWebPB64
	}

	writeJSON(w, http.StatusOK, resp)
}

func (s *MockServer) deterministicDelay(targetURL string) time.Duration {
	spread := s.maxDelay - s.minDelay
	if spread <= 0 {
		return s.minDelay
	}
	h := fnv.New64a()
	_, _ = h.Write([]byte(targetURL))
	offset := time.Duration(h.Sum64() % uint64(spread+1))
	return s.minDelay + offset
}

func deterministicBodyBytes(targetURL string) int64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte("body:" + targetURL))
	return 16384 + int64(h.Sum64()%65536)
}

// sampleMemoryBytes reads Linux cgroup memory usage first, falling back safely
// to Go runtime memory stats when cgroup files are unavailable.
func (s *MockServer) sampleMemoryBytes() (uint64, string) {
	for _, p := range s.cgroupPaths {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		trimmed := strings.TrimSpace(string(data))
		if trimmed == "" || trimmed == "max" {
			continue
		}
		if parsed, err := strconv.ParseUint(trimmed, 10, 64); err == nil && parsed > 0 {
			return parsed, adapter.DefaultMemoryScope
		}
	}

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	bytes := ms.Sys
	if bytes == 0 {
		bytes = ms.Alloc
	}
	if bytes == 0 {
		bytes = 1024 * 1024
	}
	return bytes, "process_fallback"
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
