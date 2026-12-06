package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/proxierhq/open-scraping-benchmark/internal/adapter"
)

func TestMockAdapterContractAndOptionalScreenshot(t *testing.T) {
	cgroupFile := filepath.Join(t.TempDir(), "memory.current")
	if err := os.WriteFile(cgroupFile, []byte("268435456\n"), 0o600); err != nil {
		t.Fatalf("write fake cgroup file: %v", err)
	}

	mock := NewMockServer(MockOptions{
		MinDelay:          15 * time.Millisecond,
		MaxDelay:          25 * time.Millisecond,
		CgroupMemoryPaths: []string{cgroupFile},
	})
	ts := httptest.NewServer(mock.Handler())
	defer ts.Close()

	client := adapter.NewClient(ts.Client())
	ctx := context.Background()

	if err := client.Health(ctx, ts.URL); err != nil {
		t.Fatalf("Health() failed: %v", err)
	}

	t.Run("without screenshot succeeds and omits screenshot_webp_b64", func(t *testing.T) {
		resp, err := client.Scrape(ctx, ts.URL, adapter.ScrapeRequest{
			URL:               "https://example.com/product",
			TimeoutMS:         5000,
			CaptureScreenshot: false,
		})
		if err != nil {
			t.Fatalf("Scrape() failed: %v", err)
		}
		if resp.HTTPStatus != 200 {
			t.Errorf("HTTPStatus = %d, want 200", resp.HTTPStatus)
		}
		if resp.FinalURL != "https://example.com/product" {
			t.Errorf("FinalURL = %q, want https://example.com/product", resp.FinalURL)
		}
		if resp.TimingMS < 15 {
			t.Errorf("TimingMS = %d, expected >= 15", resp.TimingMS)
		}
		if resp.PeakMemoryMB == nil || *resp.PeakMemoryMB != 256.0 {
			t.Errorf("PeakMemoryMB = %v, want 256.0 from cgroup file", resp.PeakMemoryMB)
		}
		if resp.MemoryScope != adapter.DefaultMemoryScope {
			t.Errorf("MemoryScope = %q, want %q", resp.MemoryScope, adapter.DefaultMemoryScope)
		}
		if resp.ScreenshotWebPB64 != "" {
			t.Errorf("ScreenshotWebPB64 should be empty when capture_screenshot=false")
		}
	})

	t.Run("with screenshot returns valid base64 WebP payload", func(t *testing.T) {
		resp, err := client.Scrape(ctx, ts.URL, adapter.ScrapeRequest{
			URL:               "https://example.com/product",
			TimeoutMS:         5000,
			CaptureScreenshot: true,
		})
		if err != nil {
			t.Fatalf("Scrape() failed: %v", err)
		}
		if resp.ScreenshotWebPB64 == "" {
			t.Fatal("expected non-empty screenshot_webp_b64 when capture_screenshot=true")
		}
		raw, err := base64.StdEncoding.DecodeString(resp.ScreenshotWebPB64)
		if err != nil {
			t.Fatalf("screenshot_webp_b64 is not valid base64: %v", err)
		}
		if len(raw) < 12 || !bytes.Equal(raw[0:4], []byte("RIFF")) || !bytes.Equal(raw[8:12], []byte("WEBP")) {
			t.Fatalf("decoded screenshot does not have valid RIFF/WEBP header: %x", raw)
		}
	})

	t.Run("safe fallback when cgroup path is missing", func(t *testing.T) {
		fallbackMock := NewMockServer(MockOptions{
			MinDelay:          5 * time.Millisecond,
			MaxDelay:          5 * time.Millisecond,
			CgroupMemoryPaths: []string{filepath.Join(t.TempDir(), "does-not-exist")},
		})
		fts := httptest.NewServer(fallbackMock.Handler())
		defer fts.Close()

		resp, err := adapter.NewClient(fts.Client()).Scrape(ctx, fts.URL, adapter.ScrapeRequest{
			URL:       "https://example.org/",
			TimeoutMS: 5000,
		})
		if err != nil {
			t.Fatalf("Scrape() with fallback memory failed: %v", err)
		}
		if resp.PeakMemoryMB == nil || *resp.PeakMemoryMB <= 0 {
			t.Errorf("PeakMemoryMB = %v, want positive fallback value", resp.PeakMemoryMB)
		}
		if resp.MemoryScope != "process_fallback" {
			t.Errorf("MemoryScope = %q, want process_fallback", resp.MemoryScope)
		}
	})
}

func TestMockAdapterConcurrencyOne(t *testing.T) {
	const delay = 45 * time.Millisecond
	mock := NewMockServer(MockOptions{
		MinDelay: delay,
		MaxDelay: delay,
	})
	ts := httptest.NewServer(mock.Handler())
	defer ts.Close()

	client := adapter.NewClient(ts.Client())

	start := time.Now()
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := client.Scrape(context.Background(), ts.URL, adapter.ScrapeRequest{
				URL:       "https://example.com/concurrency-test",
				TimeoutMS: 5000,
			})
			if err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Fatalf("concurrent Scrape() failed: %v", err)
	}

	elapsed := time.Since(start)
	if elapsed < 2*delay-5*time.Millisecond {
		t.Fatalf("expected serialized concurrency=1 execution >= %v, got %v", 2*delay, elapsed)
	}
}
