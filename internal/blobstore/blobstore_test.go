package blobstore

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func makeValidWebP(payloadSize int) []byte {
	if payloadSize < 12 {
		payloadSize = 12
	}
	buf := make([]byte, payloadSize)
	copy(buf[0:4], "RIFF")
	copy(buf[4:8], []byte{0x04, 0x00, 0x00, 0x00})
	copy(buf[8:12], "WEBP")
	for i := 12; i < payloadSize; i++ {
		buf[i] = byte(i % 251)
	}
	return buf
}

func TestLocalNVMeStorePutGetDeleteRoundTrip(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	store, err := NewLocalNVMeStore(dir)
	if err != nil {
		t.Fatalf("NewLocalNVMeStore: %v", err)
	}

	want := makeValidWebP(1024)
	id, err := store.PutWebP(ctx, want)
	if err != nil {
		t.Fatalf("PutWebP: %v", err)
	}
	if !IsValidID(id) {
		t.Fatalf("generated ID %q is not a valid 32-char lowercase hex ID", id)
	}

	// Verify file exists with 0600 permissions and no temp files remain.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != id+".webp" {
		t.Fatalf("unexpected directory entries: %+v", entries)
	}
	info, err := os.Stat(filepath.Join(dir, id+".webp"))
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("file permissions = %o, want 0600", perm)
	}

	got, err := store.GetWebP(ctx, id)
	if err != nil {
		t.Fatalf("GetWebP: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("GetWebP bytes mismatch (len %d vs %d)", len(got), len(want))
	}

	if err := store.Delete(ctx, id); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := store.GetWebP(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetWebP after Delete error = %v, want ErrNotFound", err)
	}
	if err := store.Delete(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second Delete error = %v, want ErrNotFound", err)
	}
}

func TestLocalNVMeStoreRejectsInvalidWebPAndOversize(t *testing.T) {
	ctx := context.Background()
	store, err := NewLocalNVMeStore(t.TempDir(), WithMaxBytes(64))
	if err != nil {
		t.Fatalf("NewLocalNVMeStore: %v", err)
	}

	invalidPayloads := []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"too short", []byte("RIFF1234WEB")},
		{"png header", []byte("\x89PNG\r\n\x1a\n00000000")},
		{"jpeg header", []byte("\xff\xd8\xff\xe0\x00\x10JFIF0000")},
		{"riff non-webp (wave)", []byte("RIFF\x24\x00\x00\x00WAVEfmt ")},
		{"html document", []byte("<!doctype html><html><body>hi</body></html>")},
	}
	for _, tc := range invalidPayloads {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := store.PutWebP(ctx, tc.data); !errors.Is(err, ErrInvalidWebP) {
				t.Fatalf("PutWebP(%s) error = %v, want ErrInvalidWebP", tc.name, err)
			}
		})
	}

	// Exact cap succeeds; cap+1 fails with ErrTooLarge.
	if _, err := store.PutWebP(ctx, makeValidWebP(64)); err != nil {
		t.Fatalf("PutWebP at exact limit failed: %v", err)
	}
	if _, err := store.PutWebP(ctx, makeValidWebP(65)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("PutWebP above limit error = %v, want ErrTooLarge", err)
	}
}

func TestLocalNVMeStoreRejectsPathTraversalAndMalformedIDs(t *testing.T) {
	ctx := context.Background()
	store, err := NewLocalNVMeStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalNVMeStore: %v", err)
	}

	badIDs := []string{
		"",
		"../etc/passwd",
		"..\\etc\\passwd",
		"../../../../etc/passwd",
		"0123456789abcdef0123456789abcde",   // 31 chars (too short)
		"0123456789abcdef0123456789abcdef0", // 33 chars (too long)
		"0123456789ABCDEF0123456789abcdef",  // uppercase hex rejected
		"0123456789abcdef0123456789abcdeg",  // non-hex char 'g'
		"0123456789abcdef0123456789abcdef.webp",
		"0123456789abcdef/123456789abcdef",
		"0123456789abcdef\x00123456789abcdef",
	}

	for _, id := range badIDs {
		if _, err := store.GetWebP(ctx, id); !errors.Is(err, ErrInvalidID) {
			t.Errorf("GetWebP(%q) error = %v, want ErrInvalidID", id, err)
		}
		if err := store.Delete(ctx, id); !errors.Is(err, ErrInvalidID) {
			t.Errorf("Delete(%q) error = %v, want ErrInvalidID", id, err)
		}
	}
}

func TestServeScreenshotHandler(t *testing.T) {
	ctx := context.Background()
	store, err := NewLocalNVMeStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalNVMeStore: %v", err)
	}

	payload := makeValidWebP(256)
	id, err := store.PutWebP(ctx, payload)
	if err != nil {
		t.Fatalf("PutWebP: %v", err)
	}

	mux := http.NewServeMux()
	mux.Handle("GET /api/v1/screenshots/{id}", ServeScreenshotHandler(store))
	mux.Handle("HEAD /api/v1/screenshots/{id}", ServeScreenshotHandler(store))

	// Use httptest.NewServer (binds strictly to 127.0.0.1).
	srv := httptest.NewServer(mux)
	defer srv.Close()

	for _, suffix := range []string{"", ".webp"} {
		t.Run("get_valid"+suffix, func(t *testing.T) {
			resp, err := srv.Client().Get(srv.URL + "/api/v1/screenshots/" + id + suffix)
			if err != nil {
				t.Fatalf("GET screenshot: %v", err)
			}
			defer resp.Body.Close()

			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200", resp.StatusCode)
			}
			if got := resp.Header.Get("Content-Type"); got != "image/webp" {
				t.Errorf("Content-Type = %q, want image/webp", got)
			}
			if got := resp.Header.Get("X-Robots-Tag"); got != "noindex" {
				t.Errorf("X-Robots-Tag = %q, want noindex", got)
			}
			if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
				t.Errorf("X-Content-Type-Options = %q, want nosniff", got)
			}
			if got := resp.Header.Get("Cache-Control"); got != "private, max-age=3600" {
				t.Errorf("Cache-Control = %q, want private, max-age=3600", got)
			}
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatalf("ReadAll: %v", err)
			}
			if !bytes.Equal(body, payload) {
				t.Fatalf("response body mismatch")
			}
		})
	}

	t.Run("head returns headers without body", func(t *testing.T) {
		resp, err := srv.Client().Head(srv.URL + "/api/v1/screenshots/" + id + ".webp")
		if err != nil {
			t.Fatalf("HEAD screenshot: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("HEAD status = %d, want 200", resp.StatusCode)
		}
		if got := resp.Header.Get("X-Robots-Tag"); got != "noindex" {
			t.Errorf("HEAD X-Robots-Tag = %q, want noindex", got)
		}
		body, _ := io.ReadAll(resp.Body)
		if len(body) != 0 {
			t.Fatalf("HEAD returned %d body bytes, want 0", len(body))
		}
	})

	t.Run("invalid and missing IDs return 404", func(t *testing.T) {
		handler := ServeScreenshotHandler(store)
		paths := []string{
			"/api/v1/screenshots/00000000000000000000000000000000.webp", // valid format, missing
			"/api/v1/screenshots/../etc/passwd",
			"/api/v1/screenshots/" + strings.ToUpper(id) + ".webp",
			"/api/v1/screenshots/" + id + ".webp.webp",
			"/api/v1/screenshots/short.webp",
			"/api/v1/screenshots/..%2fetc%2fpasswd",
		}
		for _, p := range paths {
			req := httptest.NewRequest(http.MethodGet, p, nil)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusNotFound {
				t.Errorf("GET %q status = %d, want 404", p, rec.Code)
			}
		}
	})

	t.Run("non-GET/HEAD method returns 405", func(t *testing.T) {
		handler := ServeScreenshotHandler(store)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/screenshots/"+id+".webp", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("POST status = %d, want 405", rec.Code)
		}
	})
}

type fakeAttemptRecord struct {
	attemptID    int64
	screenshotID string
	expiresAt    time.Time
	pinned       bool
}

type fakeExpiredStore struct {
	mu      sync.Mutex
	records map[int64]*fakeAttemptRecord
	sweeps  int
}

func (s *fakeExpiredStore) ListExpiredUnpinned(_ context.Context, now time.Time, limit int) ([]ExpiredScreenshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweeps++

	var out []ExpiredScreenshot
	for _, rec := range s.records {
		if rec.screenshotID == "" || rec.pinned {
			continue
		}
		if !rec.expiresAt.After(now) {
			out = append(out, ExpiredScreenshot{
				AttemptID:    rec.attemptID,
				ScreenshotID: rec.screenshotID,
			})
			if limit > 0 && len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

func (s *fakeExpiredStore) ClearScreenshotID(_ context.Context, attemptID int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rec, ok := s.records[attemptID]; ok {
		rec.screenshotID = ""
	}
	return nil
}

func TestJanitorSweepOncePurgesExpiredUnpinnedAndPreservesPinned(t *testing.T) {
	ctx := context.Background()
	blobs, err := NewLocalNVMeStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalNVMeStore: %v", err)
	}

	expiredID1, err := blobs.PutWebP(ctx, makeValidWebP(128))
	if err != nil {
		t.Fatalf("PutWebP expired1: %v", err)
	}
	expiredID2, err := blobs.PutWebP(ctx, makeValidWebP(128))
	if err != nil {
		t.Fatalf("PutWebP expired2: %v", err)
	}
	pinnedID, err := blobs.PutWebP(ctx, makeValidWebP(128))
	if err != nil {
		t.Fatalf("PutWebP pinned: %v", err)
	}
	activeID, err := blobs.PutWebP(ctx, makeValidWebP(128))
	if err != nil {
		t.Fatalf("PutWebP active: %v", err)
	}

	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	missingID := "abcdef0123456789abcdef0123456789"

	records := &fakeExpiredStore{
		records: map[int64]*fakeAttemptRecord{
			1: {attemptID: 1, screenshotID: expiredID1, expiresAt: now.Add(-1 * time.Hour), pinned: false},
			2: {attemptID: 2, screenshotID: expiredID2, expiresAt: now, pinned: false},
			3: {attemptID: 3, screenshotID: missingID, expiresAt: now.Add(-2 * time.Hour), pinned: false},
			4: {attemptID: 4, screenshotID: pinnedID, expiresAt: now.Add(-48 * time.Hour), pinned: true},
			5: {attemptID: 5, screenshotID: activeID, expiresAt: now.Add(24 * time.Hour), pinned: false},
		},
	}

	// Use batchSize=2 to exercise multi-batch draining as well.
	janitor, err := NewJanitor(blobs, records, WithBatchSize(2))
	if err != nil {
		t.Fatalf("NewJanitor: %v", err)
	}

	res, err := janitor.SweepOnce(ctx, now)
	if err != nil {
		t.Fatalf("SweepOnce unexpected error: %v", err)
	}
	if res.Scanned != 3 || res.Deleted != 2 || res.Missing != 1 || res.Cleared != 3 || res.Failed != 0 {
		t.Fatalf("SweepResult = %+v, want {Scanned:3 Deleted:2 Missing:1 Cleared:3 Failed:0}", res)
	}

	// Expired unpinned blobs must be gone and DB screenshot_id cleared.
	for _, id := range []string{expiredID1, expiredID2} {
		if _, err := blobs.GetWebP(ctx, id); !errors.Is(err, ErrNotFound) {
			t.Errorf("expired blob %s still exists (err=%v)", id, err)
		}
	}
	for _, aid := range []int64{1, 2, 3} {
		if records.records[aid].screenshotID != "" {
			t.Errorf("attempt %d screenshot_id was not cleared", aid)
		}
	}

	// Pinned expired blob and unexpired active blob must remain intact.
	for _, tc := range []struct {
		aid int64
		id  string
	}{
		{4, pinnedID},
		{5, activeID},
	} {
		if _, err := blobs.GetWebP(ctx, tc.id); err != nil {
			t.Errorf("attempt %d blob %s should remain intact, got err: %v", tc.aid, tc.id, err)
		}
		if records.records[tc.aid].screenshotID != tc.id {
			t.Errorf("attempt %d screenshot_id unexpectedly modified: %q", tc.aid, records.records[tc.aid].screenshotID)
		}
	}
}

func TestJanitorRunExitsCleanlyOnContextCancel(t *testing.T) {
	blobs, err := NewLocalNVMeStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalNVMeStore: %v", err)
	}
	records := &fakeExpiredStore{records: map[int64]*fakeAttemptRecord{}}
	janitor, err := NewJanitor(blobs, records)
	if err != nil {
		t.Fatalf("NewJanitor: %v", err)
	}

	if err := janitor.Run(context.Background(), 0); err == nil {
		t.Fatal("expected error for non-positive interval")
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- janitor.Run(ctx, 10*time.Millisecond)
	}()

	time.Sleep(35 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run returned error on cancel: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not exit after context cancellation")
	}

	records.mu.Lock()
	sweeps := records.sweeps
	records.mu.Unlock()
	if sweeps < 2 {
		t.Fatalf("expected at least 2 periodic sweeps, got %d", sweeps)
	}
}
