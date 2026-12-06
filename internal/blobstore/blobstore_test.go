package blobstore

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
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
	binary.LittleEndian.PutUint32(buf[4:8], uint32(payloadSize-8))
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
	defer store.Close()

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

func TestLocalNVMeStoreRejectsInvalidWebPRIFFSizeAndOversize(t *testing.T) {
	ctx := context.Background()
	store, err := NewLocalNVMeStore(t.TempDir(), WithMaxBytes(64))
	if err != nil {
		t.Fatalf("NewLocalNVMeStore: %v", err)
	}
	defer store.Close()

	// Truncated WebP: RIFF declares 56 bytes (64 total) but only 32 bytes provided.
	truncated := makeValidWebP(64)[:32]

	// Oversized / trailing garbage: RIFF declares 16 bytes (24 total) but 40 bytes provided.
	trailingGarbage := append(makeValidWebP(24), make([]byte, 16)...)

	// Declared RIFF size < 4 (impossible because "WEBP" itself is 4 bytes).
	tooSmallRIFF := make([]byte, 12)
	copy(tooSmallRIFF[0:4], "RIFF")
	binary.LittleEndian.PutUint32(tooSmallRIFF[4:8], 3)
	copy(tooSmallRIFF[8:12], "WEBP")

	// Declared RIFF size = 0xffffffff (max uint32).
	maxUint32RIFF := make([]byte, 16)
	copy(maxUint32RIFF[0:4], "RIFF")
	binary.LittleEndian.PutUint32(maxUint32RIFF[4:8], 0xffffffff)
	copy(maxUint32RIFF[8:12], "WEBP")

	invalidPayloads := []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"too short", []byte("RIFF1234WEB")},
		{"png header", []byte("\x89PNG\r\n\x1a\n00000000")},
		{"jpeg header", []byte("\xff\xd8\xff\xe0\x00\x10JFIF0000")},
		{"riff non-webp (wave)", []byte("RIFF\x08\x00\x00\x00WAVEfmt ")},
		{"html document", []byte("<!doctype html><html><body>hi</body></html>")},
		{"truncated riff payload", truncated},
		{"trailing garbage after riff payload", trailingGarbage},
		{"riff size less than 4", tooSmallRIFF},
		{"riff size uint32 max", maxUint32RIFF},
	}
	for _, tc := range invalidPayloads {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := store.PutWebP(ctx, tc.data); !errors.Is(err, ErrInvalidWebP) {
				t.Fatalf("PutWebP(%s) error = %v, want ErrInvalidWebP", tc.name, err)
			}
		})
	}

	// Minimum 12-byte valid WebP succeeds.
	if _, err := store.PutWebP(ctx, makeValidWebP(12)); err != nil {
		t.Fatalf("PutWebP minimum 12-byte WebP failed: %v", err)
	}
	// Exact cap succeeds; cap+1 fails with ErrTooLarge.
	if _, err := store.PutWebP(ctx, makeValidWebP(64)); err != nil {
		t.Fatalf("PutWebP at exact limit failed: %v", err)
	}
	if _, err := store.PutWebP(ctx, makeValidWebP(65)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("PutWebP above limit error = %v, want ErrTooLarge", err)
	}
}

func TestLocalNVMeStoreOpenRootRejectsSymlinksAndOversizedDiskBlob(t *testing.T) {
	ctx := context.Background()
	outsideDir := t.TempDir()
	baseDir := t.TempDir()

	outsideFile := filepath.Join(outsideDir, "secret.webp")
	if err := os.WriteFile(outsideFile, makeValidWebP(32), 0o600); err != nil {
		t.Fatalf("WriteFile outside: %v", err)
	}

	store, err := NewLocalNVMeStore(baseDir, WithMaxBytes(64))
	if err != nil {
		t.Fatalf("NewLocalNVMeStore: %v", err)
	}
	defer store.Close()

	validID, err := store.PutWebP(ctx, makeValidWebP(32))
	if err != nil {
		t.Fatalf("PutWebP: %v", err)
	}

	// Symlink escaping baseDir must be rejected with ErrNotFound.
	extLinkID := "11111111111111111111111111111111"
	if err := os.Symlink(outsideFile, filepath.Join(baseDir, extLinkID+".webp")); err != nil {
		t.Fatalf("Symlink external: %v", err)
	}
	if _, err := store.GetWebP(ctx, extLinkID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetWebP on external symlink error = %v, want ErrNotFound", err)
	}

	// Internal symlink within baseDir must also be rejected (O_NOFOLLOW).
	intLinkID := "22222222222222222222222222222222"
	if err := os.Symlink(validID+".webp", filepath.Join(baseDir, intLinkID+".webp")); err != nil {
		t.Fatalf("Symlink internal: %v", err)
	}
	if _, err := store.GetWebP(ctx, intLinkID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetWebP on internal symlink error = %v, want ErrNotFound", err)
	}

	// Oversized regular file placed directly on disk must fail with ErrTooLarge.
	oversizeID := "33333333333333333333333333333333"
	if err := os.WriteFile(filepath.Join(baseDir, oversizeID+".webp"), makeValidWebP(128), 0o600); err != nil {
		t.Fatalf("WriteFile oversize: %v", err)
	}
	if _, err := store.GetWebP(ctx, oversizeID); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("GetWebP on oversized disk file error = %v, want ErrTooLarge", err)
	}
}

func TestLocalNVMeStoreRejectsPathTraversalAndMalformedIDs(t *testing.T) {
	ctx := context.Background()
	store, err := NewLocalNVMeStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalNVMeStore: %v", err)
	}
	defer store.Close()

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
	defer store.Close()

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

func TestScreenshotTTLHelpers(t *testing.T) {
	if DefaultDailyScreenshotTTL != 168*time.Hour {
		t.Fatalf("DefaultDailyScreenshotTTL = %v, want 168h", DefaultDailyScreenshotTTL)
	}
	if DefaultLiveScreenshotTTL != 24*time.Hour {
		t.Fatalf("DefaultLiveScreenshotTTL = %v, want 24h", DefaultLiveScreenshotTTL)
	}

	base := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	if got := ScreenshotExpiresAt(base, "daily"); !got.Equal(base.Add(168 * time.Hour)) {
		t.Fatalf("daily expiresAt = %v, want %v", got, base.Add(168*time.Hour))
	}
	if got := ScreenshotExpiresAt(base, "live"); !got.Equal(base.Add(24 * time.Hour)) {
		t.Fatalf("live expiresAt = %v, want %v", got, base.Add(24*time.Hour))
	}
	if got := ScreenshotTTL("unknown"); got != 24*time.Hour {
		t.Fatalf("unknown runType TTL = %v, want 24h", got)
	}
}

type fakeAttemptRecord struct {
	attemptID    int64
	screenshotID string
	expiresAt    time.Time
	pinned       bool
	hasOpenFlag  bool
}

type fakeExpiredStore struct {
	mu           sync.Mutex
	records      map[int64]*fakeAttemptRecord
	pendingDel   map[string]struct{}
	sweeps       int
	failClaimIDs map[int64]error
	onBeforeList func()
	onAfterList  func(items []ExpiredScreenshot)
}

func (s *fakeExpiredStore) ListExpiredUnpinned(_ context.Context, now time.Time, afterAttemptID int64, limit int) ([]ExpiredScreenshot, error) {
	s.mu.Lock()
	if s.onBeforeList != nil {
		s.onBeforeList()
	}
	s.sweeps++

	ids := make([]int64, 0, len(s.records))
	for id := range s.records {
		if id > afterAttemptID {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)

	var out []ExpiredScreenshot
	for _, id := range ids {
		rec := s.records[id]
		if rec.screenshotID == "" || rec.pinned || rec.hasOpenFlag {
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
	afterHook := s.onAfterList
	s.mu.Unlock()

	if afterHook != nil {
		afterHook(out)
	}
	return out, nil
}

func (s *fakeExpiredStore) ClaimExpiredUnpinned(_ context.Context, attemptID int64, screenshotID string, now time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err, fail := s.failClaimIDs[attemptID]; fail && err != nil {
		return false, err
	}

	rec, ok := s.records[attemptID]
	if !ok {
		return false, nil
	}
	// Atomic conditional guard matching Postgres UPDATE semantics:
	// must still match (attemptID, screenshotID), be unpinned, have no open flag, and be expired.
	if rec.screenshotID != screenshotID || rec.pinned || rec.hasOpenFlag || rec.expiresAt.After(now) {
		return false, nil
	}
	rec.screenshotID = ""
	if s.pendingDel == nil {
		s.pendingDel = make(map[string]struct{})
	}
	if screenshotID != "" {
		s.pendingDel[screenshotID] = struct{}{}
	}
	return true, nil
}

func (s *fakeExpiredStore) ListPendingDeletions(_ context.Context, limit int) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	ids := make([]string, 0, len(s.pendingDel))
	for id := range s.pendingDel {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	if limit > 0 && len(ids) > limit {
		ids = ids[:limit]
	}
	return ids, nil
}

func (s *fakeExpiredStore) MarkDeletionCompleted(_ context.Context, screenshotID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.pendingDel, screenshotID)
	return nil
}

func TestJanitorSweepOncePurgesExpiredUnpinnedAndPreservesPinnedAndOpenFlags(t *testing.T) {
	ctx := context.Background()
	blobs, err := NewLocalNVMeStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalNVMeStore: %v", err)
	}
	defer blobs.Close()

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
	openFlagID, err := blobs.PutWebP(ctx, makeValidWebP(128))
	if err != nil {
		t.Fatalf("PutWebP openFlag: %v", err)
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
			5: {attemptID: 5, screenshotID: openFlagID, expiresAt: now.Add(-48 * time.Hour), pinned: false, hasOpenFlag: true},
			6: {attemptID: 6, screenshotID: activeID, expiresAt: now.Add(24 * time.Hour), pinned: false},
		},
	}

	janitor, err := NewJanitor(blobs, records, WithBatchSize(2))
	if err != nil {
		t.Fatalf("NewJanitor: %v", err)
	}

	res, err := janitor.SweepOnce(ctx, now)
	if err != nil {
		t.Fatalf("SweepOnce unexpected error: %v", err)
	}
	if res.Scanned != 3 || res.Cleared != 3 || res.Deleted != 2 || res.Missing != 1 || res.Skipped != 0 || res.Failed != 0 {
		t.Fatalf("SweepResult = %+v, want {Scanned:3 Cleared:3 Deleted:2 Missing:1 Skipped:0 Failed:0}", res)
	}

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

	// Pinned, open-flagged, and unexpired active blobs must remain intact.
	for _, tc := range []struct {
		aid int64
		id  string
	}{
		{4, pinnedID},
		{5, openFlagID},
		{6, activeID},
	} {
		if _, err := blobs.GetWebP(ctx, tc.id); err != nil {
			t.Errorf("attempt %d blob %s should remain intact, got err: %v", tc.aid, tc.id, err)
		}
		if records.records[tc.aid].screenshotID != tc.id {
			t.Errorf("attempt %d screenshot_id unexpectedly modified: %q", tc.aid, records.records[tc.aid].screenshotID)
		}
	}
}

func TestJanitorProtectsPinRaceOpenFlagRaceAndReplacementScreenshot(t *testing.T) {
	ctx := context.Background()
	blobs, err := NewLocalNVMeStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalNVMeStore: %v", err)
	}
	defer blobs.Close()

	pinRaceID, _ := blobs.PutWebP(ctx, makeValidWebP(128))
	openFlagRaceID, _ := blobs.PutWebP(ctx, makeValidWebP(128))
	oldScreenshotID, _ := blobs.PutWebP(ctx, makeValidWebP(128))
	replacementID, _ := blobs.PutWebP(ctx, makeValidWebP(128))
	normalExpiredID, _ := blobs.PutWebP(ctx, makeValidWebP(128))

	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

	records := &fakeExpiredStore{
		records: map[int64]*fakeAttemptRecord{
			10: {attemptID: 10, screenshotID: pinRaceID, expiresAt: now.Add(-time.Hour)},
			11: {attemptID: 11, screenshotID: openFlagRaceID, expiresAt: now.Add(-time.Hour)},
			12: {attemptID: 12, screenshotID: oldScreenshotID, expiresAt: now.Add(-time.Hour)},
			13: {attemptID: 13, screenshotID: normalExpiredID, expiresAt: now.Add(-time.Hour)},
		},
	}

	// Simulate concurrent state mutations occurring right after ListExpiredUnpinned
	// returns, before ClaimExpiredUnpinned executes:
	//  - Attempt 10 gets pinned concurrently
	//  - Attempt 11 receives an open flagged_verdicts row concurrently
	//  - Attempt 12 has its screenshot_id replaced concurrently
	records.onAfterList = func(_ []ExpiredScreenshot) {
		records.mu.Lock()
		defer records.mu.Unlock()
		records.records[10].pinned = true
		records.records[11].hasOpenFlag = true
		records.records[12].screenshotID = replacementID
		records.records[12].expiresAt = now.Add(24 * time.Hour)
	}

	janitor, err := NewJanitor(blobs, records)
	if err != nil {
		t.Fatalf("NewJanitor: %v", err)
	}

	res, err := janitor.SweepOnce(ctx, now)
	if err != nil {
		t.Fatalf("SweepOnce unexpected error: %v", err)
	}
	if res.Scanned != 4 || res.Skipped != 3 || res.Cleared != 1 || res.Deleted != 1 || res.Failed != 0 {
		t.Fatalf("SweepResult = %+v, want {Scanned:4 Cleared:1 Deleted:1 Missing:0 Skipped:3 Failed:0}", res)
	}

	// Concurrently pinned, open-flagged, and replaced screenshots must NOT be deleted or clobbered.
	if _, err := blobs.GetWebP(ctx, pinRaceID); err != nil {
		t.Errorf("pin-raced blob was deleted: %v", err)
	}
	if records.records[10].screenshotID != pinRaceID {
		t.Errorf("pin-raced attempt screenshot_id clobbered: %q", records.records[10].screenshotID)
	}

	if _, err := blobs.GetWebP(ctx, openFlagRaceID); err != nil {
		t.Errorf("open-flag-raced blob was deleted: %v", err)
	}
	if records.records[11].screenshotID != openFlagRaceID {
		t.Errorf("open-flag-raced attempt screenshot_id clobbered: %q", records.records[11].screenshotID)
	}

	if _, err := blobs.GetWebP(ctx, oldScreenshotID); err != nil {
		t.Errorf("replaced attempt's prior blob should not be deleted when claim failed: %v", err)
	}
	if _, err := blobs.GetWebP(ctx, replacementID); err != nil {
		t.Errorf("replacement blob was deleted: %v", err)
	}
	if records.records[12].screenshotID != replacementID {
		t.Errorf("replacement screenshot_id clobbered: %q", records.records[12].screenshotID)
	}

	// Normal expired unpinned screenshot WAS deleted.
	if _, err := blobs.GetWebP(ctx, normalExpiredID); !errors.Is(err, ErrNotFound) {
		t.Errorf("normal expired blob should be deleted, got err=%v", err)
	}
}

func TestJanitorCursorPaginationDoesNotStarveBehindLeadingFailures(t *testing.T) {
	ctx := context.Background()
	blobs, err := NewLocalNVMeStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalNVMeStore: %v", err)
	}
	defer blobs.Close()

	id1, _ := blobs.PutWebP(ctx, makeValidWebP(128))
	id2, _ := blobs.PutWebP(ctx, makeValidWebP(128))
	id3, _ := blobs.PutWebP(ctx, makeValidWebP(128))
	id4, _ := blobs.PutWebP(ctx, makeValidWebP(128))

	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	claimErr := errors.New("transient lock timeout")

	records := &fakeExpiredStore{
		records: map[int64]*fakeAttemptRecord{
			1: {attemptID: 1, screenshotID: id1, expiresAt: now.Add(-time.Hour)},
			2: {attemptID: 2, screenshotID: id2, expiresAt: now.Add(-time.Hour)},
			3: {attemptID: 3, screenshotID: id3, expiresAt: now.Add(-time.Hour)},
			4: {attemptID: 4, screenshotID: id4, expiresAt: now.Add(-time.Hour)},
		},
		// Entire first batch (batchSize=2 -> attempts 1 and 2) fails claim!
		failClaimIDs: map[int64]error{
			1: claimErr,
			2: claimErr,
		},
	}

	janitor, err := NewJanitor(blobs, records, WithBatchSize(2))
	if err != nil {
		t.Fatalf("NewJanitor: %v", err)
	}

	// Sweep 1: attempts 1 & 2 fail, but cursor advances so attempts 3 & 4 are STILL cleaned!
	res1, err := janitor.SweepOnce(ctx, now)
	if !errors.Is(err, claimErr) {
		t.Fatalf("SweepOnce 1 error = %v, want wrapped %v", err, claimErr)
	}
	if res1.Scanned != 4 || res1.Failed != 2 || res1.Cleared != 2 || res1.Deleted != 2 {
		t.Fatalf("Sweep 1 result = %+v, want {Scanned:4 Cleared:2 Deleted:2 Failed:2}", res1)
	}
	if _, err := blobs.GetWebP(ctx, id3); !errors.Is(err, ErrNotFound) {
		t.Errorf("attempt 3 blob should have been deleted despite leading failures")
	}
	if _, err := blobs.GetWebP(ctx, id4); !errors.Is(err, ErrNotFound) {
		t.Errorf("attempt 4 blob should have been deleted despite leading failures")
	}
	if _, err := blobs.GetWebP(ctx, id1); err != nil {
		t.Errorf("failed attempt 1 blob should remain for retry: %v", err)
	}
	if _, err := blobs.GetWebP(ctx, id2); err != nil {
		t.Errorf("failed attempt 2 blob should remain for retry: %v", err)
	}

	// Sweep 2: transient errors clear -> failed attempts 1 & 2 are retried and cleaned!
	records.failClaimIDs = nil
	res2, err := janitor.SweepOnce(ctx, now)
	if err != nil {
		t.Fatalf("SweepOnce 2 unexpected error: %v", err)
	}
	if res2.Scanned != 2 || res2.Cleared != 2 || res2.Deleted != 2 || res2.Failed != 0 {
		t.Fatalf("Sweep 2 result = %+v, want {Scanned:2 Cleared:2 Deleted:2 Failed:0}", res2)
	}
	if _, err := blobs.GetWebP(ctx, id1); !errors.Is(err, ErrNotFound) {
		t.Errorf("attempt 1 blob should be deleted on retry")
	}
	if _, err := blobs.GetWebP(ctx, id2); !errors.Is(err, ErrNotFound) {
		t.Errorf("attempt 2 blob should be deleted on retry")
	}
}

func TestJanitorRunExitsCleanlyOnContextCancel(t *testing.T) {
	blobs, err := NewLocalNVMeStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalNVMeStore: %v", err)
	}
	defer blobs.Close()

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

type flakyDeleteBlobStore struct {
	BlobStore
	mu         sync.Mutex
	failDelete map[string]error
}

func (f *flakyDeleteBlobStore) Delete(ctx context.Context, id string) error {
	f.mu.Lock()
	err := f.failDelete[id]
	f.mu.Unlock()
	if err != nil {
		return err
	}
	return f.BlobStore.Delete(ctx, id)
}

func TestJanitorRetriesFailedBlobDeletionWithoutOrphaning(t *testing.T) {
	ctx := context.Background()
	baseBlobs, err := NewLocalNVMeStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalNVMeStore: %v", err)
	}
	defer baseBlobs.Close()

	id1, _ := baseBlobs.PutWebP(ctx, makeValidWebP(128))
	delErr := errors.New("temporary disk I/O error")
	blobs := &flakyDeleteBlobStore{
		BlobStore:  baseBlobs,
		failDelete: map[string]error{id1: delErr},
	}

	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	records := &fakeExpiredStore{
		records: map[int64]*fakeAttemptRecord{
			1: {attemptID: 1, screenshotID: id1, expiresAt: now.Add(-time.Hour)},
		},
	}

	janitor, err := NewJanitor(blobs, records)
	if err != nil {
		t.Fatalf("NewJanitor: %v", err)
	}

	// Sweep 1: claim succeeds, disk delete fails -> screenshot remains durably pending.
	res1, err := janitor.SweepOnce(ctx, now)
	if !errors.Is(err, delErr) {
		t.Fatalf("SweepOnce 1 error = %v, want %v", err, delErr)
	}
	if res1.Cleared != 1 || res1.Failed != 1 || res1.Deleted != 0 {
		t.Fatalf("Sweep 1 result = %+v, want {Cleared:1 Failed:1 Deleted:0}", res1)
	}
	if _, stillExists := baseBlobs.GetWebP(ctx, id1); stillExists != nil {
		t.Fatalf("expected blob to still exist before retry: %v", stillExists)
	}

	// Sweep 2: disk recovers -> Phase 1 retries pending deletion and removes blob cleanly.
	blobs.mu.Lock()
	blobs.failDelete = nil
	blobs.mu.Unlock()

	res2, err := janitor.SweepOnce(ctx, now)
	if err != nil {
		t.Fatalf("SweepOnce 2 unexpected error: %v", err)
	}
	if res2.Deleted != 1 || res2.Failed != 0 {
		t.Fatalf("Sweep 2 result = %+v, want {Deleted:1 Failed:0}", res2)
	}
	if _, err := baseBlobs.GetWebP(ctx, id1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected pending blob to be deleted on Sweep 2, got err=%v", err)
	}
	pending, _ := records.ListPendingDeletions(ctx, 10)
	if len(pending) != 0 {
		t.Fatalf("expected empty pending deletion queue, got %v", pending)
	}
}
