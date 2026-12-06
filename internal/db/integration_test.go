//go:build integration

package db_test

import (
	"context"
	"encoding/binary"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/proxierhq/open-scraping-benchmark/internal/blobstore"
	"github.com/proxierhq/open-scraping-benchmark/internal/db"
	"github.com/proxierhq/open-scraping-benchmark/internal/metrics"
	"github.com/proxierhq/open-scraping-benchmark/internal/seed"
)

func TestPostgresStoreIntegration(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("TEST_DATABASE_URL"))
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is not set; skipping Postgres integration test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	pool, err := db.NewPool(ctx, dsn)
	if err != nil {
		t.Fatalf("db.NewPool: %v", err)
	}
	defer pool.Close()

	// Start from a clean bench schema for deterministic CI runs.
	if _, err := pool.Exec(ctx, `DROP SCHEMA IF EXISTS bench CASCADE`); err != nil {
		t.Fatalf("drop bench schema: %v", err)
	}

	// 1. Migrations 0001-0003 + idempotency.
	applied, err := db.Migrate(ctx, pool)
	if err != nil {
		t.Fatalf("db.Migrate #1: %v", err)
	}
	if applied < 3 {
		t.Fatalf("applied migrations = %d, want >= 3", applied)
	}
	applied2, err := db.Migrate(ctx, pool)
	if err != nil {
		t.Fatalf("db.Migrate #2: %v", err)
	}
	if applied2 != 0 {
		t.Fatalf("second Migrate applied = %d, want 0", applied2)
	}

	// 2. Seed upsert + idempotency.
	contenders, err := seed.LoadContendersFile("../../seeds/contenders.json")
	if err != nil {
		t.Fatalf("LoadContendersFile: %v", err)
	}
	targets, err := seed.LoadTargetsFile("../../seeds/targets.json")
	if err != nil {
		t.Fatalf("LoadTargetsFile: %v", err)
	}
	if err := seed.UpsertAll(ctx, pool, contenders, targets); err != nil {
		t.Fatalf("seed.UpsertAll #1: %v", err)
	}
	if err := seed.UpsertAll(ctx, pool, contenders, targets); err != nil {
		t.Fatalf("seed.UpsertAll #2: %v", err)
	}

	store := db.NewStore(pool)

	listedContenders, err := store.ListContenders(ctx, true)
	if err != nil || len(listedContenders) != len(contenders) {
		t.Fatalf("ListContenders = (%d, %v), want %d", len(listedContenders), err, len(contenders))
	}
	listedTargets, err := store.ListTargets(ctx, true)
	if err != nil || len(listedTargets) == 0 {
		t.Fatalf("ListTargets = (%d, %v), want > 0", len(listedTargets), err)
	}

	// 3. SKIP LOCKED job claiming + retry backoff + completion.
	dailyRun1, job1, err := store.CreateRunAndEnqueueJob(ctx, db.Run{
		RunType:        "daily",
		Status:         "queued",
		RunnerLocation: "EU (Helsinki)",
		JudgeMode:      "none",
	}, map[string]any{"seq": 1})
	if err != nil {
		t.Fatalf("CreateRunAndEnqueueJob #1: %v", err)
	}
	dailyRun2, job2, err := store.CreateRunAndEnqueueJob(ctx, db.Run{
		RunType:        "daily",
		Status:         "queued",
		RunnerLocation: "EU (Helsinki)",
		JudgeMode:      "none",
	}, map[string]any{"seq": 2})
	if err != nil {
		t.Fatalf("CreateRunAndEnqueueJob #2: %v", err)
	}

	// Concurrently claim 2 jobs across 2 goroutines; each must claim a distinct job!
	var (
		wg      sync.WaitGroup
		claimMu sync.Mutex
		claimed = make(map[int64]int)
	)
	for _, workerName := range []string{"worker-a", "worker-b"} {
		workerName := workerName
		wg.Add(1)
		go func() {
			defer wg.Done()
			j, claimErr := store.ClaimNextJob(ctx, workerName)
			if claimErr != nil {
				t.Errorf("ClaimNextJob(%s): %v", workerName, claimErr)
				return
			}
			if j == nil {
				t.Errorf("ClaimNextJob(%s) returned nil", workerName)
				return
			}
			claimMu.Lock()
			claimed[j.ID]++
			claimMu.Unlock()
		}()
	}
	wg.Wait()

	if len(claimed) != 2 || claimed[job1.ID] != 1 || claimed[job2.ID] != 1 {
		t.Fatalf("SKIP LOCKED claimed map = %v, want jobs %d and %d once each", claimed, job1.ID, job2.ID)
	}

	// Third claim must see nil (nothing claimable).
	if none, err := store.ClaimNextJob(ctx, "worker-c"); err != nil || none != nil {
		t.Fatalf("ClaimNextJob when empty = (%+v, %v), want (nil, nil)", none, err)
	}

	// Complete job1, fail job2 (requeues with backoff since attempts=1 < max_attempts=3).
	if err := store.CompleteJob(ctx, job1.ID); err != nil {
		t.Fatalf("CompleteJob: %v", err)
	}
	failedJob2, err := store.FailJob(ctx, job2.ID, "transient error")
	if err != nil {
		t.Fatalf("FailJob: %v", err)
	}
	if failedJob2.Status != "queued" || !failedJob2.RunAfter.After(time.Now().UTC().Add(-time.Second)) {
		t.Fatalf("expected job2 requeued with future backoff, got status=%q run_after=%v", failedJob2.Status, failedJob2.RunAfter)
	}
	_ = dailyRun2

	// 4. Attempt persistence (>500-rune visible_text_sample truncated safely), rollups, leaderboard/history/domain queries.
	firstTarget := listedTargets[0]
	firstContender := listedContenders[0]
	memVal := 142.5
	status200 := 200
	longVisible := strings.Repeat("A", 800) + " SECRET_TAIL"

	blobs, err := blobstore.NewLocalNVMeStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalNVMeStore: %v", err)
	}
	defer blobs.Close()

	webp := makeTestWebP()
	pinnedBlobID, err := blobs.PutWebP(ctx, webp)
	if err != nil {
		t.Fatalf("PutWebP pinned: %v", err)
	}
	expiredBlobID, err := blobs.PutWebP(ctx, webp)
	if err != nil {
		t.Fatalf("PutWebP expired: %v", err)
	}

	pastExpiry := time.Now().UTC().Add(-2 * time.Hour)
	att1ID, err := store.InsertAttempt(ctx, db.Attempt{
		RunID:               dailyRun1.ID,
		ContenderSlug:       firstContender.Slug,
		TargetID:            &firstTarget.ID,
		TargetURL:           firstTarget.URL,
		Verdict:             "blocked",
		VerdictSource:       "tier1",
		VerdictReason:       "tier1_waf_test",
		VisibleTextSample:   longVisible,
		HTTPStatus:          &status200,
		TimingMS:            350,
		PeakMemoryMB:        &memVal,
		MemoryScope:         "container_cgroup",
		ScreenshotID:        &pinnedBlobID,
		ScreenshotExpiresAt: &pastExpiry,
	})
	if err != nil {
		t.Fatalf("InsertAttempt #1: %v", err)
	}

	att2ID, err := store.InsertAttempt(ctx, db.Attempt{
		RunID:               dailyRun1.ID,
		ContenderSlug:       listedContenders[1].Slug,
		TargetID:            &firstTarget.ID,
		TargetURL:           firstTarget.URL,
		Verdict:             "pass",
		VerdictSource:       "tier1",
		VerdictReason:       "tier1_ok",
		VisibleTextSample:   "Clean page content",
		HTTPStatus:          &status200,
		TimingMS:            220,
		PeakMemoryMB:        &memVal,
		MemoryScope:         "container_cgroup",
		ScreenshotID:        &expiredBlobID,
		ScreenshotExpiresAt: &pastExpiry,
	})
	if err != nil {
		t.Fatalf("InsertAttempt #2: %v", err)
	}
	_ = att2ID

	rollups := metrics.ComputeRollups([]metrics.AttemptSample{
		{ContenderSlug: firstContender.Slug, Verdict: "blocked", TimingMS: 350, PeakMemoryMB: &memVal},
		{ContenderSlug: listedContenders[1].Slug, Verdict: "pass", TimingMS: 220, PeakMemoryMB: &memVal},
	})
	if err := store.SaveRunRollups(ctx, dailyRun1.ID, rollups); err != nil {
		t.Fatalf("SaveRunRollups: %v", err)
	}
	if err := store.MarkRunCompleted(ctx, dailyRun1.ID, time.Now().UTC()); err != nil {
		t.Fatalf("MarkRunCompleted: %v", err)
	}

	board, err := store.LatestDailyLeaderboard(ctx, firstTarget.Category, firstTarget.AntiBot)
	if err != nil || board == nil || len(board.Rows) != 2 {
		t.Fatalf("filtered LatestDailyLeaderboard = (%+v, %v), want 2 rows", board, err)
	}
	history, err := store.DailyHistory(ctx, 30, "", "")
	if err != nil || len(history) != 1 {
		t.Fatalf("DailyHistory = (%d, %v), want 1 run", len(history), err)
	}
	matrix, err := store.DomainMatrix(ctx, firstTarget.Domain)
	if err != nil || matrix == nil || len(matrix.Attempts) != 2 {
		t.Fatalf("DomainMatrix = (%+v, %v), want 2 attempts", matrix, err)
	}

	// 5. 24h Live Test cache hit & active live count.
	liveURL := "https://live-cache.example.com"
	liveHost := "live-cache.example.com"
	liveRun, _, err := store.CreateRunAndEnqueueJob(ctx, db.Run{
		RunType:        "live",
		Status:         "queued",
		RunnerLocation: "EU (Helsinki)",
		JudgeMode:      "none",
		TargetURL:      &liveURL,
		NormalizedHost: &liveHost,
	}, nil)
	if err != nil {
		t.Fatalf("CreateRunAndEnqueueJob live: %v", err)
	}
	activeCount, err := store.CountActiveLiveRuns(ctx)
	if err != nil || activeCount != 1 {
		t.Fatalf("CountActiveLiveRuns = (%d, %v), want 1", activeCount, err)
	}
	cached, err := store.FindRecentLiveRun(ctx, liveHost, time.Now().UTC().Add(-24*time.Hour))
	if err != nil || cached == nil || cached.ID != liveRun.ID {
		t.Fatalf("FindRecentLiveRun = (%+v, %v), want run %s", cached, err, liveRun.ID)
	}

	// 6. Blocklist exact & parent suffix matching.
	if _, err := store.AddBlocklistDomain(ctx, "blocked-parent.example.org", "opt-out"); err != nil {
		t.Fatalf("AddBlocklistDomain: %v", err)
	}
	matchedSub, err := store.IsBlocklisted(ctx, "deep.sub.blocked-parent.example.org")
	if err != nil || !matchedSub {
		t.Fatalf("IsBlocklisted(subdomain) = (%v, %v), want (true, nil)", matchedSub, err)
	}
	matchedOther, err := store.IsBlocklisted(ctx, "other.example.org")
	if err != nil || matchedOther {
		t.Fatalf("IsBlocklisted(other) = (%v, %v), want (false, nil)", matchedOther, err)
	}

	// 7. Flagged Verdict pin -> dual open flags -> resolve/override -> unpin only when all open flags resolved.
	note1 := "Actually returned valid article"
	flag1, err := store.CreateFlagAndPinScreenshot(ctx, att1ID, "false_negative", &note1)
	if err != nil {
		t.Fatalf("CreateFlagAndPinScreenshot #1: %v", err)
	}
	flag2, err := store.CreateFlagAndPinScreenshot(ctx, att1ID, "broken_page", nil)
	if err != nil {
		t.Fatalf("CreateFlagAndPinScreenshot #2: %v", err)
	}

	adminFlags, err := store.ListFlagsForAdmin(ctx, "open", 50)
	if err != nil || len(adminFlags) != 2 {
		t.Fatalf("ListFlagsForAdmin = (%d, %v), want 2", len(adminFlags), err)
	}
	if adminFlags[0].VisibleTextSample == nil || len(*adminFlags[0].VisibleTextSample) != 500 {
		t.Fatalf("expected admin flag visible_text_sample capped at 500 runes, got %v", adminFlags[0].VisibleTextSample)
	}

	// 8. Two-phase janitor: att1 is pinned by open flags (must stay untouched!), att2 is unpinned+expired (must be purged!).
	janitor, err := blobstore.NewJanitor(blobs, store)
	if err != nil {
		t.Fatalf("blobstore.NewJanitor: %v", err)
	}
	sweep1, err := janitor.SweepOnce(ctx, time.Now().UTC())
	if err != nil {
		t.Fatalf("janitor.SweepOnce #1: %v", err)
	}
	if sweep1.Cleared != 1 || sweep1.Deleted != 1 {
		t.Fatalf("sweep1 = %+v, want Cleared=1 Deleted=1", sweep1)
	}
	// att1's pinned blob must still exist; att2's expired blob must be deleted!
	if _, err := blobs.GetWebP(ctx, pinnedBlobID); err != nil {
		t.Fatalf("pinned blob was unexpectedly deleted: %v", err)
	}
	if _, err := blobs.GetWebP(ctx, expiredBlobID); err != blobstore.ErrNotFound {
		t.Fatalf("expired blob GetWebP = %v, want ErrNotFound", err)
	}

	// Resolve flag1 with admin override -> att1 must STILL stay pinned because flag2 is still open!
	overridePass := "pass"
	if _, err := store.ResolveFlag(ctx, flag1.ID, db.ResolveFlagInput{
		Status:          "resolved",
		OverrideVerdict: &overridePass,
		ResolvedBy:      "admin@proxier.com",
	}); err != nil {
		t.Fatalf("ResolveFlag #1: %v", err)
	}
	var verdictAfter, sourceAfter string
	var pinnedAfterFirst bool
	if err := pool.QueryRow(ctx, `SELECT verdict, verdict_source, screenshot_pinned FROM bench.attempts WHERE id = $1`, att1ID).
		Scan(&verdictAfter, &sourceAfter, &pinnedAfterFirst); err != nil {
		t.Fatalf("query attempt after flag1 resolve: %v", err)
	}
	if verdictAfter != "pass" || sourceAfter != "admin_override" || !pinnedAfterFirst {
		t.Fatalf("after flag1 resolve: verdict=%q source=%q pinned=%v, want pass/admin_override/true", verdictAfter, sourceAfter, pinnedAfterFirst)
	}

	// Dismiss flag2 (last open flag) -> att1 must now unpin and janitor sweep #2 deletes pinnedBlobID!
	if _, err := store.ResolveFlag(ctx, flag2.ID, db.ResolveFlagInput{
		Status:     "dismissed",
		ResolvedBy: "admin@proxier.com",
	}); err != nil {
		t.Fatalf("ResolveFlag #2: %v", err)
	}
	var pinnedAfterAll bool
	if err := pool.QueryRow(ctx, `SELECT screenshot_pinned FROM bench.attempts WHERE id = $1`, att1ID).Scan(&pinnedAfterAll); err != nil {
		t.Fatalf("query attempt after flag2 resolve: %v", err)
	}
	if pinnedAfterAll {
		t.Fatal("expected screenshot_pinned = FALSE once all open flags are resolved/dismissed")
	}

	sweep2, err := janitor.SweepOnce(ctx, time.Now().UTC())
	if err != nil {
		t.Fatalf("janitor.SweepOnce #2: %v", err)
	}
	if sweep2.Cleared != 1 || sweep2.Deleted != 1 {
		t.Fatalf("sweep2 = %+v, want Cleared=1 Deleted=1", sweep2)
	}
	if _, err := blobs.GetWebP(ctx, pinnedBlobID); err != blobstore.ErrNotFound {
		t.Fatalf("unpinned blob GetWebP = %v, want ErrNotFound", err)
	}
	pendingLeft, err := store.ListPendingDeletions(ctx, 10)
	if err != nil || len(pendingLeft) != 0 {
		t.Fatalf("pending deletions remaining = (%v, %v), want empty", pendingLeft, err)
	}
}

func makeTestWebP() []byte {
	payload := []byte("VP8 \x04\x00\x00\x00\x00\x00\x00\x00")
	buf := make([]byte, 12+len(payload))
	copy(buf[0:4], "RIFF")
	binary.LittleEndian.PutUint32(buf[4:8], uint32(4+len(payload)))
	copy(buf[8:12], "WEBP")
	copy(buf[12:], payload)
	return buf
}
