//go:build integration

package db_test

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/proxierhq/open-scraping-benchmark/internal/blobstore"
	"github.com/proxierhq/open-scraping-benchmark/internal/db"
	"github.com/proxierhq/open-scraping-benchmark/internal/metrics"
	"github.com/proxierhq/open-scraping-benchmark/internal/seed"
)

// openDisposableTestPool creates a uniquely named disposable Postgres database
// (`proxier_test_<hex>`) on the server referenced by TEST_DATABASE_URL so tests
// NEVER execute DROP SCHEMA on the base database, and drops the disposable DB
// with FORCE in t.Cleanup.
func openDisposableTestPool(t *testing.T, baseDSN string) *pgxpool.Pool {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	adminPool, err := db.NewPool(ctx, baseDSN)
	if err != nil {
		t.Fatalf("connect admin pool: %v", err)
	}

	var randBytes [8]byte
	if _, err := rand.Read(randBytes[:]); err != nil {
		adminPool.Close()
		t.Fatalf("generate test db suffix: %v", err)
	}
	dbName := "proxier_test_" + hex.EncodeToString(randBytes[:])

	if _, err := adminPool.Exec(ctx, fmt.Sprintf(`CREATE DATABASE %s`, dbName)); err != nil {
		adminPool.Close()
		t.Fatalf("CREATE DATABASE %s: %v", dbName, err)
	}

	testDSN, err := replaceDSNDatabase(baseDSN, dbName)
	if err != nil {
		_, _ = adminPool.Exec(ctx, fmt.Sprintf(`DROP DATABASE IF EXISTS %s WITH (FORCE)`, dbName))
		adminPool.Close()
		t.Fatalf("build disposable DSN: %v", err)
	}

	testPool, err := db.NewPool(ctx, testDSN)
	if err != nil {
		_, _ = adminPool.Exec(ctx, fmt.Sprintf(`DROP DATABASE IF EXISTS %s WITH (FORCE)`, dbName))
		adminPool.Close()
		t.Fatalf("connect disposable pool %s: %v", dbName, err)
	}

	t.Cleanup(func() {
		testPool.Close()
		dropCtx, dropCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer dropCancel()
		if _, dropErr := adminPool.Exec(dropCtx, fmt.Sprintf(`DROP DATABASE IF EXISTS %s WITH (FORCE)`, dbName)); dropErr != nil {
			t.Errorf("DROP DATABASE %s failed: %v", dbName, dropErr)
		}
		adminPool.Close()
	})

	return testPool
}

func replaceDSNDatabase(baseDSN, dbName string) (string, error) {
	u, err := url.Parse(baseDSN)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		return "", fmt.Errorf("TEST_DATABASE_URL must be a postgres:// URI")
	}
	u.Path = "/" + dbName
	return u.String(), nil
}

func TestPostgresStoreIntegration(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("TEST_DATABASE_URL"))
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is not set; skipping Postgres integration test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	pool := openDisposableTestPool(t, dsn)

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

	// 3. SKIP LOCKED job claiming + renewable leases + expired-lease reclaim + stale token rejection + atomic terminal run failure.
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

	// Concurrently claim 2 jobs across 2 goroutines; each must claim a distinct job with a claim_token!
	var (
		wg        sync.WaitGroup
		claimMu   sync.Mutex
		claimedBy = make(map[int64]*db.Job)
	)
	for _, workerName := range []string{"worker-a", "worker-b"} {
		workerName := workerName
		wg.Add(1)
		go func() {
			defer wg.Done()
			j, claimErr := store.ClaimNextJob(ctx, workerName, 30*time.Second)
			if claimErr != nil {
				t.Errorf("ClaimNextJob(%s): %v", workerName, claimErr)
				return
			}
			if j == nil || j.ClaimToken == nil || !db.IsValidUUID(*j.ClaimToken) {
				t.Errorf("ClaimNextJob(%s) returned invalid job/token: %+v", workerName, j)
				return
			}
			claimMu.Lock()
			claimedBy[j.ID] = j
			claimMu.Unlock()
		}()
	}
	wg.Wait()

	if len(claimedBy) != 2 || claimedBy[job1.ID] == nil || claimedBy[job2.ID] == nil {
		t.Fatalf("SKIP LOCKED claimed map = %v, want jobs %d and %d", claimedBy, job1.ID, job2.ID)
	}

	// Third claim must see nil (nothing claimable while leases are active).
	if none, err := store.ClaimNextJob(ctx, "worker-c", 30*time.Second); err != nil || none != nil {
		t.Fatalf("ClaimNextJob when empty = (%+v, %v), want (nil, nil)", none, err)
	}

	// Renew lease on job1 with matching token -> succeeds; wrong token -> returns false.
	renewed, err := store.RenewJobLease(ctx, job1.ID, *claimedBy[job1.ID].ClaimToken, 30*time.Second)
	if err != nil || !renewed {
		t.Fatalf("RenewJobLease(valid) = (%v, %v), want (true, nil)", renewed, err)
	}
	wrongToken, _ := db.NewUUID()
	renewedWrong, err := store.RenewJobLease(ctx, job1.ID, wrongToken, 30*time.Second)
	if err != nil || renewedWrong {
		t.Fatalf("RenewJobLease(wrong) = (%v, %v), want (false, nil)", renewedWrong, err)
	}

	// Complete job1 with matching token.
	if err := store.CompleteJob(ctx, job1.ID, *claimedBy[job1.ID].ClaimToken); err != nil {
		t.Fatalf("CompleteJob: %v", err)
	}

	// Simulate expired lease on job2 -> worker-reclaim claims it with a NEW claim_token!
	staleToken := *claimedBy[job2.ID].ClaimToken
	if _, err := pool.Exec(ctx, `UPDATE bench.jobs SET lease_expires_at = NOW() - INTERVAL '1 second' WHERE id = $1`, job2.ID); err != nil {
		t.Fatalf("expire job2 lease: %v", err)
	}
	reclaimed, err := store.ClaimNextJob(ctx, "worker-reclaim", 30*time.Second)
	if err != nil || reclaimed == nil || reclaimed.ID != job2.ID {
		t.Fatalf("reclaim expired job2 = (%+v, %v), want job %d", reclaimed, err, job2.ID)
	}
	if reclaimed.ClaimToken == nil || *reclaimed.ClaimToken == staleToken {
		t.Fatalf("reclaimed job2 did not receive a fresh claim_token (old=%s, new=%v)", staleToken, reclaimed.ClaimToken)
	}
	if reclaimed.Attempts != 2 {
		t.Fatalf("reclaimed job2 attempts = %d, want 2", reclaimed.Attempts)
	}

	// Stale worker attempting RenewJobLease / CompleteJob / FailJob with staleToken MUST be rejected!
	if ok, err := store.RenewJobLease(ctx, job2.ID, staleToken, 30*time.Second); err != nil || ok {
		t.Fatalf("stale RenewJobLease = (%v, %v), want (false, nil)", ok, err)
	}
	if err := store.CompleteJob(ctx, job2.ID, staleToken); !errors.Is(err, db.ErrJobLeaseLost) {
		t.Fatalf("stale CompleteJob = %v, want ErrJobLeaseLost", err)
	}
	if _, err := store.FailJob(ctx, job2.ID, staleToken, "stale failure"); !errors.Is(err, db.ErrJobLeaseLost) {
		t.Fatalf("stale FailJob = %v, want ErrJobLeaseLost", err)
	}

	// Fail job2 with active token (attempt 2 < max_attempts 3 -> requeued).
	failedJob2, err := store.FailJob(ctx, job2.ID, *reclaimed.ClaimToken, "transient error")
	if err != nil {
		t.Fatalf("FailJob #2: %v", err)
	}
	if failedJob2.Status != "queued" || !failedJob2.RunAfter.After(time.Now().UTC().Add(-time.Second)) {
		t.Fatalf("expected job2 requeued with future backoff, got status=%q run_after=%v", failedJob2.Status, failedJob2.RunAfter)
	}

	// Force run_after to NOW(), claim attempt 3/3, and fail -> atomically marks BOTH job2 and dailyRun2 'failed'!
	if _, err := pool.Exec(ctx, `UPDATE bench.jobs SET run_after = NOW() - INTERVAL '1 second' WHERE id = $1`, job2.ID); err != nil {
		t.Fatalf("make job2 runnable: %v", err)
	}
	finalClaim, err := store.ClaimNextJob(ctx, "worker-final", 30*time.Second)
	if err != nil || finalClaim == nil || finalClaim.ID != job2.ID || finalClaim.Attempts != 3 {
		t.Fatalf("claim final attempt of job2 = (%+v, %v)", finalClaim, err)
	}
	terminalJob, err := store.FailJob(ctx, job2.ID, *finalClaim.ClaimToken, "permanent error")
	if err != nil {
		t.Fatalf("FailJob terminal: %v", err)
	}
	if terminalJob.Status != "failed" {
		t.Fatalf("terminal job2 status = %q, want failed", terminalJob.Status)
	}
	gotRun2, err := store.GetRun(ctx, dailyRun2.ID)
	if err != nil || gotRun2.Status != "failed" {
		t.Fatalf("dailyRun2 after terminal job failure = (%+v, %v), want status=failed", gotRun2, err)
	}

	// Snapshot job type is supported and idempotent per run_id in EnqueueJob.
	snapJob, err := store.EnqueueJob(ctx, "snapshot", dailyRun1.ID, map[string]any{"date": "2026-06-01"}, 3)
	if err != nil || snapJob.JobType != "snapshot" {
		t.Fatalf("EnqueueJob(snapshot) = (%+v, %v)", snapJob, err)
	}
	dupSnapJob, err := store.EnqueueJob(ctx, "snapshot", dailyRun1.ID, map[string]any{"date": "2026-06-01"}, 3)
	if err != nil || dupSnapJob.ID != snapJob.ID {
		t.Fatalf("duplicate EnqueueJob(snapshot) = (%+v, %v), want existing ID %d", dupSnapJob, err, snapJob.ID)
	}
	claimedSnap, err := store.ClaimNextJob(ctx, "worker-snap", 30*time.Second)
	if err != nil || claimedSnap == nil || claimedSnap.ID != snapJob.ID {
		t.Fatalf("ClaimNextJob(snapshot) = (%+v, %v)", claimedSnap, err)
	}
	if err := store.CompleteJob(ctx, claimedSnap.ID, *claimedSnap.ClaimToken); err != nil {
		t.Fatalf("CompleteJob(snapshot): %v", err)
	}

	// Expired-lease job that has already reached max_attempts MUST be terminalized
	// (never reclaimed past max_attempts), AND expired leases MUST be rejected by
	// RenewJobLease / CompleteJob / FailJob even before another worker reclaims.
	exhaustedRun, exhaustedJob, err := store.CreateRunAndEnqueueJob(ctx, db.Run{
		RunType:        "daily",
		Status:         "queued",
		RunnerLocation: "EU (Helsinki)",
		JudgeMode:      "none",
	}, nil)
	if err != nil {
		t.Fatalf("CreateRunAndEnqueueJob(exhausted): %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE bench.jobs SET max_attempts = 1 WHERE id = $1`, exhaustedJob.ID); err != nil {
		t.Fatalf("set max_attempts=1: %v", err)
	}
	claimedExhausted, err := store.ClaimNextJob(ctx, "worker-exhausted", 30*time.Second)
	if err != nil || claimedExhausted == nil || claimedExhausted.ID != exhaustedJob.ID {
		t.Fatalf("claim exhausted job = (%+v, %v)", claimedExhausted, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE bench.jobs SET lease_expires_at = NOW() - INTERVAL '1 second' WHERE id = $1`, exhaustedJob.ID); err != nil {
		t.Fatalf("expire exhausted job lease: %v", err)
	}
	if ok, err := store.RenewJobLease(ctx, exhaustedJob.ID, *claimedExhausted.ClaimToken, 30*time.Second); err != nil || ok {
		t.Fatalf("RenewJobLease(expired before reclaim) = (%v, %v), want (false, nil)", ok, err)
	}
	if err := store.CompleteJob(ctx, exhaustedJob.ID, *claimedExhausted.ClaimToken); !errors.Is(err, db.ErrJobLeaseLost) {
		t.Fatalf("CompleteJob(expired before reclaim) = %v, want ErrJobLeaseLost", err)
	}
	if _, err := store.FailJob(ctx, exhaustedJob.ID, *claimedExhausted.ClaimToken, "late fail"); !errors.Is(err, db.ErrJobLeaseLost) {
		t.Fatalf("FailJob(expired before reclaim) = %v, want ErrJobLeaseLost", err)
	}
	// Next ClaimNextJob must NOT reclaim exhaustedJob; it must reap it + fail exhaustedRun.
	if reclaimedExhausted, err := store.ClaimNextJob(ctx, "worker-reaper", 30*time.Second); err != nil || reclaimedExhausted != nil {
		t.Fatalf("ClaimNextJob(exhausted) = (%+v, %v), want (nil, nil)", reclaimedExhausted, err)
	}
	var exhaustedJobStatus string
	if err := pool.QueryRow(ctx, `SELECT status FROM bench.jobs WHERE id = $1`, exhaustedJob.ID).Scan(&exhaustedJobStatus); err != nil {
		t.Fatalf("query exhausted job status: %v", err)
	}
	if exhaustedJobStatus != "failed" {
		t.Fatalf("exhausted job status = %q, want failed", exhaustedJobStatus)
	}
	reapedRun, err := store.GetRun(ctx, exhaustedRun.ID)
	if err != nil || reapedRun.Status != "failed" {
		t.Fatalf("exhausted run after reap = (%+v, %v), want status=failed", reapedRun, err)
	}

	// 4. Attempt persistence, staged screenshot cleanup, idempotent retry deduplication, rollups, leaderboard/history/domain queries.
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
	orphanedBlobID, err := blobs.PutWebP(ctx, webp)
	if err != nil {
		t.Fatalf("PutWebP orphaned: %v", err)
	}

	// Stage all three screenshots BEFORE InsertAttempt; att1 & att2 succeed (unstaging their blobs),
	// while orphanedBlobID is never inserted into bench.attempts (simulating crash/failure -> janitor must purge!).
	for _, sid := range []string{pinnedBlobID, expiredBlobID, orphanedBlobID} {
		if err := store.StagePendingScreenshotDeletion(ctx, sid); err != nil {
			t.Fatalf("StagePendingScreenshotDeletion(%s): %v", sid, err)
		}
	}

	pastExpiry := time.Now().UTC().Add(-2 * time.Hour)
	att1ID, inserted1, err := store.InsertAttemptIdempotent(ctx, db.Attempt{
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
	if err != nil || !inserted1 {
		t.Fatalf("InsertAttemptIdempotent #1 = (%d, %v, %v), want inserted=true", att1ID, inserted1, err)
	}

	// Re-inserting the exact same (run_id, contender_slug, target_id, target_url) must be idempotent!
	dupID, dupInserted, err := store.InsertAttemptIdempotent(ctx, db.Attempt{
		RunID:         dailyRun1.ID,
		ContenderSlug: firstContender.Slug,
		TargetID:      &firstTarget.ID,
		TargetURL:     firstTarget.URL,
		Verdict:       "pass",
		VerdictSource: "tier1",
		TimingMS:      999,
		MemoryScope:   "container_cgroup",
	})
	if err != nil || dupInserted || dupID != att1ID {
		t.Fatalf("duplicate InsertAttemptIdempotent = (%d, %v, %v), want (%d, false, nil)", dupID, dupInserted, err, att1ID)
	}

	att2ID, inserted2, err := store.InsertAttemptIdempotent(ctx, db.Attempt{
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
	if err != nil || !inserted2 {
		t.Fatalf("InsertAttemptIdempotent #2 = (%d, %v, %v), want inserted=true", att2ID, inserted2, err)
	}

	// Verify only orphanedBlobID remains in bench.pending_screenshot_deletions
	// (pinned & expired were atomically unstaged by InsertAttemptIdempotent),
	// AND ListPendingDeletions returns empty while its 5-minute grace window is active.
	var stagedCount int
	var stagedID string
	if err := pool.QueryRow(ctx, `SELECT COUNT(*), COALESCE(MIN(screenshot_id), '') FROM bench.pending_screenshot_deletions`).Scan(&stagedCount, &stagedID); err != nil {
		t.Fatalf("query pending_screenshot_deletions rows: %v", err)
	}
	if stagedCount != 1 || stagedID != orphanedBlobID {
		t.Fatalf("pending_screenshot_deletions = (%d, %q), want (1, %q)", stagedCount, stagedID, orphanedBlobID)
	}
	pendingBeforeSweep, err := store.ListPendingDeletions(ctx, 10)
	if err != nil || len(pendingBeforeSweep) != 0 {
		t.Fatalf("pendingBeforeSweep during grace window = (%v, %v), want []", pendingBeforeSweep, err)
	}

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

	// 5. Blocklist exact & parent suffix matching.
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

	// 6. Flagged Verdict pin -> dual open flags -> resolve/override -> atomic rollup recompute -> unpin only when all open flags resolved.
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

	// 7. Two-phase janitor:
	// - Freshly staged orphanedBlobID stays protected during its 5-minute grace window so
	//   in-flight InsertAttempt commits are never raced.
	// - Phase 2 clears & deletes expiredBlobID while leaving pinnedBlobID untouched.
	// - Once orphanedBlobID's grace window elapses, Phase 1 retires it automatically.
	janitor, err := blobstore.NewJanitor(blobs, store)
	if err != nil {
		t.Fatalf("blobstore.NewJanitor: %v", err)
	}
	sweep1, err := janitor.SweepOnce(ctx, time.Now().UTC())
	if err != nil {
		t.Fatalf("janitor.SweepOnce #1: %v", err)
	}
	if sweep1.Cleared != 1 || sweep1.Deleted != 1 {
		t.Fatalf("sweep1 = %+v, want Cleared=1 Deleted=1 (expired only; fresh orphan still in grace window)", sweep1)
	}
	if _, err := blobs.GetWebP(ctx, pinnedBlobID); err != nil {
		t.Fatalf("pinned blob was unexpectedly deleted: %v", err)
	}
	if _, err := blobs.GetWebP(ctx, expiredBlobID); err != blobstore.ErrNotFound {
		t.Fatalf("expired blob GetWebP = %v, want ErrNotFound", err)
	}
	if _, err := blobs.GetWebP(ctx, orphanedBlobID); err != nil {
		t.Fatalf("freshly staged orphan blob was deleted before grace window elapsed: %v", err)
	}

	// Expire the staging grace window for orphanedBlobID -> next sweep retires it!
	if _, err := pool.Exec(ctx, `UPDATE bench.pending_screenshot_deletions SET delete_after = NOW() - INTERVAL '1 second' WHERE screenshot_id = $1`, orphanedBlobID); err != nil {
		t.Fatalf("expire staged orphan grace window: %v", err)
	}
	sweepOrphan, err := janitor.SweepOnce(ctx, time.Now().UTC())
	if err != nil {
		t.Fatalf("janitor.SweepOnce(orphan): %v", err)
	}
	if sweepOrphan.Cleared != 0 || sweepOrphan.Deleted != 1 {
		t.Fatalf("sweepOrphan = %+v, want Cleared=0 Deleted=1", sweepOrphan)
	}
	if _, err := blobs.GetWebP(ctx, orphanedBlobID); err != blobstore.ErrNotFound {
		t.Fatalf("orphaned blob GetWebP after grace expiry = %v, want ErrNotFound", err)
	}

	// Resolve flag1 with admin override ("blocked" -> "pass") -> att1 stays pinned because flag2 is open,
	// AND bench.run_contender_rollups updates atomically so unfiltered and filtered leaderboard + history agree!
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

	// Verify unfiltered & filtered LatestDailyLeaderboard and DailyHistory agree immediately after override!
	unfilteredBoard, err := store.LatestDailyLeaderboard(ctx, "", "")
	if err != nil || unfilteredBoard == nil {
		t.Fatalf("unfiltered LatestDailyLeaderboard: %v", err)
	}
	filteredBoard, err := store.LatestDailyLeaderboard(ctx, firstTarget.Category, firstTarget.AntiBot)
	if err != nil || filteredBoard == nil {
		t.Fatalf("filtered LatestDailyLeaderboard: %v", err)
	}
	findRow := func(rows []db.DailyLeaderboardRow, slug string) *db.DailyLeaderboardRow {
		for i := range rows {
			if rows[i].ContenderSlug == slug {
				return &rows[i]
			}
		}
		return nil
	}
	uRow := findRow(unfilteredBoard.Rows, firstContender.Slug)
	fRow := findRow(filteredBoard.Rows, firstContender.Slug)
	if uRow == nil || fRow == nil || uRow.PassCount != 1 || uRow.BlockedCount != 0 || uRow.SuccessRate != 100 ||
		fRow.PassCount != uRow.PassCount || fRow.SuccessRate != uRow.SuccessRate {
		t.Fatalf("leaderboard mismatch after verdict override: unfiltered=%+v filtered=%+v", uRow, fRow)
	}

	unfilteredHist, err := store.DailyHistory(ctx, 30, "", "")
	if err != nil || len(unfilteredHist) != 1 {
		t.Fatalf("unfiltered DailyHistory = (%d, %v)", len(unfilteredHist), err)
	}
	filteredHist, err := store.DailyHistory(ctx, 30, firstTarget.Category, firstTarget.AntiBot)
	if err != nil || len(filteredHist) != 1 {
		t.Fatalf("filtered DailyHistory = (%d, %v)", len(filteredHist), err)
	}
	findRollup := func(rollups []metrics.ContenderRollup, slug string) *metrics.ContenderRollup {
		for i := range rollups {
			if rollups[i].ContenderSlug == slug {
				return &rollups[i]
			}
		}
		return nil
	}
	uHist := findRollup(unfilteredHist[0].Contenders, firstContender.Slug)
	fHist := findRollup(filteredHist[0].Contenders, firstContender.Slug)
	if uHist == nil || fHist == nil || uHist.PassCount != 1 || uHist.SuccessRate != 100 ||
		fHist.PassCount != uHist.PassCount || fHist.SuccessRate != uHist.SuccessRate {
		t.Fatalf("history mismatch after verdict override: unfiltered=%+v filtered=%+v", uHist, fHist)
	}

	// Dismiss flag2 (last open flag) -> att1 unpins and janitor sweep #2 deletes pinnedBlobID!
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

func TestAdmitLiveTestConcurrencyIntegration(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("TEST_DATABASE_URL"))
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is not set; skipping Postgres integration test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	pool := openDisposableTestPool(t, dsn)
	if _, err := db.Migrate(ctx, pool); err != nil {
		t.Fatalf("db.Migrate: %v", err)
	}
	store := db.NewStore(pool)

	// (a) Simultaneous AdmitLiveTest goroutines for the SAME host -> strictly 1 created + N-1 cache hits.
	const sameHostWorkers = 6
	var (
		wg         sync.WaitGroup
		mu         sync.Mutex
		createdCnt int
		cachedCnt  int
		runIDs     = make(map[string]struct{})
	)
	startCh := make(chan struct{})
	for i := 0; i < sameHostWorkers; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-startCh
			targetURL := fmt.Sprintf("https://race-same.example.com/private/%d?token=secret", i)
			res, err := store.AdmitLiveTest(ctx, db.AdmitLiveTestParams{
				Run: db.Run{
					RunnerLocation: "EU (Helsinki)",
					JudgeMode:      "none",
					TargetURL:      &targetURL,
				},
				NormalizedHost: "race-same.example.com",
				CacheSince:     time.Now().UTC().Add(-24 * time.Hour),
				MaxConcurrent:  2,
			})
			if err != nil {
				t.Errorf("same-host AdmitLiveTest[%d]: %v", i, err)
				return
			}
			mu.Lock()
			if res.Cached {
				cachedCnt++
			} else {
				createdCnt++
			}
			runIDs[res.Run.ID] = struct{}{}
			mu.Unlock()
		}()
	}
	close(startCh)
	wg.Wait()

	if createdCnt != 1 || cachedCnt != sameHostWorkers-1 || len(runIDs) != 1 {
		t.Fatalf("same-host concurrency: created=%d cached=%d uniqueRunIDs=%d, want 1/%d/1",
			createdCnt, cachedCnt, len(runIDs), sameHostWorkers-1)
	}

	// (b) Distinct hosts competing for the LAST available concurrency slot (active=1, maxConcurrent=2)
	// -> strictly 1 admitted, all others rejected with ErrLiveTestCapacityExceeded!
	const distinctWorkers = 6
	var (
		admittedCnt int
		rejectedCnt int
	)
	startDistinct := make(chan struct{})
	for i := 0; i < distinctWorkers; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-startDistinct
			host := fmt.Sprintf("race-distinct-%d.example.com", i)
			targetURL := "https://" + host
			_, err := store.AdmitLiveTest(ctx, db.AdmitLiveTestParams{
				Run: db.Run{
					RunnerLocation: "EU (Helsinki)",
					JudgeMode:      "none",
					TargetURL:      &targetURL,
				},
				NormalizedHost: host,
				CacheSince:     time.Now().UTC().Add(-24 * time.Hour),
				MaxConcurrent:  2,
			})
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				admittedCnt++
			case errors.Is(err, db.ErrLiveTestCapacityExceeded):
				rejectedCnt++
			default:
				t.Errorf("distinct-host AdmitLiveTest[%d] unexpected err: %v", i, err)
			}
		}()
	}
	close(startDistinct)
	wg.Wait()

	if admittedCnt != 1 || rejectedCnt != distinctWorkers-1 {
		t.Fatalf("distinct-host concurrency: admitted=%d rejected=%d, want 1/%d",
			admittedCnt, rejectedCnt, distinctWorkers-1)
	}

	active, err := store.CountActiveLiveRuns(ctx)
	if err != nil || active != 2 {
		t.Fatalf("CountActiveLiveRuns after race = (%d, %v), want 2", active, err)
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
