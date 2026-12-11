//go:build integration

package db_test

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/proxierhq/open-scraping-benchmark/internal/api"
	"github.com/proxierhq/open-scraping-benchmark/internal/blobstore"
	"github.com/proxierhq/open-scraping-benchmark/internal/db"
	"github.com/proxierhq/open-scraping-benchmark/internal/metrics"
	"github.com/proxierhq/open-scraping-benchmark/internal/seed"
	"github.com/proxierhq/open-scraping-benchmark/migrations"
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

	// 1. Migrations 0001-0007 + idempotency.
	applied, err := db.Migrate(ctx, pool)
	if err != nil {
		t.Fatalf("db.Migrate #1: %v", err)
	}
	if applied < 7 {
		t.Fatalf("applied migrations = %d, want >= 7", applied)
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
	liveEnabledCount := 0
	for _, c := range listedContenders {
		if c.LiveTestEnabled {
			liveEnabledCount++
		}
		if (c.Slug == "cloakbrowser" || c.Slug == "shardbrowser") && c.LiveTestEnabled {
			t.Fatalf("seeded contender %q has live_test_enabled=true, want false", c.Slug)
		}
	}
	if liveEnabledCount != 18 {
		t.Fatalf("seeded live_test_enabled count = %d, want 18", liveEnabledCount)
	}
	// Verify UpdateContender toggles live_test_enabled independently of enabled.
	enableLive := true
	updatedCloak, err := store.UpdateContender(ctx, "cloakbrowser", db.ContenderPatch{LiveTestEnabled: &enableLive})
	if err != nil || !updatedCloak.LiveTestEnabled || !updatedCloak.Enabled {
		t.Fatalf("UpdateContender(cloakbrowser, live_test_enabled=true) = (%+v, %v)", updatedCloak, err)
	}
	disableLive := false
	revertedCloak, err := store.UpdateContender(ctx, "cloakbrowser", db.ContenderPatch{LiveTestEnabled: &disableLive})
	if err != nil || revertedCloak.LiveTestEnabled || !revertedCloak.Enabled {
		t.Fatalf("UpdateContender(cloakbrowser, live_test_enabled=false) = (%+v, %v)", revertedCloak, err)
	}

	// Verify UpdateContenderInstalledVersion persists installed_version WITHOUT bumping updated_at
	// (preserving the Live Test contender-change watermark invariant).
	var pwBefore time.Time
	for _, c := range listedContenders {
		if c.Slug == "playwright" {
			pwBefore = c.UpdatedAt
			break
		}
	}
	if err := store.UpdateContenderInstalledVersion(ctx, "playwright", "1.65.2"); err != nil {
		t.Fatalf("UpdateContenderInstalledVersion: %v", err)
	}
	afterList, err := store.ListContenders(ctx, false)
	if err != nil {
		t.Fatalf("ListContenders after installed_version update: %v", err)
	}
	foundPW := false
	for _, c := range afterList {
		if c.Slug == "playwright" {
			foundPW = true
			if c.InstalledVersion == nil || *c.InstalledVersion != "1.65.2" {
				t.Fatalf("playwright installed_version = %v, want 1.65.2", c.InstalledVersion)
			}
			if !c.UpdatedAt.Equal(pwBefore) {
				t.Fatalf("UpdateContenderInstalledVersion mutated updated_at (%v -> %v)", pwBefore, c.UpdatedAt)
			}
		}
	}
	if !foundPW {
		t.Fatal("playwright contender missing after UpdateContenderInstalledVersion")
	}

	// Verify AdmitLiveTest persists roster_slugs and scopes 24h host cache by exact roster.
	cacheSince := time.Now().UTC().Add(-24 * time.Hour)
	rosterHost := "roster-cache.example"
	rosterURL := "https://roster-cache.example/"
	admit1, err := store.AdmitLiveTest(ctx, db.AdmitLiveTestParams{
		Run:            db.Run{RunnerLocation: "EU (Helsinki)", JudgeMode: "none", TargetURL: &rosterURL},
		NormalizedHost: rosterHost,
		CacheSince:     cacheSince,
		MaxConcurrent:  5,
		Payload:        map[string]any{"target_url": rosterURL},
	})
	if err != nil || admit1.Cached || len(admit1.Run.RosterSlugs) != 18 {
		t.Fatalf("AdmitLiveTest #1 = (%+v, %v), want fresh run with 18 roster_slugs", admit1, err)
	}
	// Same roster within 24h -> cache hit.
	admit2, err := store.AdmitLiveTest(ctx, db.AdmitLiveTestParams{
		Run:            db.Run{RunnerLocation: "EU (Helsinki)", JudgeMode: "none", TargetURL: &rosterURL},
		NormalizedHost: rosterHost,
		CacheSince:     cacheSince,
		MaxConcurrent:  5,
		Payload:        map[string]any{"target_url": rosterURL},
	})
	if err != nil || !admit2.Cached || admit2.Run.ID != admit1.Run.ID {
		t.Fatalf("AdmitLiveTest #2 (same roster) = (%+v, %v), want cache hit on %s", admit2, err, admit1.Run.ID)
	}
	// Admin enables CloakBrowser for Live Test -> roster changes (19) -> cache miss, new run admitted,
	// while old run remains accessible by ID via GetRun.
	if _, err := store.UpdateContender(ctx, "cloakbrowser", db.ContenderPatch{LiveTestEnabled: &enableLive}); err != nil {
		t.Fatalf("enable cloakbrowser live test: %v", err)
	}
	admit3, err := store.AdmitLiveTest(ctx, db.AdmitLiveTestParams{
		Run:            db.Run{RunnerLocation: "EU (Helsinki)", JudgeMode: "none", TargetURL: &rosterURL},
		NormalizedHost: rosterHost,
		CacheSince:     cacheSince,
		MaxConcurrent:  5,
		Payload:        map[string]any{"target_url": rosterURL},
	})
	if err != nil || admit3.Cached || admit3.Run.ID == admit1.Run.ID || len(admit3.Run.RosterSlugs) != 19 {
		t.Fatalf("AdmitLiveTest #3 (changed roster) = (%+v, %v), want cache miss with 19 roster_slugs", admit3, err)
	}
	if oldRun, err := store.GetRun(ctx, admit1.Run.ID); err != nil || len(oldRun.RosterSlugs) != 18 {
		t.Fatalf("GetRun(old run) = (%+v, %v), want accessible with 18 roster_slugs", oldRun, err)
	}
	// Clean up test runs & revert cloakbrowser so subsequent integration assertions start clean.
	if _, err := pool.Exec(ctx, `DELETE FROM bench.runs WHERE id IN ($1::uuid, $2::uuid)`, admit1.Run.ID, admit3.Run.ID); err != nil {
		t.Fatalf("cleanup roster cache test runs: %v", err)
	}
	if _, err := store.UpdateContender(ctx, "cloakbrowser", db.ContenderPatch{LiveTestEnabled: &disableLive}); err != nil {
		t.Fatalf("revert cloakbrowser live test: %v", err)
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
	judgeModel := "jev-1.14.0"
	confidence := 0.87
	att1ID, inserted1, err := store.InsertAttemptIdempotent(ctx, db.Attempt{
		RunID:               dailyRun1.ID,
		ContenderSlug:       firstContender.Slug,
		TargetID:            &firstTarget.ID,
		TargetURL:           firstTarget.URL,
		Verdict:             "blocked",
		VerdictSource:       "tier2_jev",
		VerdictReason:       "tier1_waf_test",
		VisibleTextSample:   longVisible,
		JudgeModel:          &judgeModel,
		Confidence:          &confidence,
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

	// Verify GetRun and ListRuns populate persisted attempt_count accurately for daily and live runs.
	gotDailyRun1, err := store.GetRun(ctx, dailyRun1.ID)
	if err != nil || gotDailyRun1.AttemptCount != 2 {
		t.Fatalf("GetRun(dailyRun1) attempt_count = (%+v, %v), want 2", gotDailyRun1, err)
	}
	listedDailyRuns, err := store.ListRuns(ctx, "daily", 20)
	if err != nil {
		t.Fatalf("ListRuns(daily): %v", err)
	}
	foundDailyCount := false
	for _, r := range listedDailyRuns {
		if r.ID == dailyRun1.ID {
			if r.AttemptCount != 2 {
				t.Fatalf("ListRuns(daily) dailyRun1.AttemptCount = %d, want 2", r.AttemptCount)
			}
			foundDailyCount = true
		}
		if r.ID == dailyRun2.ID && r.AttemptCount != 0 {
			t.Fatalf("ListRuns(daily) dailyRun2.AttemptCount = %d, want 0", r.AttemptCount)
		}
	}
	if !foundDailyCount {
		t.Fatalf("ListRuns(daily) did not include dailyRun1 %s", dailyRun1.ID)
	}

	liveTargetURL := "https://live-count.example.com/"
	liveHost := "live-count.example.com"
	liveCountRun, err := store.CreateRun(ctx, db.Run{
		RunType:        "live",
		Status:         "running",
		RunnerLocation: "EU (Helsinki)",
		JudgeMode:      "none",
		TargetURL:      &liveTargetURL,
		NormalizedHost: &liveHost,
	})
	if err != nil {
		t.Fatalf("CreateRun(live): %v", err)
	}
	if _, err := store.InsertAttempt(ctx, db.Attempt{
		RunID:         liveCountRun.ID,
		ContenderSlug: firstContender.Slug,
		TargetURL:     liveTargetURL,
		Verdict:       "pass",
		VerdictSource: "tier1",
		TimingMS:      180,
		MemoryScope:   "container_cgroup",
	}); err != nil {
		t.Fatalf("InsertAttempt(live): %v", err)
	}
	gotLiveRun, err := store.GetRun(ctx, liveCountRun.ID)
	if err != nil || gotLiveRun.AttemptCount != 1 {
		t.Fatalf("GetRun(live) attempt_count = (%+v, %v), want 1", gotLiveRun, err)
	}
	listedLiveRuns, err := store.ListRuns(ctx, "live", 20)
	if err != nil || len(listedLiveRuns) == 0 || listedLiveRuns[0].ID != liveCountRun.ID || listedLiveRuns[0].AttemptCount != 1 {
		t.Fatalf("ListRuns(live) = (%+v, %v), want liveCountRun with AttemptCount=1", listedLiveRuns, err)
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
	if adminFlags[0].JudgeModel == nil || *adminFlags[0].JudgeModel != judgeModel {
		t.Fatalf("admin flag judge_model = %v, want %q", adminFlags[0].JudgeModel, judgeModel)
	}
	if adminFlags[0].Confidence == nil || *adminFlags[0].Confidence != confidence {
		t.Fatalf("admin flag confidence = %v, want %v", adminFlags[0].Confidence, confidence)
	}
	if adminFlags[0].TimingMS != 350 {
		t.Fatalf("admin flag timing_ms = %d, want 350", adminFlags[0].TimingMS)
	}
	if adminFlags[0].PeakMemoryMB == nil || *adminFlags[0].PeakMemoryMB != memVal {
		t.Fatalf("admin flag peak_memory_mb = %v, want %v", adminFlags[0].PeakMemoryMB, memVal)
	}
	if adminFlags[0].MemoryScope != "container_cgroup" {
		t.Fatalf("admin flag memory_scope = %q, want container_cgroup", adminFlags[0].MemoryScope)
	}
	if adminFlags[0].ReviewerNote != nil {
		t.Fatalf("open admin flag reviewer_note = %v, want nil", adminFlags[0].ReviewerNote)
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

	// Reject reviewer_note > 1000 runes cleanly before mutating state.
	tooLongReviewerNote := strings.Repeat("x", db.MaxFlagNoteRunes+1)
	if _, err := store.ResolveFlag(ctx, flag1.ID, db.ResolveFlagInput{
		Status:       "resolved",
		ReviewerNote: &tooLongReviewerNote,
		ResolvedBy:   "admin@proxier.com",
	}); !errors.Is(err, db.ErrInvalidInput) {
		t.Fatalf("ResolveFlag(overlong reviewer_note) = %v, want ErrInvalidInput", err)
	}

	// Resolve flag1 with admin override ("blocked" -> "pass") and reviewer_note -> att1 stays pinned because flag2 is open,
	// AND bench.run_contender_rollups updates atomically so unfiltered and filtered leaderboard + history agree,
	// AND ResolveFlag returns the full AdminFlagItem evidence projection!
	overridePass := "pass"
	rawReviewerNote := "  Verified screenshot shows full article content.  "
	resolvedFlag1, err := store.ResolveFlag(ctx, flag1.ID, db.ResolveFlagInput{
		Status:          "resolved",
		OverrideVerdict: &overridePass,
		SetReviewerNote: true,
		ReviewerNote:    &rawReviewerNote,
		ResolvedBy:      "admin@proxier.com",
	})
	if err != nil {
		t.Fatalf("ResolveFlag #1: %v", err)
	}
	if resolvedFlag1.ReviewerNote == nil || *resolvedFlag1.ReviewerNote != "Verified screenshot shows full article content." {
		t.Fatalf("ResolveFlag #1 reviewer_note = %v, want trimmed note", resolvedFlag1.ReviewerNote)
	}
	if resolvedFlag1.JudgeModel == nil || *resolvedFlag1.JudgeModel != judgeModel {
		t.Fatalf("ResolveFlag #1 judge_model = %v, want %q", resolvedFlag1.JudgeModel, judgeModel)
	}
	if resolvedFlag1.Confidence == nil || *resolvedFlag1.Confidence != confidence {
		t.Fatalf("ResolveFlag #1 confidence = %v, want %v", resolvedFlag1.Confidence, confidence)
	}
	if resolvedFlag1.TimingMS != 350 {
		t.Fatalf("ResolveFlag #1 timing_ms = %d, want 350", resolvedFlag1.TimingMS)
	}
	if resolvedFlag1.PeakMemoryMB == nil || *resolvedFlag1.PeakMemoryMB != memVal {
		t.Fatalf("ResolveFlag #1 peak_memory_mb = %v, want %v", resolvedFlag1.PeakMemoryMB, memVal)
	}
	if resolvedFlag1.MemoryScope != "container_cgroup" {
		t.Fatalf("ResolveFlag #1 memory_scope = %q, want container_cgroup", resolvedFlag1.MemoryScope)
	}
	if resolvedFlag1.VisibleTextSample == nil || len(*resolvedFlag1.VisibleTextSample) != 500 {
		t.Fatalf("ResolveFlag #1 visible_text_sample = %v, want 500-rune sample", resolvedFlag1.VisibleTextSample)
	}
	if resolvedFlag1.Verdict != "pass" || resolvedFlag1.VerdictSource != "admin_override" || !resolvedFlag1.ScreenshotPinned {
		t.Fatalf("ResolveFlag #1 verdict/source/pinned = (%q, %q, %v), want (pass, admin_override, true)",
			resolvedFlag1.Verdict, resolvedFlag1.VerdictSource, resolvedFlag1.ScreenshotPinned)
	}
	if resolvedFlag1.ScreenshotURL == nil || !strings.HasSuffix(*resolvedFlag1.ScreenshotURL, pinnedBlobID+".webp") {
		t.Fatalf("ResolveFlag #1 screenshot_url = %v, want path ending with %s.webp", resolvedFlag1.ScreenshotURL, pinnedBlobID)
	}

	// Second ResolveFlag omitting reviewer_note (SetReviewerNote == false, ReviewerNote == nil) MUST preserve existing reviewer_note!
	preservedFlag1, err := store.ResolveFlag(ctx, flag1.ID, db.ResolveFlagInput{
		Status:          "resolved",
		OverrideVerdict: &overridePass,
		SetReviewerNote: false,
		ReviewerNote:    nil,
		ResolvedBy:      "admin@proxier.com",
	})
	if err != nil {
		t.Fatalf("ResolveFlag #1 omit reviewer_note: %v", err)
	}
	if preservedFlag1.ReviewerNote == nil || *preservedFlag1.ReviewerNote != "Verified screenshot shows full article content." {
		t.Fatalf("ResolveFlag omitting reviewer_note changed note to %v", preservedFlag1.ReviewerNote)
	}

	resolvedAdminFlags, err := store.ListFlagsForAdmin(ctx, "resolved", 10)
	if err != nil || len(resolvedAdminFlags) != 1 || resolvedAdminFlags[0].ReviewerNote == nil ||
		*resolvedAdminFlags[0].ReviewerNote != "Verified screenshot shows full article content." {
		t.Fatalf("ListFlagsForAdmin(resolved) reviewer_note mismatch: (%+v, %v)", resolvedAdminFlags, err)
	}

	// Explicit null clear (SetReviewerNote == true, ReviewerNote == nil) clears reviewer_note to NULL.
	clearedNullFlag1, err := store.ResolveFlag(ctx, flag1.ID, db.ResolveFlagInput{
		Status:          "resolved",
		OverrideVerdict: &overridePass,
		SetReviewerNote: true,
		ReviewerNote:    nil,
		ResolvedBy:      "admin@proxier.com",
	})
	if err != nil {
		t.Fatalf("ResolveFlag #1 explicit null clear: %v", err)
	}
	if clearedNullFlag1.ReviewerNote != nil {
		t.Fatalf("ResolveFlag explicit null clear reviewer_note = %v, want nil", clearedNullFlag1.ReviewerNote)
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

	// Dismiss flag2 (last open flag) with explicit whitespace-only reviewer_note -> stores NULL,
	// att1 unpins (reflected directly on returned AdminFlagItem) and janitor sweep #2 deletes pinnedBlobID!
	blankReviewerNote := "   \t\n  "
	dismissedFlag2, err := store.ResolveFlag(ctx, flag2.ID, db.ResolveFlagInput{
		Status:          "dismissed",
		SetReviewerNote: true,
		ReviewerNote:    &blankReviewerNote,
		ResolvedBy:      "admin@proxier.com",
	})
	if err != nil {
		t.Fatalf("ResolveFlag #2: %v", err)
	}
	if dismissedFlag2.ReviewerNote != nil {
		t.Fatalf("ResolveFlag #2 whitespace reviewer_note = %v, want nil", dismissedFlag2.ReviewerNote)
	}
	if dismissedFlag2.ScreenshotPinned {
		t.Fatal("ResolveFlag #2 returned ScreenshotPinned=true, want false once all open flags are closed")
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

	// (0) Zero eligible live-test contenders -> AdmitLiveTest fails closed with ErrLiveTestUnavailable.
	emptyURL := "https://zero-roster.example.com/"
	if _, err := store.AdmitLiveTest(ctx, db.AdmitLiveTestParams{
		Run: db.Run{
			RunnerLocation: "EU (Helsinki)",
			JudgeMode:      "none",
			TargetURL:      &emptyURL,
		},
		NormalizedHost: "zero-roster.example.com",
		CacheSince:     time.Now().UTC().Add(-24 * time.Hour),
		MaxConcurrent:  2,
	}); !errors.Is(err, db.ErrLiveTestUnavailable) {
		t.Fatalf("AdmitLiveTest with 0 contenders error = %v, want ErrLiveTestUnavailable", err)
	}

	// Seed contenders so the concurrency tests execute with the canonical 18 live-test-enabled roster.
	contenders, err := seed.LoadContendersFile("../../seeds/contenders.json")
	if err != nil {
		t.Fatalf("LoadContendersFile: %v", err)
	}
	if err := seed.UpsertAll(ctx, pool, contenders, nil); err != nil {
		t.Fatalf("seed.UpsertAll contenders: %v", err)
	}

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

func TestDomainsAndMatrixIntegration(t *testing.T) {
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
	handler := api.NewHandler(api.ServerOptions{
		RunnerLocation: "EU (Helsinki)",
		JudgeMode:      "none",
		BenchStore:     store,
	})

	// 1. Empty DB state: GET /api/v1/domains and GET /api/v1/matrix return clean HTTP 200 with empty [] arrays and null run_id.
	emptyDomRec := httptest.NewRecorder()
	handler.ServeHTTP(emptyDomRec, httptest.NewRequest(http.MethodGet, "/api/v1/domains", nil))
	if emptyDomRec.Code != http.StatusOK {
		t.Fatalf("empty GET /api/v1/domains status = %d, want 200 (body=%s)", emptyDomRec.Code, emptyDomRec.Body.String())
	}
	for _, want := range []string{`"domains":[]`, `"categories":[]`, `"anti_bot_vendors":[]`} {
		if !strings.Contains(emptyDomRec.Body.String(), want) {
			t.Fatalf("empty domains body missing %s: %s", want, emptyDomRec.Body.String())
		}
	}

	emptyMatRec := httptest.NewRecorder()
	handler.ServeHTTP(emptyMatRec, httptest.NewRequest(http.MethodGet, "/api/v1/matrix", nil))
	if emptyMatRec.Code != http.StatusOK {
		t.Fatalf("empty GET /api/v1/matrix status = %d, want 200 (body=%s)", emptyMatRec.Code, emptyMatRec.Body.String())
	}
	for _, want := range []string{`"run_id":null`, `"completed_at":null`, `"contenders":[]`, `"domains":[]`, `"cells":[]`} {
		if !strings.Contains(emptyMatRec.Body.String(), want) {
			t.Fatalf("empty matrix body missing %s: %s", want, emptyMatRec.Body.String())
		}
	}

	// 2. Seed contenders and custom enabled + disabled targets (no completed daily run yet).
	contenders, err := seed.LoadContendersFile("../../seeds/contenders.json")
	if err != nil {
		t.Fatalf("LoadContendersFile: %v", err)
	}
	if err := seed.UpsertAll(ctx, pool, contenders[:3], nil); err != nil {
		t.Fatalf("seed.UpsertAll contenders: %v", err)
	}
	cFastLowMem := contenders[0].Slug
	cFastHighMem := contenders[1].Slug
	cTopSuccess := contenders[2].Slug

	tRetailAkamai, err := store.CreateTarget(ctx, db.Target{
		Domain:   "shop.example.com",
		URL:      "https://shop.example.com/",
		Category: "retail",
		AntiBot:  "Akamai",
		Enabled:  true,
	})
	if err != nil {
		t.Fatalf("CreateTarget shop: %v", err)
	}
	tTravelCF, err := store.CreateTarget(ctx, db.Target{
		Domain:   "air.example.com",
		URL:      "https://air.example.com/",
		Category: "travel",
		AntiBot:  "Cloudflare",
		Enabled:  true,
	})
	if err != nil {
		t.Fatalf("CreateTarget air: %v", err)
	}
	tDisabled, err := store.CreateTarget(ctx, db.Target{
		Domain:   "disabled.example.com",
		URL:      "https://disabled.example.com/",
		Category: "finance",
		AntiBot:  "DataDome",
		Enabled:  false,
	})
	if err != nil {
		t.Fatalf("CreateTarget disabled: %v", err)
	}

	// GET /api/v1/domains returns only active targets ordered by domain ASC with sorted distinct facets.
	domRec := httptest.NewRecorder()
	handler.ServeHTTP(domRec, httptest.NewRequest(http.MethodGet, "/api/v1/domains", nil))
	if domRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/domains status = %d, want 200", domRec.Code)
	}
	var domResp api.DomainsResponse
	if err := json.Unmarshal(domRec.Body.Bytes(), &domResp); err != nil {
		t.Fatalf("decode domains response: %v", err)
	}
	if len(domResp.Domains) != 2 || domResp.Domains[0].Domain != "air.example.com" || domResp.Domains[1].Domain != "shop.example.com" {
		t.Fatalf("domains = %+v, want [air.example.com, shop.example.com]", domResp.Domains)
	}
	if !slices.Equal(domResp.Categories, []string{"retail", "travel"}) {
		t.Fatalf("categories = %v, want [retail travel]", domResp.Categories)
	}
	if !slices.Equal(domResp.AntiBotVendors, []string{"Akamai", "Cloudflare"}) {
		t.Fatalf("anti_bot_vendors = %v, want [Akamai Cloudflare]", domResp.AntiBotVendors)
	}

	// GET /api/v1/matrix before any completed daily run still returns active filtered domains with run_id: null.
	noRunMatRec := httptest.NewRecorder()
	handler.ServeHTTP(noRunMatRec, httptest.NewRequest(http.MethodGet, "/api/v1/matrix?category=retail", nil))
	if noRunMatRec.Code != http.StatusOK {
		t.Fatalf("no-run GET /api/v1/matrix?category=retail status = %d, want 200", noRunMatRec.Code)
	}
	var noRunMat api.MatrixResponse
	if err := json.Unmarshal(noRunMatRec.Body.Bytes(), &noRunMat); err != nil {
		t.Fatalf("decode no-run matrix: %v", err)
	}
	if noRunMat.RunID != nil || len(noRunMat.Contenders) != 0 || len(noRunMat.Cells) != 0 {
		t.Fatalf("expected nil run_id and empty contenders/cells before completed run, got %+v", noRunMat)
	}
	if len(noRunMat.Domains) != 1 || noRunMat.Domains[0].Domain != "shop.example.com" {
		t.Fatalf("filtered no-run domains = %+v, want [shop.example.com]", noRunMat.Domains)
	}

	// 3. Create a completed daily run with attempts containing sensitive visible_text_sample and error_message.
	// Also test legacy credential-bearing target URL projection on an existing row while preserving canonical query params.
	if _, err := pool.Exec(ctx,
		`UPDATE bench.targets SET url = $1 WHERE id = $2`,
		"https://legacyuser:legacypass@shop.example.com/item?intl=nosplash&api_key=leakme&lang=en-us#frag",
		tRetailAkamai.ID,
	); err != nil {
		t.Fatalf("seed legacy credential URL: %v", err)
	}
	wantSanitizedShopURL := "https://shop.example.com/item?intl=nosplash&lang=en-us"

	sanitizedDomRec := httptest.NewRecorder()
	handler.ServeHTTP(sanitizedDomRec, httptest.NewRequest(http.MethodGet, "/api/v1/domains", nil))
	if sanitizedDomRec.Code != http.StatusOK {
		t.Fatalf("sanitized GET /api/v1/domains status = %d, want 200", sanitizedDomRec.Code)
	}
	for _, leaked := range []string{"legacyuser", "legacypass", "leakme", "api_key"} {
		if strings.Contains(sanitizedDomRec.Body.String(), leaked) {
			t.Fatalf("GET /api/v1/domains leaked %q: %s", leaked, sanitizedDomRec.Body.String())
		}
	}
	var sanitizedDomResp api.DomainsResponse
	if err := json.Unmarshal(sanitizedDomRec.Body.Bytes(), &sanitizedDomResp); err != nil {
		t.Fatalf("decode sanitized domains: %v", err)
	}
	if sanitizedDomResp.Domains[1].URL != wantSanitizedShopURL {
		t.Fatalf("sanitized domains[1].url = %q, want %q", sanitizedDomResp.Domains[1].URL, wantSanitizedShopURL)
	}

	dailyRun, err := store.CreateRun(ctx, db.Run{
		RunType:        "daily",
		Status:         "running",
		RunnerLocation: "EU (Helsinki)",
		JudgeMode:      "none",
	})
	if err != nil {
		t.Fatalf("CreateRun: %v", err)
	}

	status200 := 200
	status403 := 403
	memLow := 120.0
	memHigh := 340.0
	ssID := "1234567890abcdef1234567890abcdef"
	errMsgSecret := "INTERNAL_ERROR_MESSAGE_SECRET_DO_NOT_EXPOSE"

	insertAttempt := func(a db.Attempt) {
		t.Helper()
		if _, err := store.InsertAttempt(ctx, a); err != nil {
			t.Fatalf("InsertAttempt(%s, %s): %v", a.ContenderSlug, a.TargetURL, err)
		}
	}

	// cTopSuccess: earlier blocked retry on old target_url, superseded by later pass on updated target_url.
	// Deduplication must keep ONLY the latest attempt per (domain, contender_slug) in both cells and contender rollups.
	insertAttempt(db.Attempt{
		RunID: dailyRun.ID, ContenderSlug: cTopSuccess, TargetID: &tRetailAkamai.ID, TargetURL: "https://shop.example.com/old-url",
		Verdict: "blocked", VerdictSource: "tier1", VerdictReason: "tier1_waf_stale",
		VisibleTextSample: "STALE_RETRY_SECRET",
		HTTPStatus:        &status403, TimingMS: 2500, PeakMemoryMB: &memHigh, MemoryScope: "container_cgroup",
	})

	// cTopSuccess: 2/2 pass (100%), slower latency -> ranks #1 overall.
	insertAttempt(db.Attempt{
		RunID: dailyRun.ID, ContenderSlug: cTopSuccess, TargetID: &tTravelCF.ID, TargetURL: tTravelCF.URL,
		Verdict: "pass", VerdictSource: "tier1", VerdictReason: "tier1_ok",
		VisibleTextSample: "SENSITIVE_VISIBLE_TEXT_EVIDENCE_1",
		HTTPStatus:        &status200, TimingMS: 900, PeakMemoryMB: &memHigh, MemoryScope: "container_cgroup",
		ScreenshotID: &ssID,
	})
	insertAttempt(db.Attempt{
		RunID: dailyRun.ID, ContenderSlug: cTopSuccess, TargetID: &tRetailAkamai.ID, TargetURL: tRetailAkamai.URL,
		Verdict: "pass", VerdictSource: "tier1", VerdictReason: "tier1_ok",
		VisibleTextSample: "SENSITIVE_VISIBLE_TEXT_EVIDENCE_2",
		HTTPStatus:        &status200, TimingMS: 900, PeakMemoryMB: &memHigh, MemoryScope: "container_cgroup",
	})

	// cFastLowMem: 1/2 pass (50%), latency p50 300ms, memory p50 120MB -> ranks #2 overall.
	insertAttempt(db.Attempt{
		RunID: dailyRun.ID, ContenderSlug: cFastLowMem, TargetID: &tTravelCF.ID, TargetURL: tTravelCF.URL,
		Verdict: "pass", VerdictSource: "tier1", VerdictReason: "tier1_ok",
		VisibleTextSample: "SENSITIVE_VISIBLE_TEXT_EVIDENCE_3",
		HTTPStatus:        &status200, TimingMS: 300, PeakMemoryMB: &memLow, MemoryScope: "container_cgroup",
	})
	insertAttempt(db.Attempt{
		RunID: dailyRun.ID, ContenderSlug: cFastLowMem, TargetID: &tRetailAkamai.ID, TargetURL: tRetailAkamai.URL,
		Verdict: "error", VerdictSource: "tier1", VerdictReason: "tier1_transport_error",
		VisibleTextSample: "SENSITIVE_VISIBLE_TEXT_EVIDENCE_4",
		ErrorMessage:      &errMsgSecret, TimingMS: 300, PeakMemoryMB: &memLow, MemoryScope: "container_cgroup",
	})

	// cFastHighMem: 1/2 pass (50%), latency p50 300ms, memory p50 340MB -> ranks #3 overall.
	insertAttempt(db.Attempt{
		RunID: dailyRun.ID, ContenderSlug: cFastHighMem, TargetID: &tTravelCF.ID, TargetURL: tTravelCF.URL,
		Verdict: "blocked", VerdictSource: "tier1", VerdictReason: "tier1_waf",
		VisibleTextSample: "SENSITIVE_VISIBLE_TEXT_EVIDENCE_5",
		HTTPStatus:        &status403, TimingMS: 300, PeakMemoryMB: &memHigh, MemoryScope: "container_cgroup",
	})
	insertAttempt(db.Attempt{
		RunID: dailyRun.ID, ContenderSlug: cFastHighMem, TargetID: &tRetailAkamai.ID, TargetURL: tRetailAkamai.URL,
		Verdict: "pass", VerdictSource: "tier1", VerdictReason: "tier1_ok",
		VisibleTextSample: "SENSITIVE_VISIBLE_TEXT_EVIDENCE_6",
		HTTPStatus:        &status200, TimingMS: 300, PeakMemoryMB: &memHigh, MemoryScope: "container_cgroup",
	})

	// Attempt against disabled target must NOT appear in matrix domains or cells.
	insertAttempt(db.Attempt{
		RunID: dailyRun.ID, ContenderSlug: cTopSuccess, TargetID: &tDisabled.ID, TargetURL: tDisabled.URL,
		Verdict: "pass", VerdictSource: "tier1", VerdictReason: "tier1_ok",
		VisibleTextSample: "DISABLED_TARGET_SECRET",
		HTTPStatus:        &status200, TimingMS: 250, PeakMemoryMB: &memLow, MemoryScope: "container_cgroup",
	})

	// Intentionally store full-run rollups that include the disabled target so we verify
	// GET /api/v1/matrix derives rankings strictly from the returned active deduplicated cells.
	rollups := metrics.ComputeRollups([]metrics.AttemptSample{
		{ContenderSlug: cTopSuccess, Verdict: "pass", TimingMS: 900, PeakMemoryMB: &memHigh},
		{ContenderSlug: cTopSuccess, Verdict: "pass", TimingMS: 900, PeakMemoryMB: &memHigh},
		{ContenderSlug: cTopSuccess, Verdict: "pass", TimingMS: 250, PeakMemoryMB: &memLow},
		{ContenderSlug: cFastLowMem, Verdict: "pass", TimingMS: 300, PeakMemoryMB: &memLow},
		{ContenderSlug: cFastLowMem, Verdict: "error", TimingMS: 300, PeakMemoryMB: &memLow},
		{ContenderSlug: cFastHighMem, Verdict: "blocked", TimingMS: 300, PeakMemoryMB: &memHigh},
		{ContenderSlug: cFastHighMem, Verdict: "pass", TimingMS: 300, PeakMemoryMB: &memHigh},
	})
	runVerTop := "1.65.2"
	for i := range rollups {
		if rollups[i].ContenderSlug == cTopSuccess {
			rollups[i].InstalledVersion = &runVerTop
		}
	}
	if err := store.SaveRunRollups(ctx, dailyRun.ID, rollups); err != nil {
		t.Fatalf("SaveRunRollups: %v", err)
	}
	// Re-saving rollups with a different version must preserve the already-recorded per-run version.
	differentVer := "9.9.9"
	retryRollups := append([]metrics.ContenderRollup(nil), rollups...)
	for i := range retryRollups {
		if retryRollups[i].ContenderSlug == cTopSuccess {
			retryRollups[i].InstalledVersion = &differentVer
		}
	}
	if err := store.SaveRunRollups(ctx, dailyRun.ID, retryRollups); err != nil {
		t.Fatalf("SaveRunRollups retry: %v", err)
	}
	// Update catalog versions AFTER saving rollups:
	// - cTopSuccess must keep its recorded per-run version (1.65.2), not 1.66.0 or 9.9.9.
	// - cFastLowMem had NULL per-run version and must stay nil on historical run views (no catalog backfill).
	if err := store.UpdateContenderInstalledVersion(ctx, cTopSuccess, "1.66.0"); err != nil {
		t.Fatalf("UpdateContenderInstalledVersion(%s): %v", cTopSuccess, err)
	}
	if err := store.UpdateContenderInstalledVersion(ctx, cFastLowMem, "2.0.0"); err != nil {
		t.Fatalf("UpdateContenderInstalledVersion(%s): %v", cFastLowMem, err)
	}
	runVersions, err := store.ListRunInstalledVersions(ctx, dailyRun.ID)
	if err != nil || runVersions[cTopSuccess] != runVerTop {
		t.Fatalf("ListRunInstalledVersions = (%+v, %v), want %s=%s", runVersions, err, cTopSuccess, runVerTop)
	}
	if err := store.MarkRunCompleted(ctx, dailyRun.ID, time.Now().UTC()); err != nil {
		t.Fatalf("MarkRunCompleted: %v", err)
	}

	// 4. Unfiltered GET /api/v1/matrix verifies ranking, deduplicated cells, URL sanitization, screenshots, and zero private leakage.
	fullMatRec := httptest.NewRecorder()
	handler.ServeHTTP(fullMatRec, httptest.NewRequest(http.MethodGet, "/api/v1/matrix", nil))
	if fullMatRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/matrix status = %d, want 200 (body=%s)", fullMatRec.Code, fullMatRec.Body.String())
	}
	fullBody := fullMatRec.Body.String()
	for _, forbidden := range []string{
		"visible_text_sample",
		"error_message",
		"SENSITIVE_VISIBLE_TEXT_EVIDENCE",
		"STALE_RETRY_SECRET",
		"tier1_waf_stale",
		"legacyuser",
		"legacypass",
		"leakme",
		"api_key",
		errMsgSecret,
		"disabled.example.com",
	} {
		if strings.Contains(fullBody, forbidden) {
			t.Fatalf("GET /api/v1/matrix leaked forbidden token %q: %s", forbidden, fullBody)
		}
	}

	var fullMat api.MatrixResponse
	if err := json.Unmarshal(fullMatRec.Body.Bytes(), &fullMat); err != nil {
		t.Fatalf("decode full matrix: %v", err)
	}
	if fullMat.RunID == nil || *fullMat.RunID != dailyRun.ID {
		t.Fatalf("matrix run_id = %v, want %q", fullMat.RunID, dailyRun.ID)
	}
	gotSlugs := []string{
		fullMat.Contenders[0].ContenderSlug,
		fullMat.Contenders[1].ContenderSlug,
		fullMat.Contenders[2].ContenderSlug,
	}
	wantSlugs := []string{cTopSuccess, cFastLowMem, cFastHighMem}
	if !slices.Equal(gotSlugs, wantSlugs) {
		t.Fatalf("unfiltered contender order = %v, want %v", gotSlugs, wantSlugs)
	}
	// cTopSuccess rollup in matrix must count only the 2 active deduplicated cells (not disabled target or stale retry)
	// and preserve the run-scoped installed_version (1.65.2) even after a later catalog update (1.66.0).
	if fullMat.Contenders[0].TotalAttempts != 2 || fullMat.Contenders[0].PassCount != 2 || fullMat.Contenders[0].SuccessRate != 100 {
		t.Fatalf("cTopSuccess matrix rollup = %+v, want 2/2 pass (100%%) from visible active cells only", fullMat.Contenders[0])
	}
	if fullMat.Contenders[0].InstalledVersion == nil || *fullMat.Contenders[0].InstalledVersion != runVerTop {
		t.Fatalf("cTopSuccess matrix installed_version = %v, want %q", fullMat.Contenders[0].InstalledVersion, runVerTop)
	}
	if fullMat.Contenders[1].InstalledVersion != nil {
		t.Fatalf("cFastLowMem matrix installed_version = %v, want nil (no catalog backfill onto historical run)", fullMat.Contenders[1].InstalledVersion)
	}
	board, err := store.LatestDailyLeaderboard(ctx, "", "")
	if err != nil || board == nil || len(board.Rows) < 2 {
		t.Fatalf("LatestDailyLeaderboard = (%+v, %v)", board, err)
	}
	if board.Rows[0].ContenderSlug != cTopSuccess || board.Rows[0].InstalledVersion == nil || *board.Rows[0].InstalledVersion != runVerTop {
		t.Fatalf("LatestDailyLeaderboard top row installed_version = %v, want %q", board.Rows[0].InstalledVersion, runVerTop)
	}
	if board.Rows[1].ContenderSlug == cFastLowMem && board.Rows[1].InstalledVersion != nil {
		t.Fatalf("LatestDailyLeaderboard cFastLowMem installed_version = %v, want nil", board.Rows[1].InstalledVersion)
	}
	if len(fullMat.Domains) != 2 || len(fullMat.Cells) != 6 {
		t.Fatalf("domains=%d cells=%d, want 2 and 6", len(fullMat.Domains), len(fullMat.Cells))
	}
	if fullMat.Domains[1].URL != wantSanitizedShopURL {
		t.Fatalf("matrix domains[1].url = %q, want %q", fullMat.Domains[1].URL, wantSanitizedShopURL)
	}

	// 4b. Category whose only attempts belong to a disabled target must return empty domains, cells, AND contenders.
	disabledCatRec := httptest.NewRecorder()
	handler.ServeHTTP(disabledCatRec, httptest.NewRequest(http.MethodGet, "/api/v1/matrix?category=finance", nil))
	if disabledCatRec.Code != http.StatusOK {
		t.Fatalf("disabled-category GET /api/v1/matrix status = %d, want 200", disabledCatRec.Code)
	}
	var disabledCatMat api.MatrixResponse
	if err := json.Unmarshal(disabledCatRec.Body.Bytes(), &disabledCatMat); err != nil {
		t.Fatalf("decode disabled-category matrix: %v", err)
	}
	if len(disabledCatMat.Domains) != 0 || len(disabledCatMat.Cells) != 0 || len(disabledCatMat.Contenders) != 0 {
		t.Fatalf("disabled-only category matrix = (domains=%d, cells=%d, contenders=%d), want all 0",
			len(disabledCatMat.Domains), len(disabledCatMat.Cells), len(disabledCatMat.Contenders))
	}

	foundScreenshotURL := false
	for _, cell := range fullMat.Cells {
		if cell.Domain == "air.example.com" && cell.ContenderSlug == cTopSuccess {
			wantURL := "/api/v1/screenshots/" + ssID + ".webp"
			if cell.ScreenshotURL == nil || *cell.ScreenshotURL != wantURL {
				t.Fatalf("expected screenshot_url %q, got %v", wantURL, cell.ScreenshotURL)
			}
			foundScreenshotURL = true
		}
	}
	if !foundScreenshotURL {
		t.Fatal("did not find expected cell with screenshot_url")
	}

	// 5. Filtered GET /api/v1/matrix?category=retail&anti_bot=akamai (case-insensitive) narrows domains, contenders, and cells.
	filteredRec := httptest.NewRecorder()
	handler.ServeHTTP(filteredRec, httptest.NewRequest(http.MethodGet, "/api/v1/matrix?category=RETAIL&anti_bot=akamai", nil))
	if filteredRec.Code != http.StatusOK {
		t.Fatalf("filtered GET /api/v1/matrix status = %d, want 200", filteredRec.Code)
	}
	if strings.Contains(filteredRec.Body.String(), "visible_text_sample") || strings.Contains(filteredRec.Body.String(), "error_message") {
		t.Fatalf("filtered matrix leaked private field: %s", filteredRec.Body.String())
	}
	var filteredMat api.MatrixResponse
	if err := json.Unmarshal(filteredRec.Body.Bytes(), &filteredMat); err != nil {
		t.Fatalf("decode filtered matrix: %v", err)
	}
	if len(filteredMat.Domains) != 1 || filteredMat.Domains[0].Domain != "shop.example.com" {
		t.Fatalf("filtered domains = %+v, want [shop.example.com]", filteredMat.Domains)
	}
	if len(filteredMat.Cells) != 3 {
		t.Fatalf("filtered cells = %d, want 3", len(filteredMat.Cells))
	}
	// On shop.example.com: cFastHighMem passed in 300ms (100%), cTopSuccess passed in 900ms (100%), cFastLowMem errored (0%).
	filteredSlugs := []string{
		filteredMat.Contenders[0].ContenderSlug,
		filteredMat.Contenders[1].ContenderSlug,
		filteredMat.Contenders[2].ContenderSlug,
	}
	wantFilteredSlugs := []string{cFastHighMem, cTopSuccess, cFastLowMem}
	if !slices.Equal(filteredSlugs, wantFilteredSlugs) {
		t.Fatalf("filtered contender order = %v, want %v", filteredSlugs, wantFilteredSlugs)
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

func TestMigration0010PurgeCrawleePython(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("TEST_DATABASE_URL"))
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is not set; skipping Postgres integration test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	pool := openDisposableTestPool(t, dsn)

	// Build a pre-0010 migration FS containing 0001..0009 so we can populate historical
	// crawlee-python data before applying 0010_purge_crawlee_python.sql.
	pre0010 := fstest.MapFS{}
	entries, err := fs.ReadDir(migrations.FS, ".")
	if err != nil {
		t.Fatalf("read migrations.FS: %v", err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") || entry.Name() >= "0010_" {
			continue
		}
		data, readErr := fs.ReadFile(migrations.FS, entry.Name())
		if readErr != nil {
			t.Fatalf("read %s: %v", entry.Name(), readErr)
		}
		pre0010[entry.Name()] = &fstest.MapFile{Data: data}
	}
	if _, err := db.MigrateFS(ctx, pool, pre0010); err != nil {
		t.Fatalf("apply pre-0010 migrations: %v", err)
	}

	// Seed retired crawlee-python alongside an active contender (playwright).
	for _, row := range []struct {
		slug, name, lang string
	}{
		{"crawlee-python", "Crawlee (Python)", "python"},
		{"playwright", "Playwright", "node"},
	} {
		if _, err := pool.Exec(ctx, `
			INSERT INTO bench.contenders
				(slug, display_name, kind, language, default_mode, headed, supports_screenshots, memory_scope, license, repo_url, enabled, live_test_enabled)
			VALUES ($1, $2, 'browser', $3, 'default', FALSE, TRUE, 'container_cgroup', 'Apache-2.0', 'https://example.com/' || $1, TRUE, TRUE)
		`, row.slug, row.name, row.lang); err != nil {
			t.Fatalf("insert contender %s: %v", row.slug, err)
		}
	}

	const (
		runID            = "11111111-1111-4111-8111-111111111111"
		cpScreenshot     = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		pwScreenshot     = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
		sharedScreenshot = "cccccccccccccccccccccccccccccccc"
	)
	if _, err := pool.Exec(ctx, `
		INSERT INTO bench.runs (id, run_type, status, runner_location, judge_mode, roster_slugs, started_at, completed_at)
		VALUES ($1, 'live', 'completed', 'UK (London)', 'none', ARRAY['crawlee-python', 'playwright'], NOW() - INTERVAL '1 hour', NOW())
	`, runID); err != nil {
		t.Fatalf("insert run: %v", err)
	}

	var cpAttemptID, pwAttemptID int64
	if err := pool.QueryRow(ctx, `
		INSERT INTO bench.attempts
			(run_id, contender_slug, target_url, verdict, verdict_source, http_status, timing_ms, peak_memory_mb, memory_scope, screenshot_id)
		VALUES ($1, 'crawlee-python', 'https://example.com/page', 'pass', 'tier1', 200, 1200, 180.5, 'container_cgroup', $2)
		RETURNING id
	`, runID, cpScreenshot).Scan(&cpAttemptID); err != nil {
		t.Fatalf("insert crawlee-python attempt: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO bench.attempts
			(run_id, contender_slug, target_url, verdict, verdict_source, http_status, timing_ms, peak_memory_mb, memory_scope, screenshot_id)
		VALUES ($1, 'crawlee-python', 'https://example.com/shared', 'pass', 'tier1', 200, 1100, 175.0, 'container_cgroup', $2)
	`, runID, sharedScreenshot); err != nil {
		t.Fatalf("insert crawlee-python shared attempt: %v", err)
	}
	if err := pool.QueryRow(ctx, `
		INSERT INTO bench.attempts
			(run_id, contender_slug, target_url, verdict, verdict_source, http_status, timing_ms, peak_memory_mb, memory_scope, screenshot_id)
		VALUES ($1, 'playwright', 'https://example.com/page', 'pass', 'tier1', 200, 900, 210.0, 'container_cgroup', $2)
		RETURNING id
	`, runID, pwScreenshot).Scan(&pwAttemptID); err != nil {
		t.Fatalf("insert playwright attempt: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO bench.attempts
			(run_id, contender_slug, target_url, verdict, verdict_source, http_status, timing_ms, peak_memory_mb, memory_scope, screenshot_id)
		VALUES ($1, 'playwright', 'https://example.com/shared', 'pass', 'tier1', 200, 950, 215.0, 'container_cgroup', $2)
	`, runID, sharedScreenshot); err != nil {
		t.Fatalf("insert playwright shared attempt: %v", err)
	}

	if _, err := pool.Exec(ctx, `
		INSERT INTO bench.run_contender_rollups
			(run_id, contender_slug, total_attempts, pass_count, blocked_count, error_count, success_rate, latency_p50_ms, latency_p95_ms, memory_p50_mb, memory_p95_mb)
		VALUES
			($1, 'crawlee-python', 2, 2, 0, 0, 1.0, 1150, 1200, 177.5, 180.5),
			($1, 'playwright', 2, 2, 0, 0, 1.0, 925, 950, 212.5, 215.0)
	`, runID); err != nil {
		t.Fatalf("insert rollups: %v", err)
	}

	if _, err := pool.Exec(ctx, `
		INSERT INTO bench.flagged_verdicts (attempt_id, reason, status)
		VALUES ($1, 'false_negative', 'open'), ($2, 'false_positive', 'open')
	`, cpAttemptID, pwAttemptID); err != nil {
		t.Fatalf("insert flagged verdicts: %v", err)
	}

	// Apply full migrations (including 0010_purge_crawlee_python.sql).
	applied, err := db.Migrate(ctx, pool)
	if err != nil {
		t.Fatalf("db.Migrate (0010): %v", err)
	}
	if applied < 1 {
		t.Fatalf("applied migrations = %d, want >= 1", applied)
	}

	// Re-execute 0010 SQL directly to confirm full idempotency.
	sql0010, err := fs.ReadFile(migrations.FS, "0010_purge_crawlee_python.sql")
	if err != nil {
		t.Fatalf("read 0010_purge_crawlee_python.sql: %v", err)
	}
	if _, err := pool.Exec(ctx, string(sql0010)); err != nil {
		t.Fatalf("re-execute 0010_purge_crawlee_python.sql: %v", err)
	}

	var count int
	for _, check := range []struct {
		name  string
		query string
		want  int
	}{
		{"contenders crawlee-python", `SELECT COUNT(*) FROM bench.contenders WHERE slug = 'crawlee-python'`, 0},
		{"attempts crawlee-python", `SELECT COUNT(*) FROM bench.attempts WHERE contender_slug = 'crawlee-python'`, 0},
		{"rollups crawlee-python", `SELECT COUNT(*) FROM bench.run_contender_rollups WHERE contender_slug = 'crawlee-python'`, 0},
		{"flagged crawlee-python", `SELECT COUNT(*) FROM bench.flagged_verdicts WHERE attempt_id = ` + fmt.Sprintf("%d", cpAttemptID), 0},
		{"contenders playwright preserved", `SELECT COUNT(*) FROM bench.contenders WHERE slug = 'playwright'`, 1},
		{"attempts playwright preserved", `SELECT COUNT(*) FROM bench.attempts WHERE contender_slug = 'playwright'`, 2},
		{"rollups playwright preserved", `SELECT COUNT(*) FROM bench.run_contender_rollups WHERE contender_slug = 'playwright'`, 1},
		{"flagged playwright preserved", `SELECT COUNT(*) FROM bench.flagged_verdicts WHERE attempt_id = ` + fmt.Sprintf("%d", pwAttemptID), 1},
	} {
		if err := pool.QueryRow(ctx, check.query).Scan(&count); err != nil {
			t.Fatalf("%s query failed: %v", check.name, err)
		}
		if count != check.want {
			t.Errorf("%s = %d, want %d", check.name, count, check.want)
		}
	}

	var roster []string
	if err := pool.QueryRow(ctx, `SELECT roster_slugs FROM bench.runs WHERE id = $1`, runID).Scan(&roster); err != nil {
		t.Fatalf("query roster_slugs: %v", err)
	}
	if !slices.Equal(roster, []string{"playwright"}) {
		t.Errorf("roster_slugs = %v, want [playwright]", roster)
	}

	// Assert directly against bench.pending_screenshot_deletions (not only via
	// ListPendingDeletions, which filters live attempts) that ONLY the unshared
	// crawlee-python screenshot was staged and the shared screenshot was NOT queued.
	rawPendingRows, err := pool.Query(ctx, `SELECT screenshot_id FROM bench.pending_screenshot_deletions ORDER BY screenshot_id`)
	if err != nil {
		t.Fatalf("query bench.pending_screenshot_deletions: %v", err)
	}
	var rawPending []string
	for rawPendingRows.Next() {
		var sid string
		if err := rawPendingRows.Scan(&sid); err != nil {
			t.Fatalf("scan pending_screenshot_deletions: %v", err)
		}
		rawPending = append(rawPending, sid)
	}
	rawPendingRows.Close()
	if err := rawPendingRows.Err(); err != nil {
		t.Fatalf("iterate pending_screenshot_deletions: %v", err)
	}
	if !slices.Equal(rawPending, []string{cpScreenshot}) {
		t.Errorf("raw bench.pending_screenshot_deletions = %v, want [%s]", rawPending, cpScreenshot)
	}

	var sharedRefCount int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM bench.attempts WHERE contender_slug = 'playwright' AND screenshot_id = $1`, sharedScreenshot).Scan(&sharedRefCount); err != nil {
		t.Fatalf("query playwright shared screenshot reference: %v", err)
	}
	if sharedRefCount != 1 {
		t.Errorf("playwright shared screenshot count = %d, want 1", sharedRefCount)
	}

	store := db.NewStore(pool)
	pending, err := store.ListPendingDeletions(ctx, 10)
	if err != nil {
		t.Fatalf("ListPendingDeletions: %v", err)
	}
	if !slices.Equal(pending, []string{cpScreenshot}) {
		t.Errorf("pending screenshot deletions = %v, want [%s]", pending, cpScreenshot)
	}
}

func TestMigration0011AndListEvidenceMismatches(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("TEST_DATABASE_URL"))
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is not set; skipping Postgres integration test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	pool := openDisposableTestPool(t, dsn)

	// 1. Apply migrations including 0011_attempt_evidence_quality.sql and verify full idempotency.
	applied1, err := db.Migrate(ctx, pool)
	if err != nil {
		t.Fatalf("db.Migrate #1: %v", err)
	}
	if applied1 < 11 {
		t.Fatalf("applied migrations = %d, want >= 11", applied1)
	}
	applied2, err := db.Migrate(ctx, pool)
	if err != nil {
		t.Fatalf("db.Migrate #2: %v", err)
	}
	if applied2 != 0 {
		t.Fatalf("second Migrate applied = %d, want 0", applied2)
	}
	sql0011, err := fs.ReadFile(migrations.FS, "0011_attempt_evidence_quality.sql")
	if err != nil {
		t.Fatalf("read 0011_attempt_evidence_quality.sql: %v", err)
	}
	if _, err := pool.Exec(ctx, string(sql0011)); err != nil {
		t.Fatalf("re-execute 0011_attempt_evidence_quality.sql: %v", err)
	}

	// 2. Seed contenders and targets, then create two distinct runs.
	contenders, err := seed.LoadContendersFile("../../seeds/contenders.json")
	if err != nil {
		t.Fatalf("LoadContendersFile: %v", err)
	}
	targets, err := seed.LoadTargetsFile("../../seeds/targets.json")
	if err != nil {
		t.Fatalf("LoadTargetsFile: %v", err)
	}
	if err := seed.UpsertAll(ctx, pool, contenders, targets); err != nil {
		t.Fatalf("seed.UpsertAll: %v", err)
	}
	if len(contenders) < 5 || len(targets) < 2 {
		t.Fatalf("expected at least 5 contenders and 2 targets, got %d and %d", len(contenders), len(targets))
	}

	store := db.NewStore(pool)
	listedTargets, err := store.ListTargets(ctx, true)
	if err != nil || len(listedTargets) < 2 {
		t.Fatalf("ListTargets = (%d, %v), want >= 2", len(listedTargets), err)
	}

	runA, err := store.CreateRun(ctx, db.Run{
		RunType:        "daily",
		Status:         "running",
		RunnerLocation: "EU (Helsinki)",
		JudgeMode:      "none",
	})
	if err != nil {
		t.Fatalf("CreateRun(runA): %v", err)
	}
	runB, err := store.CreateRun(ctx, db.Run{
		RunType:        "daily",
		Status:         "running",
		RunnerLocation: "EU (Helsinki)",
		JudgeMode:      "none",
	})
	if err != nil {
		t.Fatalf("CreateRun(runB): %v", err)
	}

	status200 := 200
	strPtr := func(s string) *string { return &s }
	shotBlank := "11111111111111111111111111111111"
	shotEmpty := "22222222222222222222222222222222"
	shotSparse := "33333333333333333333333333333333"
	shotTextMissing := "44444444444444444444444444444444"
	shotDecodeErr := "55555555555555555555555555555555"

	insertOne := func(a db.Attempt) int64 {
		t.Helper()
		id, inserted, insertErr := store.InsertAttemptIdempotent(ctx, a)
		if insertErr != nil || !inserted {
			t.Fatalf("InsertAttemptIdempotent(%+v) = (%d, %v, %v), want inserted=true", a, id, inserted, insertErr)
		}
		return id
	}

	// Non-mismatch rows that MUST NOT appear in ListEvidenceMismatchesForAdmin:
	verifiedID := insertOne(db.Attempt{
		RunID:           runA.ID,
		ContenderSlug:   contenders[0].Slug,
		TargetID:        &listedTargets[0].ID,
		TargetURL:       listedTargets[0].URL,
		Verdict:         "pass",
		VerdictSource:   "tier1",
		VerdictReason:   "ok_content_threshold",
		EvidenceQuality: "verified",
		HTTPStatus:      &status200,
		TimingMS:        120,
	})
	noShotID := insertOne(db.Attempt{
		RunID:           runA.ID,
		ContenderSlug:   contenders[1].Slug,
		TargetID:        &listedTargets[0].ID,
		TargetURL:       listedTargets[0].URL,
		Verdict:         "pass",
		VerdictSource:   "tier1",
		VerdictReason:   "ok_content_threshold",
		EvidenceQuality: "no_screenshot",
		HTTPStatus:      &status200,
		TimingMS:        130,
	})
	defaultUnknownID := insertOne(db.Attempt{
		RunID:         runA.ID,
		ContenderSlug: contenders[2].Slug,
		TargetID:      &listedTargets[0].ID,
		TargetURL:     listedTargets[0].URL,
		Verdict:       "pass",
		VerdictSource: "tier1",
		VerdictReason: "ok_content_threshold",
		// Empty EvidenceQuality must default to "unknown".
		HTTPStatus: &status200,
		TimingMS:   140,
	})
	blockedDegradedID := insertOne(db.Attempt{
		RunID:           runA.ID,
		ContenderSlug:   contenders[3].Slug,
		TargetID:        &listedTargets[0].ID,
		TargetURL:       listedTargets[0].URL,
		Verdict:         "blocked",
		VerdictSource:   "tier1",
		VerdictReason:   "screenshot_blank_ambiguous",
		EvidenceQuality: "degraded_blank",
		HTTPStatus:      &status200,
		TimingMS:        150,
	})
	errorDecodeID := insertOne(db.Attempt{
		RunID:           runA.ID,
		ContenderSlug:   contenders[4].Slug,
		TargetID:        &listedTargets[0].ID,
		TargetURL:       listedTargets[0].URL,
		Verdict:         "error",
		VerdictSource:   "tier1",
		VerdictReason:   "transport_timeout",
		EvidenceQuality: "decode_error",
		TimingMS:        160,
	})

	// Verify InsertAttemptIdempotent persisted evidence_quality accurately (including default 'unknown').
	for _, check := range []struct {
		id   int64
		want string
	}{
		{verifiedID, "verified"},
		{noShotID, "no_screenshot"},
		{defaultUnknownID, "unknown"},
		{blockedDegradedID, "degraded_blank"},
		{errorDecodeID, "decode_error"},
	} {
		var got string
		if err := pool.QueryRow(ctx, `SELECT evidence_quality FROM bench.attempts WHERE id = $1`, check.id).Scan(&got); err != nil {
			t.Fatalf("query evidence_quality for attempt %d: %v", check.id, err)
		}
		if got != check.want {
			t.Errorf("attempt %d evidence_quality = %q, want %q", check.id, got, check.want)
		}
	}

	// Mismatch rows (verdict = 'pass' + mismatch evidence_quality) across runA and runB:
	m1 := insertOne(db.Attempt{
		RunID:             runA.ID,
		ContenderSlug:     contenders[0].Slug,
		TargetID:          &listedTargets[1].ID,
		TargetURL:         listedTargets[1].URL,
		Verdict:           "pass",
		VerdictSource:     "tier2_jev",
		VerdictReason:     "jev_classified_pass",
		EvidenceQuality:   "degraded_blank",
		Title:             strPtr("Blank Shell"),
		VisibleTextSample: "nav footer",
		HTTPStatus:        &status200,
		TimingMS:          210,
		ScreenshotID:      &shotBlank,
	})
	m2 := insertOne(db.Attempt{
		RunID:             runA.ID,
		ContenderSlug:     contenders[1].Slug,
		TargetID:          &listedTargets[1].ID,
		TargetURL:         listedTargets[1].URL,
		Verdict:           "pass",
		VerdictSource:     "tier2_jev",
		VerdictReason:     "jev_classified_pass",
		EvidenceQuality:   "degraded_empty_body",
		Title:             strPtr("Empty Body Shell"),
		VisibleTextSample: "header menu",
		HTTPStatus:        &status200,
		TimingMS:          220,
		ScreenshotID:      &shotEmpty,
	})
	m3 := insertOne(db.Attempt{
		RunID:             runA.ID,
		ContenderSlug:     contenders[2].Slug,
		TargetID:          &listedTargets[1].ID,
		TargetURL:         listedTargets[1].URL,
		Verdict:           "pass",
		VerdictSource:     "tier1",
		VerdictReason:     "ok_content_threshold",
		EvidenceQuality:   "degraded_sparse",
		Title:             strPtr("Sparse Interstitial"),
		VisibleTextSample: "sparse body content",
		HTTPStatus:        &status200,
		TimingMS:          230,
		ScreenshotID:      &shotSparse,
	})
	m4 := insertOne(db.Attempt{
		RunID:             runB.ID,
		ContenderSlug:     contenders[0].Slug,
		TargetID:          &listedTargets[1].ID,
		TargetURL:         listedTargets[1].URL,
		Verdict:           "pass",
		VerdictSource:     "tier2_jev",
		VerdictReason:     "jev_classified_pass",
		EvidenceQuality:   "text_missing",
		Title:             strPtr("No Text SPA"),
		VisibleTextSample: "",
		HTTPStatus:        &status200,
		TimingMS:          240,
		ScreenshotID:      &shotTextMissing,
	})
	m5 := insertOne(db.Attempt{
		RunID:             runB.ID,
		ContenderSlug:     contenders[1].Slug,
		TargetID:          &listedTargets[1].ID,
		TargetURL:         listedTargets[1].URL,
		Verdict:           "pass",
		VerdictSource:     "tier1",
		VerdictReason:     "ok_content_threshold",
		EvidenceQuality:   "decode_error",
		Title:             strPtr("Corrupt Shot"),
		VisibleTextSample: "corrupt screenshot page",
		HTTPStatus:        &status200,
		TimingMS:          250,
		ScreenshotID:      &shotDecodeErr,
	})

	// Duplicate insert must remain idempotent and not create a second mismatch row.
	dupID, dupInserted, err := store.InsertAttemptIdempotent(ctx, db.Attempt{
		RunID:           runA.ID,
		ContenderSlug:   contenders[0].Slug,
		TargetID:        &listedTargets[1].ID,
		TargetURL:       listedTargets[1].URL,
		Verdict:         "pass",
		VerdictSource:   "tier1",
		EvidenceQuality: "verified",
		TimingMS:        999,
	})
	if err != nil || dupInserted || dupID != m1 {
		t.Fatalf("duplicate InsertAttemptIdempotent = (%d, %v, %v), want (%d, false, nil)", dupID, dupInserted, err, m1)
	}

	// Set explicit timestamps (with m2 and m3 sharing the exact same created_at) so
	// ORDER BY created_at DESC, id DESC (m5 > m4 > m3 > m2 > m1) is strictly verified.
	baseTime := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	for _, ts := range []struct {
		id int64
		at time.Time
	}{
		{m1, baseTime.Add(1 * time.Minute)},
		{m2, baseTime.Add(2 * time.Minute)},
		{m3, baseTime.Add(2 * time.Minute)}, // ties m2 on created_at; higher id (m3 > m2) must come first
		{m4, baseTime.Add(3 * time.Minute)},
		{m5, baseTime.Add(4 * time.Minute)},
	} {
		if _, err := pool.Exec(ctx, `UPDATE bench.attempts SET created_at = $1 WHERE id = $2`, ts.at, ts.id); err != nil {
			t.Fatalf("update created_at for attempt %d: %v", ts.id, err)
		}
	}

	// 3. Unfiltered ListEvidenceMismatchesForAdmin: only the 5 pass mismatches in DESC order.
	allMismatches, err := store.ListEvidenceMismatchesForAdmin(ctx, "", 50)
	if err != nil {
		t.Fatalf("ListEvidenceMismatchesForAdmin(all): %v", err)
	}
	wantAllIDs := []int64{m5, m4, m3, m2, m1}
	gotAllIDs := make([]int64, 0, len(allMismatches))
	for _, item := range allMismatches {
		gotAllIDs = append(gotAllIDs, item.AttemptID)
		if item.Verdict != "pass" {
			t.Errorf("mismatch attempt %d verdict = %q, want pass", item.AttemptID, item.Verdict)
		}
		if item.Domain != listedTargets[1].Domain {
			t.Errorf("mismatch attempt %d domain = %q, want %q", item.AttemptID, item.Domain, listedTargets[1].Domain)
		}
	}
	if !slices.Equal(gotAllIDs, wantAllIDs) {
		t.Fatalf("all mismatch IDs = %v, want %v", gotAllIDs, wantAllIDs)
	}
	if allMismatches[0].EvidenceQuality != "decode_error" ||
		allMismatches[0].ScreenshotURL == nil || !strings.HasSuffix(*allMismatches[0].ScreenshotURL, shotDecodeErr+".webp") {
		t.Errorf("newest mismatch item unexpected: %+v", allMismatches[0])
	}

	// 4. Filter by run_id.
	runAMismatches, err := store.ListEvidenceMismatchesForAdmin(ctx, runA.ID, 50)
	if err != nil {
		t.Fatalf("ListEvidenceMismatchesForAdmin(runA): %v", err)
	}
	gotRunAIDs := make([]int64, 0, len(runAMismatches))
	for _, item := range runAMismatches {
		gotRunAIDs = append(gotRunAIDs, item.AttemptID)
		if item.RunID != runA.ID {
			t.Errorf("runA filter returned item with run_id=%s", item.RunID)
		}
	}
	if !slices.Equal(gotRunAIDs, []int64{m3, m2, m1}) {
		t.Fatalf("runA mismatch IDs = %v, want %v", gotRunAIDs, []int64{m3, m2, m1})
	}

	runBMismatches, err := store.ListEvidenceMismatchesForAdmin(ctx, runB.ID, 50)
	if err != nil {
		t.Fatalf("ListEvidenceMismatchesForAdmin(runB): %v", err)
	}
	gotRunBIDs := make([]int64, 0, len(runBMismatches))
	for _, item := range runBMismatches {
		gotRunBIDs = append(gotRunBIDs, item.AttemptID)
	}
	if !slices.Equal(gotRunBIDs, []int64{m5, m4}) {
		t.Fatalf("runB mismatch IDs = %v, want %v", gotRunBIDs, []int64{m5, m4})
	}

	// Invalid run_id must be rejected cleanly with ErrInvalidInput.
	if _, err := store.ListEvidenceMismatchesForAdmin(ctx, "not-a-uuid", 10); !errors.Is(err, db.ErrInvalidInput) {
		t.Fatalf("ListEvidenceMismatchesForAdmin(invalid run_id) = %v, want ErrInvalidInput", err)
	}

	// 5. Limit cap.
	limited, err := store.ListEvidenceMismatchesForAdmin(ctx, "", 2)
	if err != nil {
		t.Fatalf("ListEvidenceMismatchesForAdmin(limit=2): %v", err)
	}
	gotLimitedIDs := make([]int64, 0, len(limited))
	for _, item := range limited {
		gotLimitedIDs = append(gotLimitedIDs, item.AttemptID)
	}
	if !slices.Equal(gotLimitedIDs, []int64{m5, m4}) {
		t.Fatalf("limit=2 mismatch IDs = %v, want %v", gotLimitedIDs, []int64{m5, m4})
	}
}

func TestMigration0012RetireDuplicateTargetsV2(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("TEST_DATABASE_URL"))
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is not set; skipping Postgres integration test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	pool := openDisposableTestPool(t, dsn)

	// 1. Apply migrations strictly up through 0011 (pre-0012 upgrade state).
	pre0012 := fstest.MapFS{}
	entries, err := fs.ReadDir(migrations.FS, ".")
	if err != nil {
		t.Fatalf("read migrations.FS: %v", err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") || entry.Name() >= "0012_" {
			continue
		}
		data, readErr := fs.ReadFile(migrations.FS, entry.Name())
		if readErr != nil {
			t.Fatalf("read %s: %v", entry.Name(), readErr)
		}
		pre0012[entry.Name()] = &fstest.MapFile{Data: data}
	}
	if _, err := db.MigrateFS(ctx, pool, pre0012); err != nil {
		t.Fatalf("apply pre-0012 migrations: %v", err)
	}

	// 2. Seed pre-v2 state at schema 0011: insert the 14 retired domains as enabled,
	//    set nordstrom.com to F5/Shape, and persist a historical daily run with an attempt,
	//    screenshot reference, and contender rollup referencing a retired domain.
	contenders, err := seed.LoadContendersFile("../../seeds/contenders.json")
	if err != nil {
		t.Fatalf("LoadContendersFile: %v", err)
	}
	targets, err := seed.LoadTargetsFile("../../seeds/targets.json")
	if err != nil {
		t.Fatalf("LoadTargetsFile: %v", err)
	}
	if err := seed.UpsertAll(ctx, pool, contenders, targets); err != nil {
		t.Fatalf("seed.UpsertAll: %v", err)
	}

	retiredDomains := []string{
		"kidsfootlocker.com",
		"champssports.com",
		"nordstromrack.com",
		"safeway.com",
		"commercialtrucktrader.com",
		"equipmenttrader.com",
		"aerotrader.com",
		"atvtrader.com",
		"hotpads.com",
		"apartmentguide.com",
		"alamo.com",
		"budget.com",
		"bedbathandbeyond.com",
		"jcpenney.com",
	}
	for _, dom := range retiredDomains {
		if _, err := pool.Exec(ctx, `
			INSERT INTO bench.targets (domain, url, category, anti_bot, enabled)
			VALUES ($1, $2, 'retail', 'Kasada', TRUE)
			ON CONFLICT (domain) DO UPDATE SET enabled = TRUE
		`, dom, "https://www."+dom+"/products"); err != nil {
			t.Fatalf("insert retired target %s: %v", dom, err)
		}
	}
	if _, err := pool.Exec(ctx, `UPDATE bench.targets SET anti_bot = 'F5/Shape' WHERE domain = 'nordstrom.com'`); err != nil {
		t.Fatalf("set nordstrom.com F5/Shape: %v", err)
	}

	var retiredID int64
	if err := pool.QueryRow(ctx, `SELECT id FROM bench.targets WHERE domain = 'kidsfootlocker.com'`).Scan(&retiredID); err != nil {
		t.Fatalf("lookup retired target id: %v", err)
	}
	store := db.NewStore(pool)
	run, err := store.CreateRun(ctx, db.Run{
		RunType:        "daily",
		Status:         "completed",
		RunnerLocation: "UK (London)",
		JudgeMode:      "none",
	})
	if err != nil {
		t.Fatalf("CreateRun: %v", err)
	}
	retiredShot := "dddddddddddddddddddddddddddddddd"
	if _, _, err := store.InsertAttemptIdempotent(ctx, db.Attempt{
		RunID:         run.ID,
		ContenderSlug: contenders[0].Slug,
		TargetID:      &retiredID,
		TargetURL:     "https://www.kidsfootlocker.com/products",
		Verdict:       "blocked",
		VerdictSource: "tier1",
		TimingMS:      500,
		ScreenshotID:  &retiredShot,
	}); err != nil {
		t.Fatalf("InsertAttemptIdempotent: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO bench.run_contender_rollups
			(run_id, contender_slug, total_attempts, pass_count, blocked_count, error_count, success_rate)
		VALUES ($1, $2, 1, 0, 1, 0, 0.0)
	`, run.ID, contenders[0].Slug); err != nil {
		t.Fatalf("insert historical rollup: %v", err)
	}

	// 3. Apply migration 0012 (and any later migrations) through db.Migrate.
	applied, err := db.Migrate(ctx, pool)
	if err != nil {
		t.Fatalf("db.Migrate (0012): %v", err)
	}
	if applied < 1 {
		t.Fatalf("applied migrations = %d, want >= 1", applied)
	}

	// 4. Verify all 14 retired rows exist and are disabled, nordstrom.com is Custom,
	//    historical attempt + screenshot reference + rollup survive, and active targets match seeds/targets.json.
	var totalRetired, disabledRetired int
	if err := pool.QueryRow(ctx, `
		SELECT COUNT(*), COUNT(*) FILTER (WHERE enabled = FALSE)
		FROM bench.targets
		WHERE domain = ANY($1)
	`, retiredDomains).Scan(&totalRetired, &disabledRetired); err != nil {
		t.Fatalf("query retired targets: %v", err)
	}
	if totalRetired != len(retiredDomains) || disabledRetired != len(retiredDomains) {
		t.Errorf("retired targets total=%d disabled=%d, want %d/%d", totalRetired, disabledRetired, len(retiredDomains), len(retiredDomains))
	}

	var nordstromBot string
	var nordstromUpdatedAt time.Time
	if err := pool.QueryRow(ctx, `SELECT anti_bot, updated_at FROM bench.targets WHERE domain = 'nordstrom.com'`).Scan(&nordstromBot, &nordstromUpdatedAt); err != nil {
		t.Fatalf("query nordstrom row: %v", err)
	}
	if nordstromBot != "Custom" {
		t.Errorf("nordstrom.com anti_bot = %q, want %q", nordstromBot, "Custom")
	}

	var retiredUpdatedBefore time.Time
	if err := pool.QueryRow(ctx, `SELECT MAX(updated_at) FROM bench.targets WHERE domain = ANY($1)`, retiredDomains).Scan(&retiredUpdatedBefore); err != nil {
		t.Fatalf("query retired updated_at before rerun: %v", err)
	}

	var preservedShot string
	if err := pool.QueryRow(ctx, `SELECT screenshot_id FROM bench.attempts WHERE target_id = $1 AND run_id = $2`, retiredID, run.ID).Scan(&preservedShot); err != nil {
		t.Fatalf("query preserved historical attempt: %v", err)
	}
	if preservedShot != retiredShot {
		t.Errorf("preserved screenshot_id = %q, want %q", preservedShot, retiredShot)
	}

	var preservedRollups int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM bench.run_contender_rollups WHERE run_id = $1 AND contender_slug = $2`, run.ID, contenders[0].Slug).Scan(&preservedRollups); err != nil {
		t.Fatalf("query preserved historical rollups: %v", err)
	}
	if preservedRollups != 1 {
		t.Errorf("preserved historical rollups = %d, want 1", preservedRollups)
	}

	var pendingDeletions int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM bench.pending_screenshot_deletions WHERE screenshot_id = $1`, retiredShot).Scan(&pendingDeletions); err != nil {
		t.Fatalf("query pending_screenshot_deletions: %v", err)
	}
	if pendingDeletions != 0 {
		t.Errorf("pending_screenshot_deletions for retired attempt = %d, want 0", pendingDeletions)
	}

	activeTargets, err := store.ListTargets(ctx, true)
	if err != nil {
		t.Fatalf("ListTargets(enabledOnly=true): %v", err)
	}
	if len(activeTargets) != len(targets) {
		t.Errorf("active targets count = %d, want %d", len(activeTargets), len(targets))
	}

	// 5. Re-executing 0012 SQL must be a strict no-op (updated_at unchanged on all touched rows).
	time.Sleep(15 * time.Millisecond)
	sql0012, err := fs.ReadFile(migrations.FS, "0012_retire_duplicate_targets_v2.sql")
	if err != nil {
		t.Fatalf("read 0012_retire_duplicate_targets_v2.sql: %v", err)
	}
	if _, err := pool.Exec(ctx, string(sql0012)); err != nil {
		t.Fatalf("re-execute 0012_retire_duplicate_targets_v2.sql: %v", err)
	}

	var retiredUpdatedAfter, nordstromUpdatedAfter time.Time
	if err := pool.QueryRow(ctx, `SELECT MAX(updated_at) FROM bench.targets WHERE domain = ANY($1)`, retiredDomains).Scan(&retiredUpdatedAfter); err != nil {
		t.Fatalf("query retired updated_at after rerun: %v", err)
	}
	if !retiredUpdatedAfter.Equal(retiredUpdatedBefore) {
		t.Errorf("retired updated_at changed on rerun: before=%v after=%v", retiredUpdatedBefore, retiredUpdatedAfter)
	}
	if err := pool.QueryRow(ctx, `SELECT updated_at FROM bench.targets WHERE domain = 'nordstrom.com'`).Scan(&nordstromUpdatedAfter); err != nil {
		t.Fatalf("query nordstrom updated_at after rerun: %v", err)
	}
	if !nordstromUpdatedAfter.Equal(nordstromUpdatedAt) {
		t.Errorf("nordstrom updated_at changed on rerun: before=%v after=%v", nordstromUpdatedAt, nordstromUpdatedAfter)
	}
}

func TestMigration0013RetireSecGov(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("TEST_DATABASE_URL"))
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is not set; skipping Postgres integration test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	pool := openDisposableTestPool(t, dsn)

	// 1. Apply migrations strictly up through 0012.
	pre0013 := fstest.MapFS{}
	entries, err := fs.ReadDir(migrations.FS, ".")
	if err != nil {
		t.Fatalf("read migrations.FS: %v", err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") || entry.Name() >= "0013_" {
			continue
		}
		data, readErr := fs.ReadFile(migrations.FS, entry.Name())
		if readErr != nil {
			t.Fatalf("read %s: %v", entry.Name(), readErr)
		}
		pre0013[entry.Name()] = &fstest.MapFile{Data: data}
	}
	if _, err := db.MigrateFS(ctx, pool, pre0013); err != nil {
		t.Fatalf("apply pre-0013 migrations: %v", err)
	}

	// 2. Seed current targets and re-insert enabled sec.gov to simulate pre-0013 staging DB.
	contenders, err := seed.LoadContendersFile("../../seeds/contenders.json")
	if err != nil {
		t.Fatalf("LoadContendersFile: %v", err)
	}
	targets, err := seed.LoadTargetsFile("../../seeds/targets.json")
	if err != nil {
		t.Fatalf("LoadTargetsFile: %v", err)
	}
	if err := seed.UpsertAll(ctx, pool, contenders, targets); err != nil {
		t.Fatalf("seed.UpsertAll: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO bench.targets (domain, url, category, anti_bot, enabled)
		VALUES ('sec.gov', 'https://www.sec.gov/edgar/searchedgar/companysearch', 'finance', 'Akamai', TRUE)
		ON CONFLICT (domain) DO UPDATE SET enabled = TRUE
	`); err != nil {
		t.Fatalf("insert sec.gov fixture: %v", err)
	}

	// 3. Apply migration 0013 via db.Migrate.
	applied, err := db.Migrate(ctx, pool)
	if err != nil {
		t.Fatalf("db.Migrate (0013): %v", err)
	}
	if applied < 1 {
		t.Fatalf("applied migrations = %d, want >= 1", applied)
	}

	var enabled bool
	var updatedBefore time.Time
	if err := pool.QueryRow(ctx, `SELECT enabled, updated_at FROM bench.targets WHERE domain = 'sec.gov'`).Scan(&enabled, &updatedBefore); err != nil {
		t.Fatalf("query sec.gov: %v", err)
	}
	if enabled {
		t.Errorf("sec.gov enabled = true, want false")
	}

	store := db.NewStore(pool)
	activeTargets, err := store.ListTargets(ctx, true)
	if err != nil {
		t.Fatalf("ListTargets(enabledOnly=true): %v", err)
	}
	if len(activeTargets) != len(targets) {
		t.Errorf("active targets count = %d, want %d", len(activeTargets), len(targets))
	}
	for _, tgt := range activeTargets {
		if tgt.Domain == "sec.gov" {
			t.Errorf("sec.gov must not appear in enabled targets after migration 0013")
		}
	}

	// 4. Re-executing 0013 SQL must be a no-op with updated_at unchanged.
	time.Sleep(15 * time.Millisecond)
	sql0013, err := fs.ReadFile(migrations.FS, "0013_retire_sec_gov.sql")
	if err != nil {
		t.Fatalf("read 0013_retire_sec_gov.sql: %v", err)
	}
	if _, err := pool.Exec(ctx, string(sql0013)); err != nil {
		t.Fatalf("re-execute 0013_retire_sec_gov.sql: %v", err)
	}
	var updatedAfter time.Time
	if err := pool.QueryRow(ctx, `SELECT updated_at FROM bench.targets WHERE domain = 'sec.gov'`).Scan(&updatedAfter); err != nil {
		t.Fatalf("query sec.gov updated_at after rerun: %v", err)
	}
	if !updatedAfter.Equal(updatedBefore) {
		t.Errorf("sec.gov updated_at changed on rerun: before=%v after=%v", updatedBefore, updatedAfter)
	}
}

func TestMigration0014PinInvisiblePlaywright0620(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("TEST_DATABASE_URL"))
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is not set; skipping Postgres integration test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	pool := openDisposableTestPool(t, dsn)

	// 1. Apply migrations strictly up through 0013.
	pre0014 := fstest.MapFS{}
	entries, err := fs.ReadDir(migrations.FS, ".")
	if err != nil {
		t.Fatalf("read migrations.FS: %v", err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") || entry.Name() >= "0014_" {
			continue
		}
		data, readErr := fs.ReadFile(migrations.FS, entry.Name())
		if readErr != nil {
			t.Fatalf("read %s: %v", entry.Name(), readErr)
		}
		pre0014[entry.Name()] = &fstest.MapFile{Data: data}
	}
	if _, err := db.MigrateFS(ctx, pool, pre0014); err != nil {
		t.Fatalf("apply pre-0014 migrations: %v", err)
	}

	// 2. Seed contenders/targets and restore pre-0014 invisible-playwright metadata.
	contenders, err := seed.LoadContendersFile("../../seeds/contenders.json")
	if err != nil {
		t.Fatalf("LoadContendersFile: %v", err)
	}
	targets, err := seed.LoadTargetsFile("../../seeds/targets.json")
	if err != nil {
		t.Fatalf("LoadTargetsFile: %v", err)
	}
	if err := seed.UpsertAll(ctx, pool, contenders, targets); err != nil {
		t.Fatalf("seed.UpsertAll: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		UPDATE bench.contenders
		SET version_pin = NULL,
		    license = 'MIT / MPL-2.0',
		    notes = 'MIT wrapper with MPL-2.0 patched Firefox binary and open C++ patches.'
		WHERE slug = 'invisible-playwright'
	`); err != nil {
		t.Fatalf("restore pre-0014 invisible-playwright row: %v", err)
	}

	// 3. Apply migration 0014 via db.Migrate.
	applied, err := db.Migrate(ctx, pool)
	if err != nil {
		t.Fatalf("db.Migrate (0014): %v", err)
	}
	if applied < 1 {
		t.Fatalf("applied migrations = %d, want >= 1", applied)
	}

	var versionPin, notes *string
	var license string
	var enabled, liveTestEnabled bool
	var updatedBefore time.Time
	if err := pool.QueryRow(ctx, `
		SELECT version_pin, license, notes, enabled, live_test_enabled, updated_at
		FROM bench.contenders
		WHERE slug = 'invisible-playwright'
	`).Scan(&versionPin, &license, &notes, &enabled, &liveTestEnabled, &updatedBefore); err != nil {
		t.Fatalf("query invisible-playwright: %v", err)
	}
	const wantNotes = "Pinned to 0.62.0, the last MIT AND Apache-2.0 release (invisible-core 72.86.0). 0.63.1+ is PolyForm Noncommercial (source-available). Patched Firefox binary MPL-2.0."
	if versionPin == nil || *versionPin != "0.62.0" {
		t.Errorf("invisible-playwright version_pin = %v, want \"0.62.0\"", versionPin)
	}
	if license != "MIT AND Apache-2.0 (pinned 0.62.0)" {
		t.Errorf("invisible-playwright license = %q, want %q", license, "MIT AND Apache-2.0 (pinned 0.62.0)")
	}
	if notes == nil || *notes != wantNotes {
		t.Errorf("invisible-playwright notes = %v, want %q", notes, wantNotes)
	}
	if !enabled || !liveTestEnabled {
		t.Errorf("invisible-playwright enabled=%v live_test_enabled=%v, want true/true", enabled, liveTestEnabled)
	}

	// 4. Re-executing 0014 SQL must be a strict no-op with updated_at unchanged.
	time.Sleep(15 * time.Millisecond)
	sql0014, err := fs.ReadFile(migrations.FS, "0014_pin_invisible_playwright_0620.sql")
	if err != nil {
		t.Fatalf("read 0014_pin_invisible_playwright_0620.sql: %v", err)
	}
	if _, err := pool.Exec(ctx, string(sql0014)); err != nil {
		t.Fatalf("re-execute 0014_pin_invisible_playwright_0620.sql: %v", err)
	}
	var updatedAfter time.Time
	if err := pool.QueryRow(ctx, `SELECT updated_at FROM bench.contenders WHERE slug = 'invisible-playwright'`).Scan(&updatedAfter); err != nil {
		t.Fatalf("query invisible-playwright updated_at after rerun: %v", err)
	}
	if !updatedAfter.Equal(updatedBefore) {
		t.Errorf("invisible-playwright updated_at changed on rerun: before=%v after=%v", updatedBefore, updatedAfter)
	}
}

func TestClaimNextJobForTypesIntegration(t *testing.T) {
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

	dailyRun, err := store.CreateRun(ctx, db.Run{
		RunType:        "daily",
		Status:         "queued",
		RunnerLocation: "UK (London)",
		JudgeMode:      "none",
	})
	if err != nil {
		t.Fatalf("CreateRun(daily): %v", err)
	}
	liveURL := "https://example.org"
	liveHost := "example.org"
	liveRun, err := store.CreateRun(ctx, db.Run{
		RunType:        "live",
		Status:         "queued",
		RunnerLocation: "UK (London)",
		JudgeMode:      "none",
		TargetURL:      &liveURL,
		NormalizedHost: &liveHost,
	})
	if err != nil {
		t.Fatalf("CreateRun(live): %v", err)
	}

	if _, err := store.EnqueueJob(ctx, "daily", dailyRun.ID, nil, 3); err != nil {
		t.Fatalf("EnqueueJob(daily): %v", err)
	}
	if _, err := store.EnqueueJob(ctx, "live", liveRun.ID, nil, 3); err != nil {
		t.Fatalf("EnqueueJob(live): %v", err)
	}

	// Reject unsupported job type filters.
	if _, err := store.ClaimNextJobForTypes(ctx, "worker-bad", 30*time.Second, []string{"bogus"}); !errors.Is(err, db.ErrInvalidInput) {
		t.Fatalf("ClaimNextJobForTypes(bogus) err = %v, want ErrInvalidInput", err)
	}

	// Daily worker claims daily job; live worker concurrently claims live job.
	dailyJob, err := store.ClaimNextJobForTypes(ctx, "daily-worker", 30*time.Second, []string{"daily", "snapshot"})
	if err != nil || dailyJob == nil || dailyJob.JobType != "daily" {
		t.Fatalf("ClaimNextJobForTypes(daily) = (%+v, %v), want daily job", dailyJob, err)
	}
	liveJob, err := store.ClaimNextJobForTypes(ctx, "live-worker", 30*time.Second, []string{"live"})
	if err != nil || liveJob == nil || liveJob.JobType != "live" {
		t.Fatalf("ClaimNextJobForTypes(live) = (%+v, %v), want live job", liveJob, err)
	}

	// No additional live or daily jobs remain claimable.
	if none, err := store.ClaimNextJobForTypes(ctx, "live-worker-2", 30*time.Second, []string{"live"}); err != nil || none != nil {
		t.Fatalf("second ClaimNextJobForTypes(live) = (%+v, %v), want (nil, nil)", none, err)
	}
	if none, err := store.ClaimNextJobForTypes(ctx, "daily-worker-2", 30*time.Second, []string{"daily", "snapshot"}); err != nil || none != nil {
		t.Fatalf("second ClaimNextJobForTypes(daily) = (%+v, %v), want (nil, nil)", none, err)
	}
}

func TestFinalizeRunWithClaimIntegration(t *testing.T) {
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
	contenders, err := seed.LoadContendersFile("../../seeds/contenders.json")
	if err != nil {
		t.Fatalf("LoadContendersFile: %v", err)
	}
	targets, err := seed.LoadTargetsFile("../../seeds/targets.json")
	if err != nil {
		t.Fatalf("LoadTargetsFile: %v", err)
	}
	if err := seed.UpsertAll(ctx, pool, contenders, targets); err != nil {
		t.Fatalf("seed.UpsertAll: %v", err)
	}

	store := db.NewStore(pool)
	liveURL := "https://example.org/claim-fence"
	liveHost := "example.org"
	run, err := store.CreateRun(ctx, db.Run{
		RunType:        "live",
		Status:         "queued",
		RunnerLocation: "UK (London)",
		JudgeMode:      "none",
		TargetURL:      &liveURL,
		NormalizedHost: &liveHost,
	})
	if err != nil {
		t.Fatalf("CreateRun: %v", err)
	}
	if _, err := store.EnqueueJob(ctx, "live", run.ID, nil, 3); err != nil {
		t.Fatalf("EnqueueJob: %v", err)
	}

	claim1, err := store.ClaimNextJobForTypes(ctx, "live-worker-1", 30*time.Second, []string{"live"})
	if err != nil || claim1 == nil || claim1.ClaimToken == nil {
		t.Fatalf("ClaimNextJobForTypes(1) = (%+v, %v)", claim1, err)
	}
	if err := store.MarkRunRunning(ctx, run.ID, time.Now().UTC()); err != nil {
		t.Fatalf("MarkRunRunning: %v", err)
	}

	rollups := []metrics.ContenderRollup{
		{
			ContenderSlug: "curl-cffi",
			TotalAttempts: 1,
			PassCount:     1,
			SuccessRate:   1.0,
		},
	}

	// Expire claim1's lease and let worker-2 reclaim it.
	if _, err := pool.Exec(ctx, `UPDATE bench.jobs SET lease_expires_at = NOW() - INTERVAL '1 second' WHERE id = $1`, claim1.ID); err != nil {
		t.Fatalf("expire claim1 lease: %v", err)
	}

	// Expired claim1 must be rejected without mutating run status or rollups.
	if err := store.FinalizeRunWithClaim(ctx, run.ID, rollups, time.Now().UTC(), claim1.ID, *claim1.ClaimToken); !errors.Is(err, db.ErrJobLeaseLost) {
		t.Fatalf("FinalizeRunWithClaim(expired claim1) = %v, want ErrJobLeaseLost", err)
	}

	claim2, err := store.ClaimNextJobForTypes(ctx, "live-worker-2", 30*time.Second, []string{"live"})
	if err != nil || claim2 == nil || claim2.ClaimToken == nil {
		t.Fatalf("ClaimNextJobForTypes(2) = (%+v, %v)", claim2, err)
	}

	// Reclaimed stale token from worker-1 must still be rejected.
	if err := store.FinalizeRunWithClaim(ctx, run.ID, rollups, time.Now().UTC(), claim1.ID, *claim1.ClaimToken); !errors.Is(err, db.ErrJobLeaseLost) {
		t.Fatalf("FinalizeRunWithClaim(reclaimed claim1) = %v, want ErrJobLeaseLost", err)
	}
	gotRun, err := store.GetRun(ctx, run.ID)
	if err != nil {
		t.Fatalf("GetRun after rejected claim1: %v", err)
	}
	if gotRun.Status != "running" {
		t.Fatalf("run status after rejected finalize = %q, want running", gotRun.Status)
	}

	// Active claim2 succeeds and atomically marks the run completed with rollups.
	if err := store.FinalizeRunWithClaim(ctx, run.ID, rollups, time.Now().UTC(), claim2.ID, *claim2.ClaimToken); err != nil {
		t.Fatalf("FinalizeRunWithClaim(active claim2): %v", err)
	}
	gotRun, err = store.GetRun(ctx, run.ID)
	if err != nil {
		t.Fatalf("GetRun after active claim2: %v", err)
	}
	if gotRun.Status != "completed" || gotRun.CompletedAt == nil {
		t.Fatalf("run after active finalize = (status=%q, completedAt=%v), want completed", gotRun.Status, gotRun.CompletedAt)
	}
}
