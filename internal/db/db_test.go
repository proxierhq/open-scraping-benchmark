package db

import (
	"context"
	"encoding/json"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/proxierhq/open-scraping-benchmark/migrations"
)

func TestEmbeddedMigrationsBenchSchemaOnly(t *testing.T) {
	files, err := listSQLFiles(migrations.FS)
	if err != nil {
		t.Fatalf("listSQLFiles(migrations.FS) error: %v", err)
	}
	if len(files) < 4 ||
		files[0] != "0001_init_bench.sql" ||
		files[1] != "0002_attempt_verdict_evidence.sql" ||
		files[2] != "0003_queue_and_pending_deletions.sql" ||
		files[3] != "0004_flag_reviewer_note.sql" {
		t.Fatalf("embedded SQL files = %v, want 0001, 0002, 0003, 0004 in order", files)
	}

	raw, err := fs.ReadFile(migrations.FS, "0001_init_bench.sql")
	if err != nil {
		t.Fatalf("read 0001_init_bench.sql: %v", err)
	}
	sql0001 := string(raw)

	requiredTokens := []string{
		"CREATE SCHEMA IF NOT EXISTS bench",
		"bench.contenders",
		"supports_screenshots",
		"bench.targets",
		"bench.blocklist_domains",
		"bench.runs",
		"idx_bench_runs_live_cache",
		"bench.attempts",
		"bench.run_contender_rollups",
		"bench.flagged_verdicts",
	}
	for _, tok := range requiredTokens {
		if !strings.Contains(sql0001, tok) {
			t.Errorf("0001_init_bench.sql missing expected token %q", tok)
		}
	}

	raw0002, err := fs.ReadFile(migrations.FS, "0002_attempt_verdict_evidence.sql")
	if err != nil {
		t.Fatalf("read 0002_attempt_verdict_evidence.sql: %v", err)
	}
	sql0002 := string(raw0002)

	required0002Tokens := []string{
		"ALTER TABLE bench.attempts",
		"verdict_reason",
		"visible_text_sample",
		"char_length(visible_text_sample) <= 600",
	}
	for _, tok := range required0002Tokens {
		if !strings.Contains(sql0002, tok) {
			t.Errorf("0002_attempt_verdict_evidence.sql missing expected token %q", tok)
		}
	}

	raw0003, err := fs.ReadFile(migrations.FS, "0003_queue_and_pending_deletions.sql")
	if err != nil {
		t.Fatalf("read 0003_queue_and_pending_deletions.sql: %v", err)
	}
	sql0003 := string(raw0003)

	required0003Tokens := []string{
		"bench.jobs",
		"idx_bench_jobs_claimable",
		"bench.pending_screenshot_deletions",
		"REFERENCES bench.runs (id) ON DELETE CASCADE",
	}
	for _, tok := range required0003Tokens {
		if !strings.Contains(sql0003, tok) {
			t.Errorf("0003_queue_and_pending_deletions.sql missing expected token %q", tok)
		}
	}

	raw0004, err := fs.ReadFile(migrations.FS, "0004_flag_reviewer_note.sql")
	if err != nil {
		t.Fatalf("read 0004_flag_reviewer_note.sql: %v", err)
	}
	sql0004 := string(raw0004)

	required0004Tokens := []string{
		"ALTER TABLE bench.flagged_verdicts",
		"reviewer_note",
		"char_length(reviewer_note) <= 1000",
	}
	for _, tok := range required0004Tokens {
		if !strings.Contains(sql0004, tok) {
			t.Errorf("0004_flag_reviewer_note.sql missing expected token %q", tok)
		}
	}

	raw0009, err := fs.ReadFile(migrations.FS, "0009_retire_crawlee_python.sql")
	if err != nil {
		t.Fatalf("read 0009_retire_crawlee_python.sql: %v", err)
	}
	sql0009 := string(raw0009)
	for _, tok := range []string{
		"UPDATE bench.contenders",
		"enabled = FALSE",
		"live_test_enabled = FALSE",
		"'crawlee-python'",
	} {
		if !strings.Contains(sql0009, tok) {
			t.Errorf("0009_retire_crawlee_python.sql missing expected token %q", tok)
		}
	}
	if strings.Contains(strings.ToUpper(sql0009), "DELETE") {
		t.Errorf("0009_retire_crawlee_python.sql must disable crawlee-python without deleting historical rows")
	}

	raw0010, err := fs.ReadFile(migrations.FS, "0010_purge_crawlee_python.sql")
	if err != nil {
		t.Fatalf("read 0010_purge_crawlee_python.sql: %v", err)
	}
	sql0010 := string(raw0010)
	ordered0010Tokens := []string{
		"INSERT INTO bench.pending_screenshot_deletions",
		"DELETE FROM bench.flagged_verdicts",
		"DELETE FROM bench.attempts",
		"DELETE FROM bench.run_contender_rollups",
		"UPDATE bench.runs",
		"array_remove(roster_slugs, 'crawlee-python')",
		"DELETE FROM bench.contenders",
	}
	prevIdx := -1
	for _, tok := range ordered0010Tokens {
		idx := strings.Index(sql0010, tok)
		if idx < 0 {
			t.Errorf("0010_purge_crawlee_python.sql missing expected token %q", tok)
			continue
		}
		if idx < prevIdx {
			t.Errorf("0010_purge_crawlee_python.sql token %q appears out of FK-safe order", tok)
		}
		prevIdx = idx
	}

	raw0011, err := fs.ReadFile(migrations.FS, "0011_attempt_evidence_quality.sql")
	if err != nil {
		t.Fatalf("read 0011_attempt_evidence_quality.sql: %v", err)
	}
	sql0011 := string(raw0011)
	for _, tok := range []string{
		"ALTER TABLE bench.attempts",
		"ADD COLUMN IF NOT EXISTS evidence_quality TEXT NOT NULL DEFAULT 'unknown'",
		"'verified'",
		"'degraded_blank'",
		"'degraded_empty_body'",
		"'degraded_sparse'",
		"'text_missing'",
		"'no_screenshot'",
		"'decode_error'",
		"CREATE INDEX IF NOT EXISTS idx_bench_attempts_evidence_mismatches",
		"WHERE verdict = 'pass'",
	} {
		if !strings.Contains(sql0011, tok) {
			t.Errorf("0011_attempt_evidence_quality.sql missing expected token %q", tok)
		}
	}

	for _, name := range files {
		content, readErr := fs.ReadFile(migrations.FS, name)
		if readErr != nil {
			t.Fatalf("read %s: %v", name, readErr)
		}
		if strings.Contains(strings.ToLower(string(content)), "auth.") {
			t.Errorf("%s must not touch the auth schema", name)
		}
	}
}

func TestListSQLFilesSorting(t *testing.T) {
	memFS := fstest.MapFS{
		"0002_second.sql": {Data: []byte("SELECT 2;")},
		"0001_first.sql":  {Data: []byte("SELECT 1;")},
		"README.txt":      {Data: []byte("ignore me")},
	}
	files, err := listSQLFiles(memFS)
	if err != nil {
		t.Fatalf("listSQLFiles error: %v", err)
	}
	if len(files) != 2 || files[0] != "0001_first.sql" || files[1] != "0002_second.sql" {
		t.Fatalf("files = %v, want [0001_first.sql 0002_second.sql]", files)
	}
}

func TestNewPoolMalformedURLRedactsCredentials(t *testing.T) {
	_, err := NewPool(context.Background(), "postgres://dbuser:supersecretpass@bad host:notaport/proxier")
	if err == nil {
		t.Fatal("expected parse error for malformed DATABASE_URL")
	}
	if strings.Contains(err.Error(), "supersecretpass") || strings.Contains(err.Error(), "dbuser") {
		t.Fatalf("NewPool error leaked credentials: %q", err.Error())
	}
}

func TestValidateAndSanitizeTargetURL(t *testing.T) {
	canonicalURLs := []string{
		"https://www.mouser.com/ProductDetail/DFRobot/FIT1030?qs=6avfeC6zeS76UUpWZZX%252B0w%3D%3D",
		"https://www.bestbuy.com/?intl=nosplash",
		"https://www.booking.com/index.html?lang=en-us&selected_currency=USD",
		"https://www.yelp.com/search?find_desc=pizza&find_loc=New+York%2C+NY",
	}
	for _, raw := range canonicalURLs {
		gotValid, err := ValidateTargetURL(raw)
		if err != nil {
			t.Errorf("ValidateTargetURL(%q) unexpected error: %v", raw, err)
		}
		if gotValid != raw {
			t.Errorf("ValidateTargetURL(%q) = %q, want unchanged", raw, gotValid)
		}
		if gotPub := SanitizePublicTargetURL(raw); gotPub != raw {
			t.Errorf("SanitizePublicTargetURL(%q) = %q, want unchanged", raw, gotPub)
		}
	}

	rejected := []string{
		"https://alice:topsecret@shop.example.com/",
		"https://shop.example.com/?intl=nosplash&api_key=sk_live_123",
		"https://shop.example.com/?token=abc&lang=en",
		"https://shop.example.com/?access-token=xyz",
		"https://shop.example.com/?password=pw",
		"https://shop.example.com/?X-Amz-Credential=AKIAEXAMPLE%2F20261207%2Feu-north-1%2Fs3%2Faws4_request",
		"https://shop.example.com/?X-Amz-Security-Token=IQoJb3JpZ2luX2Vj",
		"https://shop.example.com/?X-Amz-Signature=deadbeef",
		"https://shop.example.com/?X-Goog-Signature=deadbeef",
		"ftp://shop.example.com/",
	}
	for _, raw := range rejected {
		if _, err := ValidateTargetURL(raw); err == nil {
			t.Errorf("ValidateTargetURL(%q) succeeded, want error", raw)
		}
	}

	gotSanitized := SanitizePublicTargetURL("https://alice:topsecret@shop.example.com/item?intl=nosplash&api_key=sk_live_123&X-Amz-Credential=cred&X-Amz-Security-Token=tok&X-Amz-Signature=sig&bad=%ZZ&lang=en-us&token=abc#frag")
	wantSanitized := "https://shop.example.com/item?intl=nosplash&lang=en-us"
	if gotSanitized != wantSanitized {
		t.Errorf("SanitizePublicTargetURL = %q, want %q", gotSanitized, wantSanitized)
	}
}

func TestAdminModelsJSONFields(t *testing.T) {
	run := Run{
		ID:             "11111111-1111-1111-1111-111111111111",
		RunType:        "daily",
		Status:         "completed",
		RunnerLocation: "EU (Helsinki)",
		JudgeMode:      "none",
		AttemptCount:   42,
	}
	rawRun, err := json.Marshal(run)
	if err != nil {
		t.Fatalf("marshal Run: %v", err)
	}
	if !strings.Contains(string(rawRun), `"attempt_count":42`) {
		t.Fatalf("Run JSON missing attempt_count: %s", string(rawRun))
	}

	// Verify zero attempt_count still serializes explicitly.
	run.AttemptCount = 0
	rawRunZero, err := json.Marshal(run)
	if err != nil {
		t.Fatalf("marshal zero Run: %v", err)
	}
	if !strings.Contains(string(rawRunZero), `"attempt_count":0`) {
		t.Fatalf("zero Run JSON missing attempt_count:0: %s", string(rawRunZero))
	}

	// Verify AdminFlagItem includes all evidence fields and reviewer_note even when nil.
	emptyFlag := AdminFlagItem{
		FlaggedVerdict: FlaggedVerdict{
			ID:        1,
			AttemptID: 10,
			Reason:    "false_positive",
			Status:    "open",
		},
		TimingMS:    320,
		MemoryScope: "container_cgroup",
	}
	rawFlag, err := json.Marshal(emptyFlag)
	if err != nil {
		t.Fatalf("marshal AdminFlagItem: %v", err)
	}
	for _, want := range []string{
		`"judge_model":null`,
		`"confidence":null`,
		`"timing_ms":320`,
		`"peak_memory_mb":null`,
		`"memory_scope":"container_cgroup"`,
		`"reviewer_note":null`,
	} {
		if !strings.Contains(string(rawFlag), want) {
			t.Errorf("AdminFlagItem JSON missing %s: %s", want, string(rawFlag))
		}
	}

	conf := 0.82
	reason := "ok_content_threshold"
	title := "Amazon.com"
	vis := "Click the button below"
	shot := "/api/v1/screenshots/0123456789abcdef0123456789abcdef.webp"
	mismatch := AdminEvidenceMismatchItem{
		AttemptID:         99,
		RunID:             "11111111-1111-1111-1111-111111111111",
		ContenderSlug:     "playwright",
		Domain:            "amazon.com",
		TargetURL:         "https://www.amazon.com/dp/B09V3KXJPB",
		Verdict:           "pass",
		VerdictSource:     "tier1",
		VerdictReason:     &reason,
		Confidence:        &conf,
		EvidenceQuality:   "degraded_empty_body",
		Title:             &title,
		VisibleTextSample: &vis,
		ScreenshotURL:     &shot,
	}
	rawMismatch, err := json.Marshal(mismatch)
	if err != nil {
		t.Fatalf("marshal AdminEvidenceMismatchItem: %v", err)
	}
	for _, want := range []string{
		`"attempt_id":99`,
		`"run_id":"11111111-1111-1111-1111-111111111111"`,
		`"contender_slug":"playwright"`,
		`"domain":"amazon.com"`,
		`"evidence_quality":"degraded_empty_body"`,
		`"visible_text_sample":"Click the button below"`,
		`"screenshot_url":"/api/v1/screenshots/0123456789abcdef0123456789abcdef.webp"`,
	} {
		if !strings.Contains(string(rawMismatch), want) {
			t.Errorf("AdminEvidenceMismatchItem JSON missing %s: %s", want, string(rawMismatch))
		}
	}
}
