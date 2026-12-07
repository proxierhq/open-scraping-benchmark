package db

import (
	"context"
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
	if len(files) < 3 ||
		files[0] != "0001_init_bench.sql" ||
		files[1] != "0002_attempt_verdict_evidence.sql" ||
		files[2] != "0003_queue_and_pending_deletions.sql" {
		t.Fatalf("embedded SQL files = %v, want 0001, 0002, 0003 in order", files)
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
