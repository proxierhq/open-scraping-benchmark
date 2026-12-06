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
	if len(files) == 0 || files[0] != "0001_init_bench.sql" {
		t.Fatalf("embedded SQL files = %v, want 0001_init_bench.sql first", files)
	}

	raw, err := fs.ReadFile(migrations.FS, "0001_init_bench.sql")
	if err != nil {
		t.Fatalf("read 0001_init_bench.sql: %v", err)
	}
	sql := string(raw)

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
		if !strings.Contains(sql, tok) {
			t.Errorf("0001_init_bench.sql missing expected token %q", tok)
		}
	}
	if strings.Contains(strings.ToLower(sql), "auth.") {
		t.Errorf("0001_init_bench.sql must not touch the auth schema")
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
