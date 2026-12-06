package snapshot

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/proxierhq/open-scraping-benchmark/internal/metrics"
)

func TestWriteAndPruneCompactJSONAndRetention(t *testing.T) {
	dir := t.TempDir()

	// Pre-populate files:
	// - 31 days old -> strictly older than 30 days -> must be pruned
	// - 30 days old -> boundary -> must be retained
	// - 5 days old -> retained
	// - README.md -> unrelated file -> must be untouched
	oldFile := filepath.Join(dir, "2026-04-30.json")
	boundaryFile := filepath.Join(dir, "2026-05-01.json")
	recentFile := filepath.Join(dir, "2026-05-26.json")
	readmeFile := filepath.Join(dir, "README.md")

	for _, f := range []string{oldFile, boundaryFile, recentFile, readmeFile} {
		if err := os.WriteFile(f, []byte("{}\n"), 0o644); err != nil {
			t.Fatalf("seed %s: %v", f, err)
		}
	}

	mem50 := 215.5
	mem95 := 310.0
	status200 := 200
	conf := 0.94
	model := "jev-1.14"

	snapDate := time.Date(2026, 5, 31, 3, 15, 0, 0, time.UTC)
	snap := DailySnapshot{
		RunID:          "11111111-1111-1111-1111-111111111111",
		RunnerLocation: "EU (Helsinki)",
		JudgeMode:      "jev",
		CompletedAt:    snapDate,
		Contenders: []ContenderSummary{
			{
				ContenderRollup: metrics.ContenderRollup{
					ContenderSlug: "playwright",
					TotalAttempts: 1,
					PassCount:     1,
					SuccessRate:   100.0,
					LatencyP50MS:  1240,
					LatencyP95MS:  1240,
					MemoryP50MB:   &mem50,
					MemoryP95MB:   &mem95,
				},
				DisplayName: "Playwright",
				Kind:        "browser",
			},
		},
		Attempts: []AttemptRecord{
			{
				ContenderSlug: "playwright",
				Domain:        "example.com",
				Verdict:       "pass",
				VerdictReason: "tier1_ok",
				VerdictSource: "tier2_jev",
				JudgeModel:    &model,
				Confidence:    &conf,
				HTTPStatus:    &status200,
				TimingMS:      1240,
				PeakMemoryMB:  &mem50,
				MemoryScope:   "container_cgroup",
			},
		},
	}

	writtenPath, pruned, err := WriteAndPrune(dir, snapDate, snap, 30)
	if err != nil {
		t.Fatalf("WriteAndPrune error: %v", err)
	}
	if filepath.Base(writtenPath) != "2026-05-31.json" {
		t.Fatalf("writtenPath = %q, want 2026-05-31.json", writtenPath)
	}
	if len(pruned) != 1 || pruned[0] != "2026-04-30.json" {
		t.Fatalf("pruned = %v, want [2026-04-30.json]", pruned)
	}

	if _, err := os.Stat(oldFile); !os.IsNotExist(err) {
		t.Errorf("expected %s to be deleted", oldFile)
	}
	for _, kept := range []string{boundaryFile, recentFile, readmeFile, writtenPath} {
		if _, err := os.Stat(kept); err != nil {
			t.Errorf("expected %s to remain present: %v", kept, err)
		}
	}

	raw, err := os.ReadFile(writtenPath)
	if err != nil {
		t.Fatalf("read written snapshot: %v", err)
	}
	body := string(raw)
	for _, forbidden := range []string{"visible_text_sample", "<html", "proxy_url", "error_message"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("snapshot JSON unexpectedly contains forbidden field/token %q", forbidden)
		}
	}

	var decoded DailySnapshot
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal snapshot: %v", err)
	}
	if decoded.SchemaVersion != SchemaVersion {
		t.Errorf("schema_version = %d, want %d", decoded.SchemaVersion, SchemaVersion)
	}
	if decoded.Date != "2026-05-31" {
		t.Errorf("date = %q, want 2026-05-31", decoded.Date)
	}
	if len(decoded.RankingCriteria) != 3 {
		t.Errorf("ranking_criteria = %v, want 3 criteria", decoded.RankingCriteria)
	}
	if len(decoded.Contenders) != 1 || decoded.Contenders[0].SuccessRate != 100.0 {
		t.Errorf("unexpected contenders: %+v", decoded.Contenders)
	}
	if len(decoded.Attempts) != 1 || decoded.Attempts[0].JudgeModel == nil || *decoded.Attempts[0].JudgeModel != "jev-1.14" {
		t.Errorf("unexpected attempts: %+v", decoded.Attempts)
	}
}

func TestGitPublisherEndToEndLocalBareRepo(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not installed")
	}

	tmp := t.TempDir()
	bareRepo := filepath.Join(tmp, "origin.git")
	seedWork := filepath.Join(tmp, "seed")

	runGitCmd(t, tmp, "init", "--bare", "--initial-branch=main", bareRepo)
	runGitCmd(t, tmp, "clone", bareRepo, seedWork)
	runGitCmd(t, seedWork, "config", "user.name", "Test Seed")
	runGitCmd(t, seedWork, "config", "user.email", "seed@example.com")

	// Seed an outdated snapshot (40 days old) and a recent snapshot (5 days old) on origin/main.
	snapDir := filepath.Join(seedWork, "results", "daily")
	if err := os.MkdirAll(snapDir, 0o755); err != nil {
		t.Fatalf("mkdir seed results/daily: %v", err)
	}
	if err := os.WriteFile(filepath.Join(snapDir, "2026-04-20.json"), []byte(`{"date":"2026-04-20"}`+"\n"), 0o644); err != nil {
		t.Fatalf("write old snapshot: %v", err)
	}
	if err := os.WriteFile(filepath.Join(snapDir, "2026-05-26.json"), []byte(`{"date":"2026-05-26"}`+"\n"), 0o644); err != nil {
		t.Fatalf("write recent snapshot: %v", err)
	}
	runGitCmd(t, seedWork, "add", ".")
	runGitCmd(t, seedWork, "commit", "-m", "chore: initial snapshots")
	runGitCmd(t, seedWork, "push", "origin", "HEAD:main")

	pub, err := NewGitPublisher(GitPublisherConfig{
		RepoURL:       bareRepo,
		Branch:        "main",
		BotName:       "proxier-benchmark-bot",
		BotEmail:      "bot@proxier.com",
		RetentionDays: 30,
		TempRoot:      tmp,
	})
	if err != nil {
		t.Fatalf("NewGitPublisher error: %v", err)
	}

	snapDate := time.Date(2026, 5, 31, 2, 30, 0, 0, time.UTC)
	err = pub.PublishDailySnapshot(context.Background(), DailySnapshot{
		RunID:          "22222222-2222-2222-2222-222222222222",
		Date:           "2026-05-31",
		RunnerLocation: "EU (Helsinki)",
		JudgeMode:      "none",
		CompletedAt:    snapDate,
		Contenders: []ContenderSummary{
			{
				ContenderRollup: metrics.ContenderRollup{
					ContenderSlug: "curl-cffi",
					TotalAttempts: 1,
					PassCount:     1,
					SuccessRate:   100,
					LatencyP50MS:  420,
					LatencyP95MS:  420,
				},
			},
		},
		Attempts: []AttemptRecord{
			{
				ContenderSlug: "curl-cffi",
				Domain:        "example.com",
				Verdict:       "pass",
				VerdictReason: "tier1_ok",
				VerdictSource: "tier1",
				TimingMS:      420,
				MemoryScope:   "container_cgroup",
			},
		},
	})
	if err != nil {
		t.Fatalf("PublishDailySnapshot error: %v", err)
	}

	// Verify commit message, author, new snapshot present, and old snapshot pruned in bare repo.
	commitMsg := strings.TrimSpace(runGitCmd(t, bareRepo, "log", "-1", "--pretty=%s", "main"))
	wantMsg := "chore(data): daily benchmark snapshot 2026-05-31 [skip ci]"
	if commitMsg != wantMsg {
		t.Fatalf("commit message = %q, want %q", commitMsg, wantMsg)
	}

	treeFiles := runGitCmd(t, bareRepo, "ls-tree", "-r", "--name-only", "main")
	if !strings.Contains(treeFiles, "results/daily/2026-05-31.json") {
		t.Errorf("missing new snapshot in pushed tree:\n%s", treeFiles)
	}
	if !strings.Contains(treeFiles, "results/daily/2026-05-26.json") {
		t.Errorf("missing retained recent snapshot in pushed tree:\n%s", treeFiles)
	}
	if strings.Contains(treeFiles, "results/daily/2026-04-20.json") {
		t.Errorf("expected pruned old snapshot to be removed from git tree:\n%s", treeFiles)
	}
}

func TestGitPublisherRejectsEmbeddedCredentialsAndScrubsErrors(t *testing.T) {
	if _, err := NewGitPublisher(GitPublisherConfig{
		RepoURL: "https://user:secret@github.com/proxierhq/open-scraping-benchmark.git",
	}); err == nil {
		t.Fatal("expected error when RepoURL embeds credentials")
	}

	pub, err := NewGitPublisher(GitPublisherConfig{
		RepoURL:  filepath.Join(t.TempDir(), "nonexistent-repo.git"),
		Branch:   "main",
		Token:    "ghp_super_secret_token_value",
		TempRoot: t.TempDir(),
	})
	if err != nil {
		t.Fatalf("NewGitPublisher error: %v", err)
	}
	err = pub.PublishDailySnapshot(context.Background(), DailySnapshot{Date: "2026-05-31"})
	if err == nil {
		t.Fatal("expected clone error for nonexistent repo")
	}
	if strings.Contains(err.Error(), "ghp_super_secret_token_value") {
		t.Fatalf("error leaked git token: %q", err.Error())
	}
}

func runGitCmd(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
	return string(out)
}
