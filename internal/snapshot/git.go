package snapshot

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// GitPublisherConfig configures the rolling daily snapshot Git committer.
type GitPublisherConfig struct {
	RepoURL       string
	Branch        string
	BotName       string
	BotEmail      string
	Token         string
	Subdir        string
	RetentionDays int
	TempRoot      string
}

// GitPublisher commits and pushes rolling 30-day daily benchmark snapshots
// to the target git branch with `[skip ci]`, passing auth exclusively through
// a temporary GIT_ASKPASS helper script (never embedding tokens in URLs or logs).
type GitPublisher struct {
	repoURL       string
	branch        string
	botName       string
	botEmail      string
	token         string
	subdir        string
	retentionDays int
	tempRoot      string
}

// NewGitPublisher validates cfg and constructs a GitPublisher.
func NewGitPublisher(cfg GitPublisherConfig) (*GitPublisher, error) {
	repoURL := strings.TrimSpace(cfg.RepoURL)
	if repoURL == "" {
		return nil, errors.New("snapshot: git repo URL is required")
	}
	// Reject embedded credentials in repo URL so tokens only flow via GIT_ASKPASS.
	if u, err := url.Parse(repoURL); err == nil && u.User != nil {
		return nil, errors.New("snapshot: git repo URL must not embed credentials; pass Token instead")
	}

	branch := strings.TrimSpace(cfg.Branch)
	if branch == "" {
		branch = "main"
	}
	botName := strings.TrimSpace(cfg.BotName)
	if botName == "" {
		botName = "proxier-benchmark-bot"
	}
	botEmail := strings.TrimSpace(cfg.BotEmail)
	if botEmail == "" {
		botEmail = "bot@proxier.com"
	}
	subdir := strings.TrimSpace(cfg.Subdir)
	if subdir == "" {
		subdir = DefaultSubdir
	}
	subdir = filepath.Clean(subdir)
	if filepath.IsAbs(subdir) || strings.HasPrefix(subdir, "..") {
		return nil, fmt.Errorf("snapshot: invalid subdir %q", cfg.Subdir)
	}

	retention := cfg.RetentionDays
	if retention <= 0 {
		retention = DefaultRetentionDays
	}

	return &GitPublisher{
		repoURL:       repoURL,
		branch:        branch,
		botName:       botName,
		botEmail:      botEmail,
		token:         strings.TrimSpace(cfg.Token),
		subdir:        subdir,
		retentionDays: retention,
		tempRoot:      strings.TrimSpace(cfg.TempRoot),
	}, nil
}

// PublishDailySnapshot clones the configured branch into a clean temporary working
// copy, writes the daily snapshot and prunes snapshots strictly older than
// retentionDays, commits with `[skip ci]`, and pushes back to origin.
func (p *GitPublisher) PublishDailySnapshot(ctx context.Context, snap DailySnapshot) error {
	if p == nil {
		return errors.New("snapshot: git publisher is nil")
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	snapDate, err := resolveSnapshotDate(snap)
	if err != nil {
		return err
	}
	dateStr := snapDate.UTC().Format(dateLayout)

	workDir, err := os.MkdirTemp(p.tempRoot, "proxier-snapshot-*")
	if err != nil {
		return fmt.Errorf("snapshot: create work dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(workDir) }()

	var extraEnv []string
	if p.token != "" {
		askpassDir, err := os.MkdirTemp(p.tempRoot, "proxier-git-askpass-*")
		if err != nil {
			return fmt.Errorf("snapshot: create askpass dir: %w", err)
		}
		defer func() { _ = os.RemoveAll(askpassDir) }()

		scriptPath := filepath.Join(askpassDir, "askpass.sh")
		const scriptBody = "#!/bin/sh\ncase \"$1\" in\n  *Username*|*username*) printf '%s\\n' \"${PROXIER_GIT_USER}\" ;;\n  *) printf '%s\\n' \"${PROXIER_GIT_TOKEN}\" ;;\nesac\n"
		if err := os.WriteFile(scriptPath, []byte(scriptBody), 0o700); err != nil {
			return fmt.Errorf("snapshot: write askpass script: %w", err)
		}
		extraEnv = []string{
			"GIT_ASKPASS=" + scriptPath,
			"PROXIER_GIT_USER=x-access-token",
			"PROXIER_GIT_TOKEN=" + p.token,
		}
	}

	repoDir := filepath.Join(workDir, "repo")
	if err := p.runGit(ctx, workDir, extraEnv,
		"clone", "--depth", "1", "--branch", p.branch, "--single-branch", p.repoURL, repoDir,
	); err != nil {
		return fmt.Errorf("snapshot: %w", err)
	}

	snapDir := filepath.Join(repoDir, p.subdir)
	if _, _, err := WriteAndPrune(snapDir, snapDate, snap, p.retentionDays); err != nil {
		return err
	}

	if err := p.runGit(ctx, repoDir, extraEnv, "config", "user.name", p.botName); err != nil {
		return fmt.Errorf("snapshot: %w", err)
	}
	if err := p.runGit(ctx, repoDir, extraEnv, "config", "user.email", p.botEmail); err != nil {
		return fmt.Errorf("snapshot: %w", err)
	}

	if err := p.runGit(ctx, repoDir, extraEnv, "add", "-A", "--", p.subdir); err != nil {
		return fmt.Errorf("snapshot: %w", err)
	}

	// Check if anything is staged; skip empty commits cleanly.
	if err := p.runGit(ctx, repoDir, extraEnv, "diff", "--cached", "--quiet"); err == nil {
		return nil
	}

	commitMsg := fmt.Sprintf("chore(data): daily benchmark snapshot %s [skip ci]", dateStr)
	if err := p.runGit(ctx, repoDir, extraEnv, "commit", "-m", commitMsg); err != nil {
		return fmt.Errorf("snapshot: %w", err)
	}

	if err := p.runGit(ctx, repoDir, extraEnv, "push", "origin", "HEAD:"+p.branch); err != nil {
		return fmt.Errorf("snapshot: %w", err)
	}

	return nil
}

func (p *GitPublisher) runGit(ctx context.Context, dir string, extraEnv []string, args ...string) error {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = dir
	cmd.Env = sanitizedGitEnv(os.Environ(), extraEnv)

	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard

	subcmd := "command"
	if len(args) > 0 && strings.TrimSpace(args[0]) != "" {
		subcmd = args[0]
	}

	err := cmd.Run()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return fmt.Errorf("git %s failed: exit status %d", subcmd, exitErr.ExitCode())
		}
		if ctx.Err() != nil {
			return fmt.Errorf("git %s canceled: %w", subcmd, ctx.Err())
		}
		return fmt.Errorf("git %s failed to execute", subcmd)
	}
	return nil
}

func sanitizedGitEnv(baseEnv, extraEnv []string) []string {
	out := make([]string, 0, len(baseEnv)+len(extraEnv)+10)
	for _, kv := range baseEnv {
		key, _, _ := strings.Cut(kv, "=")
		upper := strings.ToUpper(key)
		if strings.HasPrefix(upper, "GIT_TRACE") ||
			upper == "GIT_CURL_VERBOSE" ||
			upper == "GIT_TERMINAL_PROMPT" ||
			upper == "GIT_ASKPASS" ||
			strings.HasPrefix(upper, "PROXIER_GIT_") {
			continue
		}
		out = append(out, kv)
	}
	out = append(out,
		"GIT_TRACE=0",
		"GIT_TRACE2=0",
		"GIT_TRACE2_EVENT=0",
		"GIT_TRACE2_PERF=0",
		"GIT_CURL_VERBOSE=0",
		"GIT_TRACE_CURL=0",
		"GIT_TRACE_PACKET=0",
		"GIT_TRACE_SETUP=0",
		"GIT_TRACE_PERFORMANCE=0",
		"GIT_TERMINAL_PROMPT=0",
	)
	out = append(out, extraEnv...)
	return out
}

func resolveSnapshotDate(snap DailySnapshot) (time.Time, error) {
	if snap.Date != "" {
		t, err := time.Parse(dateLayout, strings.TrimSpace(snap.Date))
		if err != nil {
			return time.Time{}, fmt.Errorf("snapshot: invalid date %q: %w", snap.Date, err)
		}
		return t.UTC(), nil
	}
	if !snap.CompletedAt.IsZero() {
		return snap.CompletedAt.UTC(), nil
	}
	return time.Now().UTC(), nil
}
