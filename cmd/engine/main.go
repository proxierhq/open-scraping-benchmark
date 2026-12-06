package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/proxierhq/open-scraping-benchmark/internal/api"
	"github.com/proxierhq/open-scraping-benchmark/internal/config"
	"github.com/proxierhq/open-scraping-benchmark/internal/db"
	"github.com/proxierhq/open-scraping-benchmark/internal/seed"
)

type dbLeaderboardAdapter struct {
	store *db.Store
}

func (a dbLeaderboardAdapter) LatestDailyLeaderboard(ctx context.Context) (*api.LeaderboardSnapshot, error) {
	board, err := a.store.LatestDailyLeaderboard(ctx)
	if err != nil || board == nil {
		return nil, err
	}
	entries := make([]api.LeaderboardEntry, 0, len(board.Rows))
	for _, row := range board.Rows {
		entries = append(entries, api.LeaderboardEntry{
			ContenderRollup:     row.ContenderRollup,
			DisplayName:         row.DisplayName,
			Kind:                row.Kind,
			Language:            row.Language,
			DefaultMode:         row.DefaultMode,
			Headed:              row.Headed,
			SupportsScreenshots: row.SupportsScreenshots,
			MemoryScope:         row.MemoryScope,
			License:             row.License,
			RepoURL:             row.RepoURL,
			VersionPin:          row.VersionPin,
			Notes:               row.Notes,
		})
	}
	return &api.LeaderboardSnapshot{
		RunID:          board.RunID,
		RunnerLocation: board.RunnerLocation,
		JudgeMode:      board.JudgeMode,
		CompletedAt:    board.CompletedAt,
		Entries:        entries,
	}, nil
}

func main() {
	var (
		doMigrate      = flag.Bool("migrate", false, "apply embedded bench schema SQL migrations and exit")
		doSeed         = flag.Bool("seed", false, "idempotently upsert contenders and targets seeds and exit")
		contendersFile = flag.String("contenders-file", "seeds/contenders.json", "path to contenders seed JSON")
		targetsFile    = flag.String("targets-file", "seeds/targets.json", "path to targets seed JSON")
	)
	flag.Parse()

	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("invalid configuration: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *doMigrate || *doSeed {
		pool, err := db.NewPool(ctx, cfg.DatabaseURL)
		if err != nil {
			log.Fatalf("connect database: %v", err)
		}
		defer pool.Close()

		if *doMigrate {
			applied, err := db.Migrate(ctx, pool)
			if err != nil {
				log.Fatalf("apply migrations: %v", err)
			}
			log.Printf("bench schema migrations complete (%d newly applied)", applied)
		}

		if *doSeed {
			contenders, err := seed.LoadContendersFile(*contendersFile)
			if err != nil {
				log.Fatalf("load contenders seed: %v", err)
			}
			targets, err := seed.LoadTargetsFile(*targetsFile)
			if err != nil {
				log.Fatalf("load targets seed: %v", err)
			}
			if err := seed.UpsertAll(ctx, pool, contenders, targets); err != nil {
				log.Fatalf("upsert seeds: %v", err)
			}
			log.Printf("seed upsert complete (%d contenders, %d targets)", len(contenders), len(targets))
		}
		return
	}

	var store api.LeaderboardStore
	if cfg.DatabaseURL != "" {
		pool, err := db.NewPool(ctx, cfg.DatabaseURL)
		if err != nil {
			log.Fatalf("connect database: %v", err)
		}
		defer pool.Close()
		store = dbLeaderboardAdapter{store: db.NewStore(pool)}
	} else {
		log.Printf("DATABASE_URL is unset; starting API server with empty leaderboard store")
	}

	handler := api.NewHandler(api.ServerOptions{
		InternalAPISecret: cfg.InternalAPISecret,
		RunnerLocation:    cfg.RunnerLocation,
		JudgeMode:         cfg.VerdictJudge,
		Store:             store,
	})

	srv := &http.Server{
		Addr:              cfg.APIBindAddr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("benchmark engine listening on %s (mode=%s judge=%s location=%q)",
			cfg.APIBindAddr, cfg.RunnerMode, cfg.VerdictJudge, cfg.RunnerLocation)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		if err != nil {
			log.Fatalf("http server error: %v", err)
		}
	case <-ctx.Done():
		log.Printf("shutdown signal received; draining active requests")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			log.Fatalf("graceful shutdown failed: %v", err)
		}
		log.Printf("benchmark engine stopped cleanly")
	}
}
