package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/proxierhq/open-scraping-benchmark/internal/adapter"
	"github.com/proxierhq/open-scraping-benchmark/internal/api"
	"github.com/proxierhq/open-scraping-benchmark/internal/blobstore"
	"github.com/proxierhq/open-scraping-benchmark/internal/config"
	"github.com/proxierhq/open-scraping-benchmark/internal/db"
	"github.com/proxierhq/open-scraping-benchmark/internal/egressproxy"
	"github.com/proxierhq/open-scraping-benchmark/internal/proxy"
	"github.com/proxierhq/open-scraping-benchmark/internal/runner"
	"github.com/proxierhq/open-scraping-benchmark/internal/seed"
	"github.com/proxierhq/open-scraping-benchmark/internal/snapshot"
	"github.com/proxierhq/open-scraping-benchmark/internal/ssrf"
	"github.com/proxierhq/open-scraping-benchmark/internal/verdict"
)

const janitorInterval = 15 * time.Minute

func main() {
	var (
		doMigrate      = flag.Bool("migrate", false, "apply embedded bench schema SQL migrations and exit")
		doSeed         = flag.Bool("seed", false, "idempotently upsert contenders and targets seeds and exit")
		judgeOverride  = flag.String("judge", "", "verdict judge mode override (none | jev)")
		contendersFile = flag.String("contenders-file", "seeds/contenders.json", "path to contenders seed JSON")
		targetsFile    = flag.String("targets-file", "seeds/targets.json", "path to targets seed JSON")
	)
	flag.Parse()

	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("invalid configuration: %v", err)
	}

	if trimmedJudge := strings.ToLower(strings.TrimSpace(*judgeOverride)); trimmedJudge != "" {
		cfg.VerdictJudge = trimmedJudge
		if err := cfg.Validate(); err != nil {
			log.Fatalf("invalid configuration after --judge override: %v", err)
		}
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

	logger := log.Default()

	var (
		store *db.Store
		blobs *blobstore.LocalNVMeStore
	)

	if cfg.DatabaseURL != "" {
		pool, err := db.NewPool(ctx, cfg.DatabaseURL)
		if err != nil {
			log.Fatalf("connect database: %v", err)
		}
		defer pool.Close()
		store = db.NewStore(pool)
	} else {
		log.Printf("DATABASE_URL is unset; starting API server without DB worker/scheduler")
	}

	if strings.TrimSpace(cfg.ScreenshotStorageDir) != "" {
		bs, err := blobstore.NewLocalNVMeStore(cfg.ScreenshotStorageDir)
		if err != nil {
			log.Fatalf("initialize screenshot blobstore: %v", err)
		}
		defer func() { _ = bs.Close() }()
		blobs = bs
	}

	verdictEngine, err := buildVerdictEngine(cfg)
	if err != nil {
		log.Fatalf("initialize verdict engine: %v", err)
	}

	proxySessions, err := buildProxySessions(cfg)
	if err != nil {
		log.Fatalf("initialize proxy session builder: %v", err)
	}

	var snapPublisher runner.SnapshotPublisher
	if cfg.SnapshotGitEnabled {
		pub, err := snapshot.NewGitPublisher(snapshot.GitPublisherConfig{
			RepoURL:  cfg.SnapshotGitRepoURL,
			Branch:   cfg.SnapshotGitBranch,
			BotName:  cfg.SnapshotGitBotName,
			BotEmail: cfg.SnapshotGitBotEmail,
			Token:    cfg.SnapshotGitToken,
		})
		if err != nil {
			log.Fatalf("initialize snapshot git publisher: %v", err)
		}
		snapPublisher = pub
	}

	var turnstileVerifier api.TurnstileVerifier
	if cfg.TurnstileSecretKey != "" {
		tv, err := api.NewCloudflareTurnstileVerifier(cfg.TurnstileSecretKey, "", nil)
		if err != nil {
			log.Fatalf("initialize turnstile verifier: %v", err)
		}
		turnstileVerifier = tv
	}

	eventHub := runner.NewEventHub()

	var blocklist ssrf.BlocklistMatcher
	if store != nil {
		blocklist = store
	}
	validator := ssrf.NewValidator(ssrf.ValidatorOptions{
		Blocklist: blocklist,
	})

	egressProxyServer, err := startEgressProxy(cfg, validator, logger)
	if err != nil {
		log.Fatalf("initialize egress SSRF proxy: %v", err)
	}
	var liveEgressProxy runner.LiveEgressProxy
	if egressProxyServer != nil {
		liveEgressProxy = egressProxyServer
		logger.Printf("egress SSRF proxy listening on %s (advertised=%s)", cfg.EgressProxyBindAddr, egressProxyServer.Addr())
	}

	rateLimiter := api.NewIPRateLimiter(cfg.LiveTestIPLimitPerHour, time.Hour, 0, nil)

	var bgWG sync.WaitGroup

	if store != nil {
		if blobs != nil {
			janitor, err := blobstore.NewJanitor(blobs, store, blobstore.WithLogger(logger))
			if err != nil {
				log.Fatalf("initialize screenshot janitor: %v", err)
			}
			bgWG.Add(1)
			go func() {
				defer bgWG.Done()
				if err := janitor.Run(ctx, janitorInterval); err != nil {
					logger.Printf("screenshot janitor exited with error: %v", err)
				}
			}()
		}

		var blobsIface blobstore.BlobStore
		if blobs != nil {
			blobsIface = blobs
		}

		benchRunner, err := runner.New(buildRunnerOptions(
			cfg,
			store,
			adapter.NewClient(nil),
			proxySessions,
			liveEgressProxy,
			validator,
			verdictEngine,
			blobsIface,
			eventHub,
			snapPublisher,
			logger,
		))
		if err != nil {
			log.Fatalf("initialize benchmark runner: %v", err)
		}

		host, _ := os.Hostname()
		if host == "" {
			host = "engine"
		}
		pid := os.Getpid()

		// Dedicated background worker for daily sweeps and snapshot publication.
		dailyWorker, err := runner.NewWorker(runner.WorkerOptions{
			Store:            store,
			Executor:         benchRunner,
			SnapshotExecutor: benchRunner,
			Events:           eventHub,
			WorkerID:         fmt.Sprintf("%s-daily-%d", host, pid),
			JobTypes:         []string{"daily", "snapshot"},
			Logger:           logger,
		})
		if err != nil {
			log.Fatalf("initialize daily job worker: %v", err)
		}
		bgWG.Add(1)
		go func() {
			defer bgWG.Done()
			if err := dailyWorker.Run(ctx); err != nil {
				logger.Printf("daily job worker exited with error: %v", err)
			}
		}()

		// Dedicated live-test worker pool so on-demand Live Tests run promptly
		// even while a daily benchmark sweep is in progress. Per-contender
		// priority gates inside benchRunner preserve strict concurrency = 1 per
		// adapter container during measurement.
		liveWorkerCount := cfg.LiveTestMaxConcurrent
		if liveWorkerCount <= 0 {
			liveWorkerCount = 1
		}
		for i := 0; i < liveWorkerCount; i++ {
			workerIdx := i + 1
			liveWorker, err := runner.NewWorker(runner.WorkerOptions{
				Store:    store,
				Executor: benchRunner,
				Events:   eventHub,
				WorkerID: fmt.Sprintf("%s-live-%d-%d", host, pid, workerIdx),
				JobTypes: []string{"live"},
				Logger:   logger,
			})
			if err != nil {
				log.Fatalf("initialize live job worker %d: %v", workerIdx, err)
			}
			bgWG.Add(1)
			go func() {
				defer bgWG.Done()
				if err := liveWorker.Run(ctx); err != nil {
					logger.Printf("live job worker %d exited with error: %v", workerIdx, err)
				}
			}()
		}

		scheduler, err := runner.NewDailyScheduler(runner.DailySchedulerOptions{
			Store:          store,
			RunnerLocation: cfg.RunnerLocation,
			JudgeMode:      cfg.VerdictJudge,
			UTCHour:        cfg.DailyScheduleUTCHour,
			UTCMinute:      cfg.DailyScheduleUTCMinute,
			Logger:         logger,
		})
		if err != nil {
			log.Fatalf("initialize daily scheduler: %v", err)
		}
		bgWG.Add(1)
		go func() {
			defer bgWG.Done()
			if err := scheduler.Run(ctx); err != nil {
				logger.Printf("daily scheduler exited with error: %v", err)
			}
		}()
	}

	var benchStore api.BenchStore
	if store != nil {
		benchStore = store
	}

	var blobsIface blobstore.BlobStore
	if blobs != nil {
		blobsIface = blobs
	}

	handler := api.NewHandler(api.ServerOptions{
		InternalAPISecret:       cfg.InternalAPISecret,
		RunnerLocation:          cfg.RunnerLocation,
		JudgeMode:               cfg.VerdictJudge,
		BenchStore:              benchStore,
		Blobs:                   blobsIface,
		Events:                  eventHub,
		Validator:               validator,
		Turnstile:               turnstileVerifier,
		RateLimiter:             rateLimiter,
		LiveTestHostCacheHours:  cfg.LiveTestHostCacheHours,
		LiveTestMaxConcurrent:   cfg.LiveTestMaxConcurrent,
		LiveTestEgressProtected: isLiveEgressProtected(cfg, egressProxyServer),
		TrustedProxyCIDRs:       cfg.TrustedProxyCIDRs,
		TrustCloudflareHeader:   cfg.TrustCloudflareHeader,
		ShutdownCtx:             ctx,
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
		stop()
		if egressProxyServer != nil {
			closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = egressProxyServer.Close(closeCtx)
			cancel()
		}
		bgWG.Wait()
		if err != nil {
			log.Fatalf("http server error: %v", err)
		}
	case <-ctx.Done():
		log.Printf("shutdown signal received; draining active requests and background workers")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			log.Printf("http graceful shutdown error: %v", err)
		}
		if egressProxyServer != nil {
			if err := egressProxyServer.Close(shutdownCtx); err != nil {
				log.Printf("egress proxy shutdown error: %v", err)
			}
		}
		bgWG.Wait()
		log.Printf("benchmark engine stopped cleanly")
	}
}

func startEgressProxy(cfg config.Config, validator *ssrf.Validator, logger *log.Logger) (*egressproxy.Server, error) {
	bindAddr := strings.TrimSpace(cfg.EgressProxyBindAddr)
	if cfg.RunnerMode == "live" {
		if bindAddr == "" {
			return nil, errors.New("EGRESS_PROXY_BIND_ADDR is required in live mode")
		}
		if err := runner.ValidateLiveEgressAddr(cfg.EgressProxyAdvertiseAddr); err != nil {
			return nil, fmt.Errorf("invalid EGRESS_PROXY_ADVERTISE_ADDR in live mode: %w", err)
		}
	}
	if bindAddr == "" {
		return nil, nil
	}

	ep, err := egressproxy.NewServer(egressproxy.Options{
		Validator:          validator,
		RequireSessionAuth: true,
		AdvertiseAddr:      cfg.EgressProxyAdvertiseAddr,
		Logger:             logger,
	})
	if err != nil {
		return nil, err
	}
	if _, err := ep.Start(bindAddr); err != nil {
		return nil, err
	}
	if cfg.RunnerMode == "live" && !isLiveEgressProtected(cfg, ep) {
		_ = ep.Close(context.Background())
		return nil, errors.New("egress SSRF proxy is not properly configured for live mode")
	}
	return ep, nil
}

func isLiveEgressProtected(cfg config.Config, ep *egressproxy.Server) bool {
	if ep == nil {
		return false
	}
	if cfg.RunnerMode != "live" {
		return true
	}
	return runner.ValidateLiveEgressAddr(cfg.EgressProxyAdvertiseAddr) == nil
}

func buildProxySessions(cfg config.Config) (runner.ProxySessionProvider, error) {
	if cfg.RunnerMode != "live" {
		return nil, nil
	}
	pb, err := proxy.NewSessionBuilder(cfg.ProxyURLTemplate)
	if err != nil {
		return nil, err
	}
	return pb, nil
}

func buildRunnerOptions(
	cfg config.Config,
	store runner.RunStore,
	adapterClient runner.AdapterClient,
	proxySessions runner.ProxySessionProvider,
	liveEgressProxy runner.LiveEgressProxy,
	validator *ssrf.Validator,
	verdictEngine *verdict.Engine,
	blobs blobstore.BlobStore,
	events *runner.EventHub,
	snapPublisher runner.SnapshotPublisher,
	logger *log.Logger,
) runner.Options {
	opts := runner.Options{
		Store:             store,
		AdapterClient:     adapterClient,
		AdapterURL:        runner.DefaultAdapterURLResolver(cfg.RunnerMode, cfg.AdapterMockURL, cfg.AdapterURLTemplate),
		Validator:         validator,
		VerdictEngine:     verdictEngine,
		Blobs:             blobs,
		Events:            events,
		SnapshotPublisher: snapPublisher,
		RunnerMode:        cfg.RunnerMode,
		Logger:            logger,
	}
	if proxySessions != nil {
		opts.ProxySessions = proxySessions
	}
	if liveEgressProxy != nil {
		opts.LiveEgressProxy = liveEgressProxy
	}
	return opts
}

func buildVerdictEngine(cfg config.Config) (*verdict.Engine, error) {
	if cfg.VerdictJudge != "jev" {
		return verdict.NewEngine(nil), nil
	}
	jevJudge, err := verdict.NewJevJudge(verdict.JevConfig{
		APIKey:   cfg.TypesafeAPIKey,
		Model:    cfg.JevModel,
		Timeout:  time.Duration(cfg.JevTimeoutMS) * time.Millisecond,
		DailyCap: cfg.JevDailyCallCap,
	})
	if err != nil {
		return nil, err
	}
	return verdict.NewEngine(jevJudge), nil
}
