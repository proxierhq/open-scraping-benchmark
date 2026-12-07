package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/proxierhq/open-scraping-benchmark/internal/adapter"
	"github.com/proxierhq/open-scraping-benchmark/internal/config"
	"github.com/proxierhq/open-scraping-benchmark/internal/db"
	"github.com/proxierhq/open-scraping-benchmark/internal/egressproxy"
	"github.com/proxierhq/open-scraping-benchmark/internal/metrics"
	"github.com/proxierhq/open-scraping-benchmark/internal/runner"
	"github.com/proxierhq/open-scraping-benchmark/internal/ssrf"
)

type mockRunStore struct {
	mu       sync.Mutex
	run      *db.Run
	attempts []db.Attempt
	rollups  []metrics.ContenderRollup
}

func (s *mockRunStore) GetRun(_ context.Context, _ string) (*db.Run, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := *s.run
	return &cp, nil
}
func (s *mockRunStore) MarkRunRunning(_ context.Context, _ string, startedAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.run.Status = "running"
	s.run.StartedAt = &startedAt
	return nil
}
func (s *mockRunStore) MarkRunCompleted(_ context.Context, _ string, completedAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.run.Status = "completed"
	s.run.CompletedAt = &completedAt
	return nil
}
func (s *mockRunStore) MarkRunFailed(_ context.Context, _ string, completedAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.run.Status = "failed"
	s.run.CompletedAt = &completedAt
	return nil
}
func (s *mockRunStore) ListContenders(_ context.Context, _ bool) ([]db.Contender, error) {
	return []db.Contender{{Slug: "curl-cffi", DisplayName: "curl_cffi", Kind: "http", Enabled: true}}, nil
}
func (s *mockRunStore) ListTargets(_ context.Context, _ bool) ([]db.Target, error) {
	return []db.Target{{ID: 1, Domain: "example.com", URL: "https://example.com", Enabled: true}}, nil
}
func (s *mockRunStore) ListAttemptsByRun(_ context.Context, _ string) ([]db.Attempt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := make([]db.Attempt, len(s.attempts))
	copy(cp, s.attempts)
	return cp, nil
}
func (s *mockRunStore) ListSnapshotAttemptsByRun(_ context.Context, _ string) ([]db.SnapshotAttempt, error) {
	return nil, nil
}
func (s *mockRunStore) InsertAttemptIdempotent(_ context.Context, a db.Attempt) (int64, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a.ID = int64(len(s.attempts) + 1)
	s.attempts = append(s.attempts, a)
	return a.ID, true, nil
}
func (s *mockRunStore) StagePendingScreenshotDeletion(_ context.Context, _ string) error {
	return nil
}
func (s *mockRunStore) SaveRunRollups(_ context.Context, _ string, rollups []metrics.ContenderRollup) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rollups = rollups
	return nil
}
func (s *mockRunStore) EnqueueJob(_ context.Context, _, _ string, _ any, _ int) (*db.Job, error) {
	return &db.Job{ID: 1}, nil
}

func TestDefaultMockModeWiringHasNilProxySessionsAndSucceeds(t *testing.T) {
	mockAdapterSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req adapter.ScrapeRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if req.ProxyURL != "" {
			t.Errorf("expected empty ProxyURL in default mock mode, got %q", req.ProxyURL)
		}
		mem := 32.5
		_ = json.NewEncoder(w).Encode(adapter.ScrapeResponse{
			HTTPStatus:        200,
			FinalURL:          req.URL,
			Title:             "Mock Example",
			ContentType:       "text/html",
			BodyBytes:         14000,
			VisibleTextSample: "Genuine mock page text with plenty of details for Tier 1 pass.",
			TimingMS:          85,
			PeakMemoryMB:      &mem,
			MemoryScope:       "container_cgroup",
		})
	}))
	defer mockAdapterSrv.Close()

	cfg, err := config.LoadFromLookup(func(key string) (string, bool) {
		if key == "ADAPTER_MOCK_URL" {
			return mockAdapterSrv.URL, true
		}
		return "", false
	})
	if err != nil {
		t.Fatalf("config.LoadFromLookup: %v", err)
	}
	if cfg.RunnerMode != "mock" {
		t.Fatalf("default RunnerMode = %q, want mock", cfg.RunnerMode)
	}

	proxySessions, err := buildProxySessions(cfg)
	if err != nil {
		t.Fatalf("buildProxySessions: %v", err)
	}
	if proxySessions != nil {
		t.Fatalf("expected untyped nil ProxySessionProvider in mock mode, got %T (%v)", proxySessions, proxySessions)
	}

	verdictEngine, err := buildVerdictEngine(cfg)
	if err != nil {
		t.Fatalf("buildVerdictEngine: %v", err)
	}

	store := &mockRunStore{
		run: &db.Run{
			ID:             "11111111-1111-1111-1111-111111111111",
			RunType:        "daily",
			Status:         "queued",
			RunnerLocation: cfg.RunnerLocation,
			JudgeMode:      cfg.VerdictJudge,
		},
	}

	opts := buildRunnerOptions(cfg, store, adapter.NewClient(nil), proxySessions, nil, nil, verdictEngine, nil, nil, nil, nil)
	if opts.ProxySessions != nil {
		t.Fatalf("expected RunnerOptions.ProxySessions to be genuinely nil, got %T", opts.ProxySessions)
	}

	r, err := runner.New(opts)
	if err != nil {
		t.Fatalf("runner.New: %v", err)
	}
	if err := r.ExecuteRun(context.Background(), store.run.ID); err != nil {
		t.Fatalf("ExecuteRun in default mock mode failed (typed-nil regression?): %v", err)
	}
	if store.run.Status != "completed" || len(store.attempts) != 1 || len(store.rollups) != 1 {
		t.Fatalf("unexpected run state after mock ExecuteRun: status=%q attempts=%d rollups=%d",
			store.run.Status, len(store.attempts), len(store.rollups))
	}
}

func TestIsLiveEgressProtected(t *testing.T) {
	ep, err := egressproxy.NewServer(egressproxy.Options{
		Validator: ssrf.NewValidator(ssrf.ValidatorOptions{}),
	})
	if err != nil {
		t.Fatalf("egressproxy.NewServer: %v", err)
	}

	cases := []struct {
		name string
		cfg  config.Config
		ep   *egressproxy.Server
		want bool
	}{
		{name: "nil server fails closed", cfg: config.Config{RunnerMode: "mock"}, ep: nil, want: false},
		{name: "mock mode allows loopback server", cfg: config.Config{RunnerMode: "mock"}, ep: ep, want: true},
		{name: "live mode rejects empty advertise addr", cfg: config.Config{RunnerMode: "live"}, ep: ep, want: false},
		{name: "live mode rejects loopback IPv4", cfg: config.Config{RunnerMode: "live", EgressProxyAdvertiseAddr: "127.0.0.1:9090"}, ep: ep, want: false},
		{name: "live mode rejects loopback IPv6", cfg: config.Config{RunnerMode: "live", EgressProxyAdvertiseAddr: "[::1]:9090"}, ep: ep, want: false},
		{name: "live mode rejects localhost", cfg: config.Config{RunnerMode: "live", EgressProxyAdvertiseAddr: "localhost:9090"}, ep: ep, want: false},
		{name: "live mode rejects unspecified bind", cfg: config.Config{RunnerMode: "live", EgressProxyAdvertiseAddr: "0.0.0.0:9090"}, ep: ep, want: false},
		{name: "live mode rejects malformed port", cfg: config.Config{RunnerMode: "live", EgressProxyAdvertiseAddr: "engine:notaport"}, ep: ep, want: false},
		{name: "live mode rejects zero port", cfg: config.Config{RunnerMode: "live", EgressProxyAdvertiseAddr: "engine:0"}, ep: ep, want: false},
		{name: "live mode accepts internal container DNS addr", cfg: config.Config{RunnerMode: "live", EgressProxyAdvertiseAddr: "engine:9090"}, ep: ep, want: true},
		{name: "live mode accepts private bridge IP", cfg: config.Config{RunnerMode: "live", EgressProxyAdvertiseAddr: "172.20.0.2:9090"}, ep: ep, want: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isLiveEgressProtected(tc.cfg, tc.ep); got != tc.want {
				t.Fatalf("isLiveEgressProtected(%+v) = %v, want %v", tc.cfg, got, tc.want)
			}
		})
	}
}

func TestBuildRunnerOptionsWiresValidatorAndEgressProxy(t *testing.T) {
	validator := ssrf.NewValidator(ssrf.ValidatorOptions{})
	ep, err := egressproxy.NewServer(egressproxy.Options{Validator: validator})
	if err != nil {
		t.Fatalf("egressproxy.NewServer: %v", err)
	}
	cfg := config.Config{
		RunnerMode:         "mock",
		AdapterMockURL:     "http://127.0.0.1:8090",
		AdapterURLTemplate: "http://adapter-{slug}:8090",
	}
	opts := buildRunnerOptions(cfg, &mockRunStore{}, adapter.NewClient(nil), nil, ep, validator, nil, nil, nil, nil, nil)
	if opts.Validator != validator {
		t.Fatalf("opts.Validator = %v, want %v", opts.Validator, validator)
	}
	if opts.LiveEgressProxy != ep {
		t.Fatalf("opts.LiveEgressProxy = %v, want %v", opts.LiveEgressProxy, ep)
	}
}

func TestStartEgressProxyFailsClosedInLiveModeOnMissingOrInvalidConfig(t *testing.T) {
	validator := ssrf.NewValidator(ssrf.ValidatorOptions{})

	badCases := []struct {
		name string
		cfg  config.Config
	}{
		{
			name: "missing bind addr",
			cfg: config.Config{
				RunnerMode:               "live",
				EgressProxyBindAddr:      "",
				EgressProxyAdvertiseAddr: "engine:9090",
			},
		},
		{
			name: "missing advertise addr",
			cfg: config.Config{
				RunnerMode:               "live",
				EgressProxyBindAddr:      "127.0.0.1:0",
				EgressProxyAdvertiseAddr: "",
			},
		},
		{
			name: "loopback advertise addr",
			cfg: config.Config{
				RunnerMode:               "live",
				EgressProxyBindAddr:      "127.0.0.1:0",
				EgressProxyAdvertiseAddr: "127.0.0.1:9090",
			},
		},
		{
			name: "localhost advertise addr",
			cfg: config.Config{
				RunnerMode:               "live",
				EgressProxyBindAddr:      "127.0.0.1:0",
				EgressProxyAdvertiseAddr: "localhost:9090",
			},
		},
		{
			name: "malformed advertise addr",
			cfg: config.Config{
				RunnerMode:               "live",
				EgressProxyBindAddr:      "127.0.0.1:0",
				EgressProxyAdvertiseAddr: "engine-without-port",
			},
		},
		{
			name: "unspecified advertise addr",
			cfg: config.Config{
				RunnerMode:               "live",
				EgressProxyBindAddr:      "127.0.0.1:0",
				EgressProxyAdvertiseAddr: "0.0.0.0:9090",
			},
		},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			ep, err := startEgressProxy(tc.cfg, validator, nil)
			if err == nil {
				if ep != nil {
					_ = ep.Close(context.Background())
				}
				t.Fatalf("startEgressProxy(%s) unexpectedly succeeded", tc.name)
			}
		})
	}

	t.Run("valid live egress config starts cleanly", func(t *testing.T) {
		ep, err := startEgressProxy(config.Config{
			RunnerMode:               "live",
			EgressProxyBindAddr:      "127.0.0.1:0",
			EgressProxyAdvertiseAddr: "engine:9090",
		}, validator, nil)
		if err != nil {
			t.Fatalf("startEgressProxy(valid live): %v", err)
		}
		defer func() { _ = ep.Close(context.Background()) }()
		if ep == nil || ep.Addr() != "engine:9090" {
			t.Fatalf("ep.Addr() = %q, want engine:9090", ep.Addr())
		}
	})

	t.Run("mock mode succeeds without advertise addr", func(t *testing.T) {
		ep, err := startEgressProxy(config.Config{
			RunnerMode:          "mock",
			EgressProxyBindAddr: "127.0.0.1:0",
		}, validator, nil)
		if err != nil {
			t.Fatalf("startEgressProxy(mock): %v", err)
		}
		defer func() { _ = ep.Close(context.Background()) }()
		if ep == nil {
			t.Fatal("expected egress proxy server in mock mode when bind addr is set")
		}
	})
}
