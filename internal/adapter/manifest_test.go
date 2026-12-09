package adapter

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type contenderSeed struct {
	Slug                string  `json:"slug"`
	DisplayName         string  `json:"display_name"`
	Kind                string  `json:"kind"`
	Language            string  `json:"language"`
	Headed              bool    `json:"headed"`
	SupportsScreenshots bool    `json:"supports_screenshots"`
	MemoryScope         string  `json:"memory_scope"`
	VersionPin          *string `json:"version_pin"`
}

type composeService struct {
	Name          string
	Image         string
	PullPolicy    string
	ContainerName string
	BuildContext  string
	Dockerfile    string
	CPUs          string
	MemLimit      string
	PIDsLimit     string
	HasPorts      bool
	Networks      []string
	Environment   map[string]string
}

type composeNetwork struct {
	Name     string
	Internal bool
}

type composeManifest struct {
	Name     string
	Services map[string]*composeService
	Networks map[string]*composeNetwork
}

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("failed to resolve test file path")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

// parseComposeManifest parses the structured compose.adapters.yaml file without external YAML deps.
func parseComposeManifest(t *testing.T, path string) *composeManifest {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer f.Close()

	m := &composeManifest{
		Services: map[string]*composeService{},
		Networks: map[string]*composeNetwork{},
	}

	section := ""
	var curSvc *composeService
	subSection := ""
	curNet := ""

	scanner := bufio.NewScanner(f)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		raw := scanner.Text()
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(raw) - len(strings.TrimLeft(raw, " "))
		if strings.Contains(raw[:indent], "\t") {
			t.Fatalf("%s:%d contains tab indentation", path, lineNo)
		}

		if indent == 0 {
			curSvc = nil
			subSection = ""
			curNet = ""
			key, val, ok := strings.Cut(trimmed, ":")
			if !ok {
				t.Fatalf("%s:%d invalid top-level YAML line: %q", path, lineNo, trimmed)
			}
			key = strings.TrimSpace(key)
			val = strings.Trim(strings.TrimSpace(val), `"'`)
			switch key {
			case "name":
				m.Name = val
				section = ""
			case "services":
				section = "services"
			case "networks":
				section = "networks"
			default:
				section = key
			}
			continue
		}

		switch section {
		case "services":
			if indent == 2 {
				key, _, ok := strings.Cut(trimmed, ":")
				if !ok {
					t.Fatalf("%s:%d invalid service entry: %q", path, lineNo, trimmed)
				}
				svcName := strings.TrimSpace(key)
				if _, exists := m.Services[svcName]; exists {
					t.Fatalf("%s:%d duplicate service %q", path, lineNo, svcName)
				}
				curSvc = &composeService{
					Name:        svcName,
					Environment: map[string]string{},
				}
				m.Services[svcName] = curSvc
				subSection = ""
				continue
			}
			if curSvc == nil {
				t.Fatalf("%s:%d property outside service block: %q", path, lineNo, trimmed)
			}
			if indent == 4 {
				key, val, ok := strings.Cut(trimmed, ":")
				if !ok {
					t.Fatalf("%s:%d invalid service property: %q", path, lineNo, trimmed)
				}
				key = strings.TrimSpace(key)
				val = strings.Trim(strings.TrimSpace(val), `"'`)
				subSection = key
				switch key {
				case "image":
					curSvc.Image = val
				case "pull_policy":
					curSvc.PullPolicy = val
				case "container_name":
					curSvc.ContainerName = val
				case "cpus":
					curSvc.CPUs = val
				case "mem_limit":
					curSvc.MemLimit = val
				case "pids_limit":
					curSvc.PIDsLimit = val
				case "ports":
					curSvc.HasPorts = true
				}
				continue
			}
			if indent == 6 {
				switch subSection {
				case "build":
					key, val, ok := strings.Cut(trimmed, ":")
					if !ok {
						t.Fatalf("%s:%d invalid build property: %q", path, lineNo, trimmed)
					}
					key = strings.TrimSpace(key)
					val = strings.Trim(strings.TrimSpace(val), `"'`)
					switch key {
					case "context":
						curSvc.BuildContext = val
					case "dockerfile":
						curSvc.Dockerfile = val
					}
				case "environment":
					key, val, ok := strings.Cut(trimmed, ":")
					if !ok {
						t.Fatalf("%s:%d invalid environment property: %q", path, lineNo, trimmed)
					}
					curSvc.Environment[strings.TrimSpace(key)] = strings.Trim(strings.TrimSpace(val), `"'`)
				case "networks":
					if strings.HasPrefix(trimmed, "- ") {
						curSvc.Networks = append(curSvc.Networks, strings.TrimSpace(strings.TrimPrefix(trimmed, "- ")))
					}
				case "ports":
					curSvc.HasPorts = true
				}
			}

		case "networks":
			if indent == 2 {
				key, _, ok := strings.Cut(trimmed, ":")
				if !ok {
					t.Fatalf("%s:%d invalid network entry: %q", path, lineNo, trimmed)
				}
				curNet = strings.TrimSpace(key)
				m.Networks[curNet] = &composeNetwork{Name: curNet}
			} else if indent == 4 && curNet != "" {
				key, val, ok := strings.Cut(trimmed, ":")
				if ok {
					k := strings.TrimSpace(key)
					v := strings.Trim(strings.TrimSpace(val), `"'`)
					switch k {
					case "name":
						m.Networks[curNet].Name = v
					case "internal":
						m.Networks[curNet].Internal = strings.EqualFold(v, "true")
					}
				}
			}
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan %s: %v", path, err)
	}
	return m
}

func TestAdapterManifestIntegrity(t *testing.T) {
	root := repoRoot(t)

	seedBytes, err := os.ReadFile(filepath.Join(root, "seeds", "contenders.json"))
	if err != nil {
		t.Fatalf("read seeds/contenders.json: %v", err)
	}
	var contenders []contenderSeed
	if err := json.Unmarshal(seedBytes, &contenders); err != nil {
		t.Fatalf("decode seeds/contenders.json: %v", err)
	}
	if len(contenders) != 20 {
		t.Fatalf("contenders count = %d, want 20", len(contenders))
	}

	composePath := filepath.Join(root, "compose.adapters.yaml")
	compose := parseComposeManifest(t, composePath)

	if compose.Name != "proxier-adapters" {
		t.Errorf("compose name = %q, want %q", compose.Name, "proxier-adapters")
	}
	if _, ok := compose.Networks["proxier-adapters-net"]; !ok {
		t.Errorf("compose.adapters.yaml missing network proxier-adapters-net")
	}
	fcInternalNet, ok := compose.Networks["proxier-firecrawl-internal"]
	if !ok {
		t.Errorf("compose.adapters.yaml missing network proxier-firecrawl-internal")
	} else if !fcInternalNet.Internal {
		t.Errorf("proxier-firecrawl-internal must set internal: true to air-gap Firecrawl sidecars")
	}

	// Verify every contender has Dockerfile, entrypoint, deps, Xvfb alignment, and compose service.
	for _, c := range contenders {
		t.Run("contender/"+c.Slug, func(t *testing.T) {
			adapterDir := filepath.Join(root, "adapters", c.Slug)
			dockerfilePath := filepath.Join(adapterDir, "Dockerfile")
			dfBytes, err := os.ReadFile(dockerfilePath)
			if err != nil {
				t.Fatalf("missing Dockerfile for %s: %v", c.Slug, err)
			}
			df := string(dfBytes)

			if !strings.Contains(df, "ADAPTER_BIND_ADDR=:8090") {
				t.Errorf("%s Dockerfile missing ENV ADAPTER_BIND_ADDR=:8090", c.Slug)
			}
			if !strings.Contains(df, "EXPOSE 8090") {
				t.Errorf("%s Dockerfile missing EXPOSE 8090", c.Slug)
			}
			if !strings.Contains(df, "\nUSER ") {
				t.Errorf("%s Dockerfile must drop to a non-root USER", c.Slug)
			}

			hasXvfb := strings.Contains(df, "xvfb") || strings.Contains(df, "entrypoint-xvfb.sh")
			if c.Headed && !hasXvfb {
				t.Errorf("%s has headed=true in seeds/contenders.json but Dockerfile lacks Xvfb", c.Slug)
			}
			if !c.Headed {
				if hasXvfb {
					t.Errorf("%s has headed=false in seeds/contenders.json but Dockerfile includes Xvfb", c.Slug)
				}
				// Playwright's --with-deps / install-deps and `scrapling install` pull in xvfb transitively.
				for _, transitive := range []string{"--with-deps", "install-deps", "scrapling install"} {
					if strings.Contains(df, transitive) {
						t.Errorf("%s has headed=false but Dockerfile invokes %q which pulls in Xvfb", c.Slug, transitive)
					}
				}
			}

			// Verify adapter code and dependency manifest exist.
			hasPy := fileExists(filepath.Join(adapterDir, "app.py")) && fileExists(filepath.Join(adapterDir, "requirements.txt"))
			hasNode := fileExists(filepath.Join(adapterDir, "app.mjs")) && fileExists(filepath.Join(adapterDir, "package.json"))
			hasRust := fileExists(filepath.Join(adapterDir, "Cargo.toml")) && fileExists(filepath.Join(adapterDir, "src", "main.rs"))
			if !hasPy && !hasNode && !hasRust {
				t.Errorf("%s must contain (app.py + requirements.txt), (app.mjs + package.json), or (Cargo.toml + src/main.rs)", c.Slug)
			}

			// Verify compose service definition.
			svcName := "adapter-" + c.Slug
			svc, ok := compose.Services[svcName]
			if !ok {
				t.Fatalf("compose.adapters.yaml missing service %q", svcName)
			}
			wantContainer := "proxier-adapter-" + c.Slug
			if svc.ContainerName != wantContainer {
				t.Errorf("%s container_name = %q, want %q", svcName, svc.ContainerName, wantContainer)
			}
			wantImage := "proxier-adapter-" + c.Slug + ":latest"
			if svc.Image != wantImage {
				t.Errorf("%s image = %q, want %q", svcName, svc.Image, wantImage)
			}
			if svc.BuildContext != "./adapters" {
				t.Errorf("%s build.context = %q, want ./adapters", svcName, svc.BuildContext)
			}
			wantDockerfile := c.Slug + "/Dockerfile"
			if svc.Dockerfile != wantDockerfile {
				t.Errorf("%s build.dockerfile = %q, want %q", svcName, svc.Dockerfile, wantDockerfile)
			}
		})
	}

	// Verify cloakbrowser is strictly pinned to 0.6.5 (last keyless release;
	// MIT wrapper + proprietary Chromium binary under CloakBrowser Binary License v1.3).
	cloakReqBytes, err := os.ReadFile(filepath.Join(root, "adapters", "cloakbrowser", "requirements.txt"))
	if err != nil {
		t.Fatalf("read adapters/cloakbrowser/requirements.txt: %v", err)
	}
	foundCloakPin := false
	for _, line := range strings.Split(string(cloakReqBytes), "\n") {
		if strings.TrimSpace(line) == "cloakbrowser==0.6.5" {
			foundCloakPin = true
			break
		}
	}
	if !foundCloakPin {
		t.Errorf("adapters/cloakbrowser/requirements.txt must strictly pin cloakbrowser==0.6.5")
	}

	// Verify proprietary-binary adapters (cloakbrowser, shardbrowser) enforce local builds
	// (pull_policy: build, no external registry prefix) so prebuilt images are never pulled or redistributed.
	for _, slug := range []string{"cloakbrowser", "shardbrowser"} {
		svc := compose.Services["adapter-"+slug]
		if svc == nil {
			t.Fatalf("compose.adapters.yaml missing service adapter-%s", slug)
		}
		if strings.Contains(svc.Image, "/") {
			t.Errorf("adapter-%s image %q must stay a local build-only tag (never push/redistribute prebuilt binary images)", slug, svc.Image)
		}
		if svc.PullPolicy != "build" {
			t.Errorf("adapter-%s pull_policy = %q, want \"build\" (must always build locally)", slug, svc.PullPolicy)
		}
		if svc.Dockerfile != slug+"/Dockerfile" {
			t.Errorf("adapter-%s must build locally from %s/Dockerfile, got %q", slug, slug, svc.Dockerfile)
		}
	}

	// Verify no GitHub Actions workflow publishes or pushes prebuilt container images.
	workflowsDir := filepath.Join(root, ".github", "workflows")
	workflowEntries, err := os.ReadDir(workflowsDir)
	if err != nil {
		t.Fatalf("read .github/workflows: %v", err)
	}
	checkedWorkflows := 0
	for _, entry := range workflowEntries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml") {
			continue
		}
		checkedWorkflows++
		wfBytes, err := os.ReadFile(filepath.Join(workflowsDir, name))
		if err != nil {
			t.Fatalf("read workflow %s: %v", name, err)
		}
		for lineNo, rawLine := range strings.Split(string(wfBytes), "\n") {
			codeLine := strings.TrimSpace(rawLine)
			if codeLine == "" || strings.HasPrefix(codeLine, "#") {
				continue
			}
			if idx := strings.Index(codeLine, " #"); idx >= 0 {
				codeLine = strings.TrimSpace(codeLine[:idx])
			}
			lowerLine := strings.ToLower(codeLine)
			for _, forbidden := range []string{
				"docker push",
				"docker compose push",
				"docker buildx",
				"docker/build-push-action",
				"push: true",
				"--push",
				"type=registry",
				"podman push",
				"skopeo copy",
				"crane push",
				"ghcr.io/",
				"docker.io/",
			} {
				if strings.Contains(lowerLine, forbidden) {
					t.Errorf(".github/workflows/%s:%d must not publish/push container images (matched %q)", name, lineNo+1, forbidden)
				}
			}
		}
	}
	if checkedWorkflows == 0 {
		t.Errorf("expected at least one workflow file in .github/workflows")
	}

	// Verify all required self-hosted Firecrawl sidecars exist with proxier-firecrawl-* container names,
	// never reference anonymous-denied GHCR images, and are strictly air-gapped on proxier-firecrawl-internal.
	firecrawlSidecars := map[string]bool{
		"firecrawl-api":          true,
		"firecrawl-playwright":   true,
		"firecrawl-redis":        true,
		"firecrawl-rabbitmq":     true,
		"firecrawl-nuq-postgres": true,
	}
	for sidecar := range firecrawlSidecars {
		svc, ok := compose.Services[sidecar]
		if !ok {
			t.Errorf("compose.adapters.yaml missing Firecrawl sidecar %q", sidecar)
			continue
		}
		if !strings.HasPrefix(svc.ContainerName, "proxier-firecrawl-") {
			t.Errorf("sidecar %s container_name = %q, want proxier-firecrawl-* prefix", sidecar, svc.ContainerName)
		}
		if strings.Contains(svc.Image, "ghcr.io/mendableai/") {
			t.Errorf("sidecar %s image %q uses anonymous-denied GHCR registry", sidecar, svc.Image)
		}
		if len(svc.Networks) != 1 || svc.Networks[0] != "proxier-firecrawl-internal" {
			t.Errorf("sidecar %s networks = %v, want strictly [proxier-firecrawl-internal]", sidecar, svc.Networks)
		}
	}

	// Verify per-service Firecrawl proxy gateway wiring on adapter-firecrawl, firecrawl-api, and firecrawl-playwright.
	if fcAdapter := compose.Services["adapter-firecrawl"]; fcAdapter != nil {
		hasAdaptersNet, hasInternalNet := false, false
		for _, n := range fcAdapter.Networks {
			if n == "proxier-adapters-net" {
				hasAdaptersNet = true
			}
			if n == "proxier-firecrawl-internal" {
				hasInternalNet = true
			}
		}
		if !hasAdaptersNet || !hasInternalNet {
			t.Errorf("adapter-firecrawl must attach to both proxier-adapters-net and proxier-firecrawl-internal, got %v", fcAdapter.Networks)
		}
		if fcAdapter.Environment["FIRECRAWL_PROXY_GATEWAY_BIND_ADDR"] == "" {
			t.Errorf("adapter-firecrawl missing FIRECRAWL_PROXY_GATEWAY_BIND_ADDR")
		}
		if _, hasToken := fcAdapter.Environment["FIRECRAWL_PROXY_GATEWAY_TOKEN"]; !hasToken {
			t.Errorf("adapter-firecrawl missing FIRECRAWL_PROXY_GATEWAY_TOKEN")
		}
		if fcAdapter.Environment["FIRECRAWL_ALLOWED_UPSTREAM_HOSTS"] != "${FIRECRAWL_ALLOWED_UPSTREAM_HOSTS:-}" {
			t.Errorf("adapter-firecrawl FIRECRAWL_ALLOWED_UPSTREAM_HOSTS = %q, want exact \"${FIRECRAWL_ALLOWED_UPSTREAM_HOSTS:-}\"", fcAdapter.Environment["FIRECRAWL_ALLOWED_UPSTREAM_HOSTS"])
		}
		if fcAdapter.Environment["FIRECRAWL_PLAYWRIGHT_URL"] != "${FIRECRAWL_PLAYWRIGHT_URL:-http://firecrawl-playwright:3000/scrape}" {
			t.Errorf("adapter-firecrawl FIRECRAWL_PLAYWRIGHT_URL = %q, want default firecrawl-playwright /scrape barrier URL", fcAdapter.Environment["FIRECRAWL_PLAYWRIGHT_URL"])
		}
		if _, hasExternal := fcAdapter.Environment["FIRECRAWL_PROXY_ENFORCED_GATEWAY_URL"]; !hasExternal {
			t.Errorf("adapter-firecrawl missing FIRECRAWL_PROXY_ENFORCED_GATEWAY_URL")
		}
	}
	for _, clientSvcName := range []string{"firecrawl-api", "firecrawl-playwright"} {
		clientSvc := compose.Services[clientSvcName]
		if clientSvc == nil {
			continue
		}
		wantProxy := "${FIRECRAWL_PROXY_SERVER:-http://adapter-firecrawl:8091}"
		if clientSvc.Environment["PROXY_SERVER"] != wantProxy {
			t.Errorf("%s PROXY_SERVER = %q, want %q", clientSvcName, clientSvc.Environment["PROXY_SERVER"], wantProxy)
		}
		wantPassword := "${FIRECRAWL_PROXY_GATEWAY_TOKEN:-}"
		if clientSvc.Environment["PROXY_PASSWORD"] != wantPassword {
			t.Errorf("%s PROXY_PASSWORD = %q, want exact %q (no conflicting legacy override)", clientSvcName, clientSvc.Environment["PROXY_PASSWORD"], wantPassword)
		}
	}
	if fcPW := compose.Services["firecrawl-playwright"]; fcPW != nil {
		if fcPW.Environment["MAX_CONCURRENT_PAGES"] != "1" {
			t.Errorf("firecrawl-playwright MAX_CONCURRENT_PAGES = %q, want \"1\"", fcPW.Environment["MAX_CONCURRENT_PAGES"])
		}
	}
	if fcAPI := compose.Services["firecrawl-api"]; fcAPI != nil {
		if fcAPI.Environment["ALLOW_LOCAL_WEBHOOKS"] != "true" {
			t.Errorf("firecrawl-api ALLOW_LOCAL_WEBHOOKS = %q, want \"true\"", fcAPI.Environment["ALLOW_LOCAL_WEBHOOKS"])
		}
	}

	// Verify resource caps, proxier- prefix, private network, and zero host ports on EVERY service.
	for name, svc := range compose.Services {
		if !strings.HasPrefix(svc.ContainerName, "proxier-") {
			t.Errorf("service %s container_name %q must have proxier- prefix", name, svc.ContainerName)
		}
		if svc.HasPorts {
			t.Errorf("service %s must NOT publish any host ports", name)
		}
		if svc.CPUs == "" {
			t.Errorf("service %s missing cpus cap", name)
		}
		if svc.MemLimit == "" {
			t.Errorf("service %s missing mem_limit cap", name)
		}
		if svc.PIDsLimit == "" {
			t.Errorf("service %s missing pids_limit cap", name)
		}
		if firecrawlSidecars[name] {
			continue
		}
		onPrivateNet := false
		for _, n := range svc.Networks {
			if n == "proxier-adapters-net" {
				onPrivateNet = true
				break
			}
		}
		if !onPrivateNet {
			t.Errorf("service %s must attach to proxier-adapters-net", name)
		}
	}

	// Verify shared runtime files exist.
	for _, rel := range []string{
		"adapters/_shared/py_runtime.py",
		"adapters/_shared/node_runtime.mjs",
		"adapters/_shared/entrypoint-xvfb.sh",
	} {
		if !fileExists(filepath.Join(root, rel)) {
			t.Errorf("missing shared runtime file %s", rel)
		}
	}

	// Verify compose.adapters.yaml has no stray port bindings, host env_file references,
	// or stale Firecrawl proxy env-var mismatches.
	composeRawBytes, err := os.ReadFile(composePath)
	if err != nil {
		t.Fatalf("read compose.adapters.yaml: %v", err)
	}
	composeLower := strings.ToLower(string(composeRawBytes))
	for _, disallowed := range []string{
		"\n    ports:",
		"env_file:",
		"agents.md",
		"host.docker.internal",
		"firecrawl_configured_proxy_url",
		"firecrawl_proxy_router_url",
	} {
		if strings.Contains(composeLower, disallowed) {
			t.Errorf("compose.adapters.yaml contains disallowed directive %q", disallowed)
		}
	}
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

type versionManifestUpdate struct {
	Type    string `json:"type"`
	File    string `json:"file"`
	Package string `json:"package"`
	Arg     string `json:"arg"`
}

type versionManifestEntry struct {
	Slug          string                  `json:"slug"`
	Source        string                  `json:"source"`
	Package       string                  `json:"package"`
	Repo          string                  `json:"repo"`
	Frozen        bool                    `json:"frozen"`
	FrozenVersion string                  `json:"frozen_version"`
	Updates       []versionManifestUpdate `json:"updates"`
}

func TestAdapterVersionsManifestIntegrity(t *testing.T) {
	root := repoRoot(t)

	seedBytes, err := os.ReadFile(filepath.Join(root, "seeds", "contenders.json"))
	if err != nil {
		t.Fatalf("read seeds/contenders.json: %v", err)
	}
	var seeds []contenderSeed
	if err := json.Unmarshal(seedBytes, &seeds); err != nil {
		t.Fatalf("decode seeds/contenders.json: %v", err)
	}

	verBytes, err := os.ReadFile(filepath.Join(root, "adapters", "versions.json"))
	if err != nil {
		t.Fatalf("read adapters/versions.json: %v", err)
	}
	var entries []versionManifestEntry
	if err := json.Unmarshal(verBytes, &entries); err != nil {
		t.Fatalf("decode adapters/versions.json: %v", err)
	}
	if len(entries) != len(seeds) {
		t.Fatalf("adapters/versions.json entries = %d, want %d", len(entries), len(seeds))
	}

	bySlug := make(map[string]versionManifestEntry, len(entries))
	for _, e := range entries {
		if _, dup := bySlug[e.Slug]; dup {
			t.Fatalf("duplicate slug %q in adapters/versions.json", e.Slug)
		}
		bySlug[e.Slug] = e

		switch e.Source {
		case "pypi", "npm", "crates_io":
			if strings.TrimSpace(e.Package) == "" {
				t.Errorf("%s (%s) missing package name", e.Slug, e.Source)
			}
		case "github_release":
			if !strings.Contains(e.Repo, "/") {
				t.Errorf("%s (github_release) invalid repo %q", e.Slug, e.Repo)
			}
		case "chrome_for_testing":
			if len(e.Updates) == 0 {
				t.Errorf("%s (chrome_for_testing) missing update specs", e.Slug)
			}
		default:
			t.Errorf("%s has unsupported source %q", e.Slug, e.Source)
		}

		if len(e.Updates) == 0 {
			t.Errorf("%s must declare at least one pinned file update spec", e.Slug)
		}
		for _, u := range e.Updates {
			if !fileExists(filepath.Join(root, u.File)) {
				t.Errorf("%s update target file does not exist: %s", e.Slug, u.File)
			}
		}
	}

	for _, s := range seeds {
		if _, ok := bySlug[s.Slug]; !ok {
			t.Errorf("seeded contender %q missing from adapters/versions.json", s.Slug)
		}
	}

	cloak, ok := bySlug["cloakbrowser"]
	if !ok || !cloak.Frozen || cloak.FrozenVersion != "0.6.5" {
		t.Fatalf("cloakbrowser must remain strictly frozen at 0.6.5 in adapters/versions.json, got %+v", cloak)
	}
}
