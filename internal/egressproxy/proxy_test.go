package egressproxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/proxierhq/open-scraping-benchmark/internal/ssrf"
)

type staticResolver struct {
	ips map[string][]net.IPAddr
}

func (r staticResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	if addrs, ok := r.ips[strings.ToLower(host)]; ok {
		return addrs, nil
	}
	return nil, errors.New("host not found")
}

func TestEgressProxyBlocksSSRFConnectAndAllowsValidatedPublic(t *testing.T) {
	// Local TLS test server bound strictly to 127.0.0.1 simulating the validated public origin.
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "public-origin-ok")
	}))
	defer origin.Close()
	originAddr := strings.TrimPrefix(origin.URL, "https://")

	// Track every dial target reached by the direct dialer.
	var (
		mu      sync.Mutex
		dialed  []string
	)
	validator := ssrf.NewValidator(ssrf.ValidatorOptions{
		Blocklist: ssrf.NewStaticBlocklist("opted-out.example.com"),
		Resolver: staticResolver{
			ips: map[string][]net.IPAddr{
				"public.example.com":    {{IP: net.ParseIP("93.184.216.34")}},
				"private.example.com":   {{IP: net.ParseIP("10.0.0.5")}},
				"metadata.example.com":  {{IP: net.ParseIP("169.254.169.254")}},
				"opted-out.example.com": {{IP: net.ParseIP("93.184.216.34")}},
			},
		},
	})

	proxySrv, err := NewServer(Options{
		Validator:          validator,
		RequireSessionAuth: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			mu.Lock()
			dialed = append(dialed, addr)
			mu.Unlock()
			// Route validated public IP 93.184.216.34:443 to our local 127.0.0.1 TLS test origin.
			if addr == "93.184.216.34:443" {
				return (&net.Dialer{}).DialContext(ctx, network, originAddr)
			}
			return nil, errors.New("unexpected dial target: " + addr)
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	proxyAddr, err := proxySrv.Start("127.0.0.1:0")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = proxySrv.Close(context.Background()) }()

	sessionProxyURL, cleanup, err := proxySrv.RegisterSession("")
	if err != nil {
		t.Fatalf("RegisterSession: %v", err)
	}
	defer cleanup()

	parsedSessionProxy, err := url.Parse(sessionProxyURL)
	if err != nil {
		t.Fatalf("parse session proxy URL: %v", err)
	}
	pass, _ := parsedSessionProxy.User.Password()
	authHeader := "Basic " + base64.StdEncoding.EncodeToString([]byte("live:"+pass))

	sendConnect := func(target, proxyAuth string) int {
		t.Helper()
		conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

		req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n"
		if proxyAuth != "" {
			req += "Proxy-Authorization: " + proxyAuth + "\r\n"
		}
		req += "\r\n"
		if _, err := io.WriteString(conn, req); err != nil {
			t.Fatalf("write CONNECT: %v", err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
		if err != nil {
			t.Fatalf("read CONNECT response for %s: %v", target, err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	// Unauthenticated CONNECT must fail with 407 Proxy Authentication Required.
	if code := sendConnect("public.example.com:443", ""); code != http.StatusProxyAuthRequired {
		t.Fatalf("unauthenticated CONNECT status = %d, want 407", code)
	}

	// All SSRF / policy / disallowed-port CONNECT targets must be rejected 403.
	blockedTargets := []string{
		"127.0.0.1:80",
		"169.254.169.254:80",
		"[::1]:443",
		"evil.gov:443",
		"defense.mil:443",
		"public.example.com:8080",
		"private.example.com:443",
		"metadata.example.com:80",
		"sub.opted-out.example.com:443",
	}
	for _, target := range blockedTargets {
		if code := sendConnect(target, authHeader); code != http.StatusForbidden {
			t.Errorf("CONNECT %s status = %d, want 403", target, code)
		}
	}

	mu.Lock()
	if len(dialed) != 0 {
		t.Fatalf("blocked CONNECT targets unexpectedly dialed: %v", dialed)
	}
	mu.Unlock()

	// Validated public destination via HTTPS CONNECT succeeds end-to-end.
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy: http.ProxyURL(parsedSessionProxy),
			TLSClientConfig: &tls.Config{
				// Local httptest TLS cert is self-signed for 127.0.0.1.
				InsecureSkipVerify: true,
			},
		},
	}
	resp, err := client.Get("https://public.example.com/article")
	if err != nil {
		t.Fatalf("GET through egress proxy: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != "public-origin-ok" {
		t.Fatalf("GET response = (%d, %q), want (200, public-origin-ok)", resp.StatusCode, string(body))
	}

	mu.Lock()
	if len(dialed) != 1 || dialed[0] != "93.184.216.34:443" {
		t.Fatalf("expected single pinned dial to 93.184.216.34:443, got %v", dialed)
	}
	mu.Unlock()

	// After session cleanup, token is revoked -> 407.
	cleanup()
	if code := sendConnect("public.example.com:443", authHeader); code != http.StatusProxyAuthRequired {
		t.Fatalf("revoked session CONNECT status = %d, want 407", code)
	}
}

func TestEgressProxyBlocksHTTPSubrequestRedirectsToPrivateIPs(t *testing.T) {
	// Origin returns 302 redirect to a private metadata IP.
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer origin.Close()
	originAddr := strings.TrimPrefix(origin.URL, "http://")

	validator := ssrf.NewValidator(ssrf.ValidatorOptions{
		Resolver: staticResolver{
			ips: map[string][]net.IPAddr{
				"redirect.example.com": {{IP: net.ParseIP("93.184.216.34")}},
				"private.example.com":  {{IP: net.ParseIP("127.0.0.1")}},
			},
		},
	})

	proxySrv, err := NewServer(Options{
		Validator:          validator,
		RequireSessionAuth: false,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr == "93.184.216.34:80" {
				return (&net.Dialer{}).DialContext(ctx, network, originAddr)
			}
			return nil, errors.New("unexpected dial: " + addr)
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	proxyAddr, err := proxySrv.Start("127.0.0.1:0")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = proxySrv.Close(context.Background()) }()

	proxyURL, _ := url.Parse("http://" + proxyAddr)
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
		},
	}

	// Follow redirect automatically through the egress proxy: the second hop to
	// 169.254.169.254 hits the proxy and MUST be rejected with 403!
	resp, err := client.Get("http://redirect.example.com/start")
	if err != nil {
		t.Fatalf("GET redirect chain: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("redirected private-IP subrequest status = %d, want 403", resp.StatusCode)
	}

	// Direct plain HTTP request to private-resolving domain -> 403.
	resp2, err := client.Get("http://private.example.com/")
	if err != nil {
		t.Fatalf("GET private domain: %v", err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("private domain HTTP status = %d, want 403", resp2.StatusCode)
	}
}

func TestEgressProxyTunnelsToUpstreamProxyWithoutLeakingCredentials(t *testing.T) {
	const upstreamUser = "acct-session-deadbeef"
	const upstreamPass = "super_secret_residential_password"
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte(upstreamUser+":"+upstreamPass))

	// Local TLS origin bound strictly to 127.0.0.1.
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "via-upstream-ok")
	}))
	defer origin.Close()
	originAddr := strings.TrimPrefix(origin.URL, "https://")

	// Mock upstream residential HTTP CONNECT proxy bound strictly to 127.0.0.1.
	var (
		mu              sync.Mutex
		gotUpstreamAuth string
		gotTarget       string
	)
	upstreamProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "expected CONNECT", http.StatusMethodNotAllowed)
			return
		}
		mu.Lock()
		gotUpstreamAuth = r.Header.Get("Proxy-Authorization")
		gotTarget = r.Host
		mu.Unlock()

		if r.Header.Get("Proxy-Authorization") != wantAuth {
			http.Error(w, "bad upstream auth", http.StatusProxyAuthRequired)
			return
		}

		dst, err := net.DialTimeout("tcp", originAddr, 2*time.Second)
		if err != nil {
			http.Error(w, "dial origin failed", http.StatusBadGateway)
			return
		}
		defer dst.Close()

		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijack", http.StatusInternalServerError)
			return
		}
		cc, _, err := hj.Hijack()
		if err != nil {
			return
		}
		defer cc.Close()
		_, _ = io.WriteString(cc, "HTTP/1.1 200 Connection Established\r\n\r\n")

		done := make(chan struct{}, 2)
		go func() { _, _ = io.Copy(dst, cc); done <- struct{}{} }()
		go func() { _, _ = io.Copy(cc, dst); done <- struct{}{} }()
		<-done
		<-done
	}))
	defer upstreamProxy.Close()

	validator := ssrf.NewValidator(ssrf.ValidatorOptions{
		Resolver: staticResolver{
			ips: map[string][]net.IPAddr{
				"public.example.com": {{IP: net.ParseIP("93.184.216.34")}},
			},
		},
	})

	egressSrv, err := NewServer(Options{
		Validator:          validator,
		RequireSessionAuth: true,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if _, err := egressSrv.Start("127.0.0.1:0"); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = egressSrv.Close(context.Background()) }()

	upstreamAddr := strings.TrimPrefix(upstreamProxy.URL, "http://")
	upstreamURL := "http://" + upstreamUser + ":" + upstreamPass + "@" + upstreamAddr

	sessionProxyURL, cleanup, err := egressSrv.RegisterSession(upstreamURL)
	if err != nil {
		t.Fatalf("RegisterSession: %v", err)
	}
	defer cleanup()

	// Adapter-facing proxy URL must NEVER contain upstream credentials!
	if strings.Contains(sessionProxyURL, upstreamUser) || strings.Contains(sessionProxyURL, upstreamPass) {
		t.Fatalf("session proxy URL leaked upstream credentials: %q", sessionProxyURL)
	}

	parsedSession, _ := url.Parse(sessionProxyURL)
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(parsedSession),
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}

	resp, err := client.Get("https://public.example.com/check")
	if err != nil {
		t.Fatalf("GET via egress->upstream proxy: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != "via-upstream-ok" {
		t.Fatalf("response = (%d, %q), want (200, via-upstream-ok)", resp.StatusCode, string(body))
	}

	mu.Lock()
	defer mu.Unlock()
	if gotUpstreamAuth != wantAuth {
		t.Errorf("upstream Proxy-Authorization mismatch")
	}
	if gotTarget != "public.example.com:443" {
		t.Errorf("upstream CONNECT target = %q, want public.example.com:443", gotTarget)
	}
}
