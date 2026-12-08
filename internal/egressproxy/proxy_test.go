package egressproxy

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/big"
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
		mu     sync.Mutex
		dialed []string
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
	var (
		originMu      sync.Mutex
		gotOriginHost string
		gotOriginSNI  string
	)
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originMu.Lock()
		gotOriginHost = r.Host
		if r.TLS != nil {
			gotOriginSNI = r.TLS.ServerName
		}
		originMu.Unlock()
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
	if gotTarget != "93.184.216.34:443" {
		t.Errorf("upstream CONNECT target = %q, want pinned IP 93.184.216.34:443", gotTarget)
	}

	originMu.Lock()
	defer originMu.Unlock()
	if gotOriginHost != "public.example.com" {
		t.Errorf("origin Host header = %q, want public.example.com", gotOriginHost)
	}
	if gotOriginSNI != "public.example.com" {
		t.Errorf("origin TLS SNI = %q, want public.example.com", gotOriginSNI)
	}
}

func TestEgressProxyPinsValidatedIPForPlainHTTPViaUpstreamProxy(t *testing.T) {
	const upstreamUser = "acct-session-http123"
	const upstreamPass = "super_secret_http_password"
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte(upstreamUser+":"+upstreamPass))

	// Local HTTP origin server bound strictly to 127.0.0.1 simulating the real destination.
	var (
		originMu      sync.Mutex
		gotOriginHost string
		gotOriginURI  string
	)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originMu.Lock()
		gotOriginHost = r.Host
		gotOriginURI = r.URL.RequestURI()
		originMu.Unlock()
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "via-upstream-http-ok")
	}))
	defer origin.Close()
	originAddr := strings.TrimPrefix(origin.URL, "http://")

	// Mock upstream residential HTTP CONNECT proxy bound strictly to 127.0.0.1.
	var (
		mu              sync.Mutex
		gotMethod       string
		gotTarget       string
		gotUpstreamAuth string
	)
	upstreamProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotMethod = r.Method
		gotTarget = r.Host
		gotUpstreamAuth = r.Header.Get("Proxy-Authorization")
		mu.Unlock()

		if r.Method != http.MethodConnect {
			http.Error(w, "expected CONNECT tunnel for pinned plain HTTP", http.StatusMethodNotAllowed)
			return
		}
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

	if strings.Contains(sessionProxyURL, upstreamUser) || strings.Contains(sessionProxyURL, upstreamPass) {
		t.Fatalf("session proxy URL leaked upstream credentials: %q", sessionProxyURL)
	}

	parsedSession, _ := url.Parse(sessionProxyURL)
	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(parsedSession)},
	}
	resp, err := client.Get("http://public.example.com/articles/1?page=2")
	if err != nil {
		t.Fatalf("HTTP GET via egress->upstream proxy: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != "via-upstream-http-ok" {
		t.Fatalf("response = (%d, %q), want (200, via-upstream-http-ok)", resp.StatusCode, string(body))
	}

	mu.Lock()
	if gotMethod != http.MethodConnect {
		t.Errorf("upstream proxy method = %q, want CONNECT", gotMethod)
	}
	if gotUpstreamAuth != wantAuth {
		t.Errorf("upstream Proxy-Authorization mismatch")
	}
	if gotTarget != "93.184.216.34:80" {
		t.Errorf("upstream CONNECT target = %q, want pinned IP 93.184.216.34:80", gotTarget)
	}
	mu.Unlock()

	originMu.Lock()
	defer originMu.Unlock()
	if gotOriginHost != "public.example.com" {
		t.Errorf("origin Host header = %q, want preserved public.example.com", gotOriginHost)
	}
	if gotOriginURI != "/articles/1?page=2" {
		t.Errorf("origin RequestURI = %q, want /articles/1?page=2", gotOriginURI)
	}
}

func makeSelfSignedCertForDNSName(t *testing.T, dnsName string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: dnsName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              []string{dnsName},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        cert,
	}, pool
}

func TestEgressProxyAbsoluteHTTPSViaTLSUpstreamProxyVerifiesSeparateServerNames(t *testing.T) {
	proxyCert, proxyRoots := makeSelfSignedCertForDNSName(t, "proxy.upstream.test")
	originCert, originRoots := makeSelfSignedCertForDNSName(t, "public.example.com")

	// Origin TLS server with certificate strictly valid ONLY for public.example.com.
	var (
		originMu      sync.Mutex
		gotOriginHost string
		gotOriginSNI  string
	)
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originMu.Lock()
		gotOriginHost = r.Host
		if r.TLS != nil {
			gotOriginSNI = r.TLS.ServerName
		}
		originMu.Unlock()
		_, _ = io.WriteString(w, "absolute-https-ok")
	}))
	origin.TLS = &tls.Config{Certificates: []tls.Certificate{originCert}}
	origin.StartTLS()
	defer origin.Close()
	originAddr := strings.TrimPrefix(origin.URL, "https://")

	// Upstream HTTPS CONNECT proxy with certificate strictly valid ONLY for proxy.upstream.test.
	var (
		proxyMu        sync.Mutex
		gotProxySNI    string
		gotProxyTarget string
	)
	upstreamProxy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "expected CONNECT", http.StatusMethodNotAllowed)
			return
		}
		proxyMu.Lock()
		if r.TLS != nil {
			gotProxySNI = r.TLS.ServerName
		}
		gotProxyTarget = r.Host
		proxyMu.Unlock()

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
	upstreamProxy.TLS = &tls.Config{Certificates: []tls.Certificate{proxyCert}}
	upstreamProxy.StartTLS()
	defer upstreamProxy.Close()
	upstreamAddr := strings.TrimPrefix(upstreamProxy.URL, "https://")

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
		UpstreamDialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr == "proxy.upstream.test:8443" {
				return (&net.Dialer{}).DialContext(ctx, network, upstreamAddr)
			}
			return nil, errors.New("unexpected upstream proxy dial: " + addr)
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	// Trust ONLY the test CA roots (no InsecureSkipVerify) so hostname mismatch fails verification.
	egressSrv.upstreamTLSRootCAs = proxyRoots
	egressSrv.originTLSRootCAs = originRoots

	egressAddr, err := egressSrv.Start("127.0.0.1:0")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = egressSrv.Close(context.Background()) }()

	sessionProxyURL, cleanup, err := egressSrv.RegisterSession("https://user:pass@proxy.upstream.test:8443")
	if err != nil {
		t.Fatalf("RegisterSession: %v", err)
	}
	defer cleanup()

	parsedSession, _ := url.Parse(sessionProxyURL)
	pass, _ := parsedSession.User.Password()
	authHeader := "Basic " + base64.StdEncoding.EncodeToString([]byte("live:"+pass))

	// Send an absolute-form HTTPS request directly to the egress proxy (handled by handleHTTP).
	conn, err := net.DialTimeout("tcp", egressAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial egress: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	rawReq := "GET https://public.example.com/check HTTP/1.1\r\n" +
		"Host: public.example.com\r\n" +
		"Proxy-Authorization: " + authHeader + "\r\n" +
		"Connection: close\r\n\r\n"
	if _, err := io.WriteString(conn, rawReq); err != nil {
		t.Fatalf("write absolute HTTPS request: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK || string(body) != "absolute-https-ok" {
		t.Fatalf("response = (%d, %q), want (200, absolute-https-ok)", resp.StatusCode, string(body))
	}

	proxyMu.Lock()
	if gotProxySNI != "proxy.upstream.test" {
		t.Errorf("upstream proxy TLS SNI = %q, want proxy.upstream.test", gotProxySNI)
	}
	if gotProxyTarget != "93.184.216.34:443" {
		t.Errorf("upstream CONNECT target = %q, want pinned IP 93.184.216.34:443", gotProxyTarget)
	}
	proxyMu.Unlock()

	originMu.Lock()
	defer originMu.Unlock()
	if gotOriginSNI != "public.example.com" {
		t.Errorf("origin TLS SNI = %q, want public.example.com", gotOriginSNI)
	}
	if gotOriginHost != "public.example.com" {
		t.Errorf("origin Host = %q, want public.example.com", gotOriginHost)
	}
}

func TestEgressProxyBlocksRedirectsToBlocklistedAndDisallowedDestinations(t *testing.T) {
	// Origin returns configurable 302 redirects (bound strictly to 127.0.0.1).
	var redirectTo string
	var mu sync.Mutex
	httpOrigin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ok" {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "allowed-redirect-ok")
			return
		}
		mu.Lock()
		loc := redirectTo
		mu.Unlock()
		http.Redirect(w, r, loc, http.StatusFound)
	}))
	defer httpOrigin.Close()
	httpOriginAddr := strings.TrimPrefix(httpOrigin.URL, "http://")

	tlsOrigin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		loc := redirectTo
		mu.Unlock()
		http.Redirect(w, r, loc, http.StatusFound)
	}))
	defer tlsOrigin.Close()
	tlsOriginAddr := strings.TrimPrefix(tlsOrigin.URL, "https://")

	var (
		upstreamMu      sync.Mutex
		upstreamTargets []string
	)
	upstreamProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "expected CONNECT", http.StatusMethodNotAllowed)
			return
		}
		upstreamMu.Lock()
		upstreamTargets = append(upstreamTargets, r.Host)
		upstreamMu.Unlock()

		dst, err := net.DialTimeout("tcp", tlsOriginAddr, 2*time.Second)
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

	var (
		dialMu sync.Mutex
		dialed []string
	)
	validator := ssrf.NewValidator(ssrf.ValidatorOptions{
		Blocklist: ssrf.NewStaticBlocklist("opted-out.example.com"),
		Resolver: staticResolver{
			ips: map[string][]net.IPAddr{
				"start.example.com":         {{IP: net.ParseIP("93.184.216.34")}},
				"opted-out.example.com":     {{IP: net.ParseIP("93.184.216.35")}},
				"sub.opted-out.example.com": {{IP: net.ParseIP("93.184.216.35")}},
				"private.example.com":       {{IP: net.ParseIP("10.0.0.5")}},
			},
		},
	})

	proxySrv, err := NewServer(Options{
		Validator:          validator,
		RequireSessionAuth: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialMu.Lock()
			dialed = append(dialed, addr)
			dialMu.Unlock()
			if addr == "93.184.216.34:80" {
				return (&net.Dialer{}).DialContext(ctx, network, httpOriginAddr)
			}
			return nil, errors.New("unexpected dial: " + addr)
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if _, err := proxySrv.Start("127.0.0.1:0"); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = proxySrv.Close(context.Background()) }()

	// 1. Plain HTTP redirects to blocklisted domain, private IP, and file:// are rejected with 403
	// before even returning the 302 Location to the client.
	directSessionURL, cleanupDirect, err := proxySrv.RegisterSession("")
	if err != nil {
		t.Fatalf("RegisterSession(direct): %v", err)
	}
	defer cleanupDirect()
	parsedDirect, _ := url.Parse(directSessionURL)
	noFollowClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy: http.ProxyURL(parsedDirect),
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	blockedRedirects := []string{
		"https://sub.opted-out.example.com/secret",
		"http://private.example.com/admin",
		"http://169.254.169.254/latest/meta-data/",
		"file:///etc/passwd",
		"https://agency.gov/portal",
	}
	for _, dest := range blockedRedirects {
		mu.Lock()
		redirectTo = dest
		mu.Unlock()
		resp, err := noFollowClient.Get("http://start.example.com/redirect")
		if err != nil {
			t.Fatalf("GET redirect to %s: %v", dest, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("redirect to %q returned HTTP %d, want 403", dest, resp.StatusCode)
		}
	}

	// Relative redirect to allowed path on the same validated public origin succeeds.
	mu.Lock()
	redirectTo = "/ok"
	mu.Unlock()
	followClient := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(parsedDirect)},
	}
	okResp, err := followClient.Get("http://start.example.com/redirect")
	if err != nil {
		t.Fatalf("GET relative allowed redirect: %v", err)
	}
	okBody, _ := io.ReadAll(okResp.Body)
	_ = okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK || string(okBody) != "allowed-redirect-ok" {
		t.Fatalf("relative allowed redirect = (%d, %q), want (200, allowed-redirect-ok)", okResp.StatusCode, string(okBody))
	}

	dialMu.Lock()
	for _, addr := range dialed {
		if addr != "93.184.216.34:80" {
			t.Errorf("unexpected direct dial target %q", addr)
		}
	}
	dialMu.Unlock()

	// 2. HTTPS CONNECT redirect through upstream residential proxy to a blocklisted or private domain
	// MUST be rejected before tunneling to the upstream proxy!
	chainedSessionURL, cleanupChained, err := proxySrv.RegisterSession(upstreamProxy.URL)
	if err != nil {
		t.Fatalf("RegisterSession(upstream): %v", err)
	}
	defer cleanupChained()
	parsedChained, _ := url.Parse(chainedSessionURL)
	tlsClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(parsedChained),
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			DisableKeepAlives: true,
		},
	}

	for _, dest := range []string{"https://opted-out.example.com/secret", "https://private.example.com/internal"} {
		mu.Lock()
		redirectTo = dest
		mu.Unlock()
		resp, err := tlsClient.Get("https://start.example.com/redirect")
		if err == nil {
			_ = resp.Body.Close()
			t.Errorf("HTTPS redirect to %q unexpectedly succeeded with status %d", dest, resp.StatusCode)
		}
	}

	upstreamMu.Lock()
	defer upstreamMu.Unlock()
	if len(upstreamTargets) != 2 {
		t.Fatalf("upstream CONNECT count = %d (%v), want strictly 2 (initial start.example.com only)", len(upstreamTargets), upstreamTargets)
	}
	for _, target := range upstreamTargets {
		if target != "93.184.216.34:443" {
			t.Errorf("upstream proxy received unexpected CONNECT target %q, want pinned IP 93.184.216.34:443", target)
		}
	}
}

func TestEgressProxyBlocks300AndDuplicateLocationHeaders(t *testing.T) {
	var (
		mu          sync.Mutex
		statusCode  int
		locationHdr []string
	)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		code := statusCode
		locs := append([]string(nil), locationHdr...)
		mu.Unlock()
		for _, loc := range locs {
			w.Header().Add("Location", loc)
		}
		w.WriteHeader(code)
	}))
	defer origin.Close()
	originAddr := strings.TrimPrefix(origin.URL, "http://")

	validator := ssrf.NewValidator(ssrf.ValidatorOptions{
		Resolver: staticResolver{
			ips: map[string][]net.IPAddr{
				"start.example.com":   {{IP: net.ParseIP("93.184.216.34")}},
				"private.example.com": {{IP: net.ParseIP("10.0.0.5")}},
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

	parsedProxy, _ := url.Parse("http://" + proxyAddr)
	noFollowClient := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(parsedProxy)},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	t.Run("HTTP 300 with blocked Location is rejected with 403", func(t *testing.T) {
		mu.Lock()
		statusCode = http.StatusMultipleChoices
		locationHdr = []string{"http://169.254.169.254/latest/meta-data/"}
		mu.Unlock()

		resp, err := noFollowClient.Get("http://start.example.com/choices")
		if err != nil {
			t.Fatalf("GET 300: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("HTTP 300 blocked Location status = %d, want 403", resp.StatusCode)
		}
		if got := resp.Header.Get(SSRFBlockedHeader); got != "true" {
			t.Fatalf("HTTP 300 blocked Location %s = %q, want \"true\"", SSRFBlockedHeader, got)
		}
	})

	t.Run("origin 403 strips spoofed SSRFBlockedHeader", func(t *testing.T) {
		mu.Lock()
		statusCode = http.StatusForbidden
		locationHdr = nil
		mu.Unlock()

		// Verify origin response cannot spoof X-Proxier-SSRF-Blocked.
		spoofOrigin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set(SSRFBlockedHeader, "true")
			w.WriteHeader(http.StatusForbidden)
		}))
		defer spoofOrigin.Close()
		spoofAddr := strings.TrimPrefix(spoofOrigin.URL, "http://")

		spoofSrv, err := NewServer(Options{
			Validator:          validator,
			RequireSessionAuth: false,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if addr == "93.184.216.34:80" {
					return (&net.Dialer{}).DialContext(ctx, network, spoofAddr)
				}
				return nil, errors.New("unexpected dial: " + addr)
			},
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		spoofProxyAddr, err := spoofSrv.Start("127.0.0.1:0")
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() { _ = spoofSrv.Close(context.Background()) }()

		pURL, _ := url.Parse("http://" + spoofProxyAddr)
		c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(pURL)}}
		resp, err := c.Get("http://start.example.com/origin-403")
		if err != nil {
			t.Fatalf("GET origin 403: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("origin 403 status = %d, want 403", resp.StatusCode)
		}
		if got := resp.Header.Get(SSRFBlockedHeader); got != "" {
			t.Fatalf("origin 403 %s = %q, want empty (stripped)", SSRFBlockedHeader, got)
		}
	})

	t.Run("duplicate Location headers on 3xx are rejected with 403", func(t *testing.T) {
		mu.Lock()
		statusCode = http.StatusFound
		locationHdr = []string{"http://start.example.com/ok", "http://169.254.169.254/latest/meta-data/"}
		mu.Unlock()

		resp, err := noFollowClient.Get("http://start.example.com/dup-loc")
		if err != nil {
			t.Fatalf("GET duplicate Location: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("duplicate Location status = %d, want 403", resp.StatusCode)
		}
	})

	t.Run("HTTP 300 with allowed Location normalizes and forwards single Location header", func(t *testing.T) {
		mu.Lock()
		statusCode = http.StatusMultipleChoices
		locationHdr = []string{"/safe-choice#frag"}
		mu.Unlock()

		resp, err := noFollowClient.Get("http://start.example.com/choices")
		if err != nil {
			t.Fatalf("GET 300 allowed: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusMultipleChoices {
			t.Fatalf("HTTP 300 allowed Location status = %d, want 300", resp.StatusCode)
		}
		if got := resp.Header.Values("Location"); len(got) != 1 || got[0] != "http://start.example.com/safe-choice" {
			t.Fatalf("forwarded Location headers = %v, want [http://start.example.com/safe-choice]", got)
		}
	})
}

type dnsErrorResolver struct {
	ips  map[string][]net.IPAddr
	errs map[string]error
}

func (r dnsErrorResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	h := strings.ToLower(host)
	if err, ok := r.errs[h]; ok {
		return nil, err
	}
	if addrs, ok := r.ips[h]; ok {
		return addrs, nil
	}
	return nil, errors.New("host not found")
}

func TestEgressProxyReturns503AndRecordsInfraErrorOnRedirectDNSTimeout(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://flaky-dns.example.com/next", http.StatusFound)
	}))
	defer origin.Close()
	originAddr := strings.TrimPrefix(origin.URL, "http://")

	dnsTimeout := &net.DNSError{
		Err:       "i/o timeout",
		Name:      "flaky-dns.example.com",
		IsTimeout: true,
	}
	validator := ssrf.NewValidator(ssrf.ValidatorOptions{
		Resolver: dnsErrorResolver{
			ips: map[string][]net.IPAddr{
				"start.example.com": {{IP: net.ParseIP("93.184.216.34")}},
			},
			errs: map[string]error{
				"flaky-dns.example.com": dnsTimeout,
			},
		},
	})

	proxySrv, err := NewServer(Options{
		Validator:          validator,
		RequireSessionAuth: true,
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
	if _, err := proxySrv.Start("127.0.0.1:0"); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = proxySrv.Close(context.Background()) }()

	sessionProxyURL, cleanup, err := proxySrv.RegisterSession("")
	if err != nil {
		t.Fatalf("RegisterSession: %v", err)
	}
	defer cleanup()

	parsedSession, _ := url.Parse(sessionProxyURL)
	noFollowClient := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(parsedSession)},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	resp, err := noFollowClient.Get("http://start.example.com/redirect")
	if err != nil {
		t.Fatalf("GET redirect: %v", err)
	}
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("redirect DNS outage status = %d, want 503", resp.StatusCode)
	}

	infraErr := proxySrv.SessionInfraError(sessionProxyURL)
	if !errors.Is(infraErr, ssrf.ErrDNSResolutionFailed) {
		t.Fatalf("SessionInfraError = %v, want wrapped ssrf.ErrDNSResolutionFailed", infraErr)
	}
}

func TestIsDNSInfraErrorIgnoresClientCancelAndNXDOMAIN(t *testing.T) {
	liveCtx := context.Background()
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	// 1. Client-canceled DNS lookup (e.g. browser closed subresource socket) -> NOT infra error.
	cancelErr := fmt.Errorf("%w: %w", ssrf.ErrDNSResolutionFailed, &net.DNSError{
		Err:  context.Canceled.Error(),
		Name: "token.awswaf.com",
	})
	if isDNSInfraError(canceledCtx, cancelErr) {
		t.Fatal("expected canceled request context DNS error to be ignored as non-infra")
	}
	wrappedCancelErr := fmt.Errorf("%w: %w", ssrf.ErrDNSResolutionFailed, context.Canceled)
	if isDNSInfraError(liveCtx, wrappedCancelErr) {
		t.Fatal("expected wrapped context.Canceled DNS error to be ignored as non-infra")
	}

	// 2. Authoritative NXDOMAIN -> resolver is healthy, NOT infra error.
	nxErr := fmt.Errorf("%w: %w", ssrf.ErrDNSResolutionFailed, &net.DNSError{
		Err:        "no such host",
		Name:       "dead-tracker.example.com",
		IsNotFound: true,
	})
	if isDNSInfraError(liveCtx, nxErr) {
		t.Fatal("expected authoritative NXDOMAIN to be ignored as non-infra")
	}

	// 3. Genuine resolver timeout on live context -> IS infra error.
	timeoutErr := fmt.Errorf("%w: %w", ssrf.ErrDNSResolutionFailed, &net.DNSError{
		Err:       "i/o timeout",
		Name:      "example.com",
		IsTimeout: true,
	})
	if !isDNSInfraError(liveCtx, timeoutErr) {
		t.Fatal("expected genuine DNS timeout on live context to be recorded as infra error")
	}
}
