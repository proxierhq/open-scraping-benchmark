package egressproxy

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/proxierhq/open-scraping-benchmark/internal/ssrf"
)

const (
	defaultDialTimeout       = 15 * time.Second
	defaultReadHeaderTimeout = 10 * time.Second
	sessionTokenBytes        = 16

	// SSRFBlockedHeader is emitted strictly on proxy-generated 403 SSRF/policy
	// denials and stripped from forwarded origin responses so downstream
	// gateways can distinguish SSRF rejections from origin HTTP 403 responses.
	SSRFBlockedHeader = "X-Proxier-SSRF-Blocked"
)

var hopByHopHeaders = []string{
	"Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Proxy-Connection",
	"TE",
	"Trailers",
	"Transfer-Encoding",
	"Upgrade",
}

// Options configures an SSRF-enforcing HTTP/HTTPS forward proxy Server.
type Options struct {
	Validator           *ssrf.Validator
	UpstreamProxyURL    string
	RequireSessionAuth  bool
	AdvertiseAddr       string
	DialContext         ssrf.DialContextFunc
	UpstreamDialContext ssrf.DialContextFunc
	DialTimeout         time.Duration
	Logger              *log.Logger
}

type sessionEntry struct {
	token                 string
	upstreamProxyURL      string
	infraErr              error
	infraHostErrs         map[string]error
	redirectInfraBySource map[string]error
}

type bufferedConn struct {
	net.Conn
	reader io.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.reader.Read(p)
}

// Server is an SSRF-enforcing HTTP/HTTPS CONNECT forward proxy that validates
// every outbound destination (initial request, redirects, and browser
// subrequests) via ssrf.Validator before tunneling to an optional upstream
// proxy or dialing the pinned validated public IP directly.
type Server struct {
	validator           *ssrf.Validator
	defaultUpstreamURL  string
	requireSessionAuth  bool
	advertiseAddr       string
	dialContext         ssrf.DialContextFunc
	upstreamDialContext ssrf.DialContextFunc
	dialTimeout         time.Duration
	logger              *log.Logger
	upstreamTLSRootCAs  *x509.CertPool
	originTLSRootCAs    *x509.CertPool

	mu       sync.RWMutex
	sessions map[string]sessionEntry
	bound    string
	httpSrv  *http.Server
	listener net.Listener
}

// NewServer validates opts and constructs an SSRF-enforcing forward proxy Server.
func NewServer(opts Options) (*Server, error) {
	if opts.Validator == nil {
		return nil, errors.New("egressproxy: ssrf validator is required")
	}

	upstream := strings.TrimSpace(opts.UpstreamProxyURL)
	if upstream != "" {
		if _, err := parseUpstreamProxyURL(upstream); err != nil {
			return nil, err
		}
	}

	dialTimeout := opts.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = defaultDialTimeout
	}

	defaultDialer := &net.Dialer{
		Timeout:   dialTimeout,
		KeepAlive: 30 * time.Second,
	}

	dialFn := opts.DialContext
	if dialFn == nil {
		dialFn = defaultDialer.DialContext
	}
	upstreamDialFn := opts.UpstreamDialContext
	if upstreamDialFn == nil {
		upstreamDialFn = defaultDialer.DialContext
	}

	return &Server{
		validator:           opts.Validator,
		defaultUpstreamURL:  upstream,
		requireSessionAuth:  opts.RequireSessionAuth,
		advertiseAddr:       strings.TrimSpace(opts.AdvertiseAddr),
		dialContext:         dialFn,
		upstreamDialContext: upstreamDialFn,
		dialTimeout:         dialTimeout,
		logger:              opts.Logger,
		sessions:            make(map[string]sessionEntry),
	}, nil
}

// Start binds a TCP listener on bindAddr and starts serving proxy requests.
// It returns the advertised host:port that adapters should connect to.
func (s *Server) Start(bindAddr string) (string, error) {
	bindAddr = strings.TrimSpace(bindAddr)
	if bindAddr == "" {
		bindAddr = "127.0.0.1:0"
	}

	ln, err := net.Listen("tcp", bindAddr)
	if err != nil {
		return "", fmt.Errorf("egressproxy: listen %s: %w", bindAddr, err)
	}

	httpSrv := &http.Server{
		Handler:           s,
		ReadHeaderTimeout: defaultReadHeaderTimeout,
	}

	s.mu.Lock()
	s.listener = ln
	s.httpSrv = httpSrv
	s.bound = ln.Addr().String()
	adv := s.advertiseAddr
	if adv == "" {
		adv = s.bound
	}
	s.mu.Unlock()

	go func() {
		if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			if s.logger != nil {
				s.logger.Printf("egressproxy server error: %v", err)
			}
		}
	}()

	return adv, nil
}

// Close gracefully shuts down the proxy server and listener.
func (s *Server) Close(ctx context.Context) error {
	s.mu.Lock()
	srv := s.httpSrv
	s.mu.Unlock()
	if srv == nil {
		return nil
	}
	return srv.Shutdown(ctx)
}

// Addr returns the advertised host:port (or bound listener address if unset).
func (s *Server) Addr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.advertiseAddr != "" {
		return s.advertiseAddr
	}
	return s.bound
}

// Handler returns the http.Handler implementing the SSRF forward proxy.
func (s *Server) Handler() http.Handler {
	return s
}

// RegisterSession registers a fresh ephemeral session token mapped to an
// optional upstreamProxyURL (which may be empty for direct pinned-IP dialing).
// The returned proxyURL points at this egress proxy with the ephemeral token
// and NEVER exposes upstream proxy credentials to the adapter.
func (s *Server) RegisterSession(upstreamProxyURL string) (proxyURL string, cleanup func(), err error) {
	upstream := strings.TrimSpace(upstreamProxyURL)
	if upstream != "" {
		if _, err := parseUpstreamProxyURL(upstream); err != nil {
			return "", nil, err
		}
	}

	addr := s.Addr()
	if addr == "" {
		return "", nil, errors.New("egressproxy: server is not started and AdvertiseAddr is empty")
	}

	var raw [sessionTokenBytes]byte
	if _, err := io.ReadFull(rand.Reader, raw[:]); err != nil {
		return "", nil, fmt.Errorf("egressproxy: generate session token: %w", err)
	}
	token := hex.EncodeToString(raw[:])

	s.mu.Lock()
	s.sessions[token] = sessionEntry{
		token:            token,
		upstreamProxyURL: upstream,
	}
	s.mu.Unlock()

	var once sync.Once
	cleanup = func() {
		once.Do(func() {
			s.mu.Lock()
			delete(s.sessions, token)
			s.mu.Unlock()
		})
	}

	proxyURL = fmt.Sprintf("http://live:%s@%s", token, addr)
	return proxyURL, cleanup, nil
}

// SessionInfraError returns any resolver/infrastructure error recorded during
// an active egress proxy session (e.g., DNS outage during redirect validation),
// allowing callers to retry the job rather than persisting a synthetic block.
func (s *Server) SessionInfraError(proxyURL string) error {
	parsed, err := url.Parse(strings.TrimSpace(proxyURL))
	if err != nil || parsed.User == nil {
		return nil
	}
	token, ok := parsed.User.Password()
	if !ok || token == "" {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if entry, exists := s.sessions[token]; exists {
		return entry.infraErr
	}
	return nil
}

// SessionInfraErrorForTarget returns any resolver/infrastructure error recorded
// during an active egress proxy session that affected the primary navigation
// host(s) (including HTTP redirects issued by those primary hosts or a failed
// navigation host referenced in failedErrText when the attempt itself errored),
// ignoring unrelated third-party subresource DNS timeouts and third-party
// redirects so a flaky tracker never aborts a daily sweep.
func (s *Server) SessionInfraErrorForTarget(proxyURL string, failedErrText string, targetHosts ...string) error {
	parsed, err := url.Parse(strings.TrimSpace(proxyURL))
	if err != nil || parsed.User == nil {
		return nil
	}
	token, ok := parsed.User.Password()
	if !ok || token == "" {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	entry, exists := s.sessions[token]
	if !exists {
		return nil
	}
	for _, rawHost := range targetHosts {
		h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rawHost), "."))
		if h == "" {
			continue
		}
		alt := strings.TrimPrefix(h, "www.")
		if alt == h {
			alt = "www." + h
		}
		for _, candidate := range []string{h, alt} {
			if herr, found := entry.redirectInfraBySource[candidate]; found {
				return herr
			}
			if herr, found := entry.infraHostErrs[candidate]; found {
				return herr
			}
		}
	}
	// When the primary navigation itself failed/threw (e.g. cross-host HTTPS
	// redirect followed by CONNECT DNS outage where the adapter reports the
	// initial URL as final_url), match recorded failed CONNECT hosts against
	// the adapter's navigation error text.
	if lowerErr := strings.ToLower(strings.TrimSpace(failedErrText)); lowerErr != "" {
		for host, herr := range entry.infraHostErrs {
			if host != "" && strings.Contains(lowerErr, host) {
				return herr
			}
		}
	}
	return nil
}

func (s *Server) recordSessionInfraError(token, failedHost, redirectSourceHost string, err error) {
	if token == "" || err == nil {
		return
	}
	normalizedFailed := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(failedHost), "."))
	normalizedSource := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(redirectSourceHost), "."))
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, exists := s.sessions[token]
	if !exists {
		return
	}
	if entry.infraErr == nil {
		entry.infraErr = err
	}
	if normalizedSource != "" {
		if entry.redirectInfraBySource == nil {
			entry.redirectInfraBySource = make(map[string]error)
		}
		if _, existsSrc := entry.redirectInfraBySource[normalizedSource]; !existsSrc {
			entry.redirectInfraBySource[normalizedSource] = err
		}
	}
	if normalizedFailed != "" {
		if entry.infraHostErrs == nil {
			entry.infraHostErrs = make(map[string]error)
		}
		if _, existsHost := entry.infraHostErrs[normalizedFailed]; !existsHost {
			entry.infraHostErrs[normalizedFailed] = err
		}
	}
	s.sessions[token] = entry
}

// ServeHTTP enforces optional session authentication and SSRF destination
// validation for both HTTPS CONNECT tunnels and plain HTTP proxy requests.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	token, upstreamURL, ok := s.authenticate(r)
	if !ok {
		w.Header().Set("Proxy-Authenticate", `Basic realm="proxier-egress"`)
		http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
		return
	}

	if r.Method == http.MethodConnect {
		s.handleConnect(w, r, token, upstreamURL)
		return
	}
	s.handleHTTP(w, r, token, upstreamURL)
}

func (s *Server) authenticate(r *http.Request) (sessionToken, upstreamURL string, ok bool) {
	authHeader := strings.TrimSpace(r.Header.Get("Proxy-Authorization"))
	if authHeader != "" {
		if token, parsed := parseBasicProxyToken(authHeader); parsed {
			s.mu.RLock()
			entry, exists := s.sessions[token]
			s.mu.RUnlock()
			if exists && subtle.ConstantTimeCompare([]byte(entry.token), []byte(token)) == 1 {
				if entry.upstreamProxyURL != "" {
					return token, entry.upstreamProxyURL, true
				}
				return token, s.defaultUpstreamURL, true
			}
			if s.requireSessionAuth {
				return "", "", false
			}
		} else if s.requireSessionAuth {
			return "", "", false
		}
	}

	if s.requireSessionAuth {
		return "", "", false
	}
	return "", s.defaultUpstreamURL, true
}

func parseBasicProxyToken(headerVal string) (string, bool) {
	scheme, encoded, found := strings.Cut(headerVal, " ")
	if !found || !strings.EqualFold(strings.TrimSpace(scheme), "basic") {
		return "", false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return "", false
	}
	_, pass, hasColon := strings.Cut(string(decoded), ":")
	if !hasColon || pass == "" {
		return "", false
	}
	return pass, true
}

// isDNSInfraError reports whether err represents a genuine DNS resolver outage
// rather than a client-canceled request (e.g. a browser closing an in-flight
// subresource socket) or an authoritative NXDOMAIN on a missing hostname.
func isDNSInfraError(ctx context.Context, err error) bool {
	if !errors.Is(err, ssrf.ErrDNSResolutionFailed) {
		return false
	}
	if ctx.Err() != nil || errors.Is(err, context.Canceled) {
		return false
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return false
	}
	return true
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request, sessionToken, upstreamProxyURL string) {
	authority := strings.TrimSpace(r.Host)
	if authority == "" {
		authority = strings.TrimSpace(r.RequestURI)
	}
	host, port, err := net.SplitHostPort(authority)
	if err != nil || host == "" || (port != "80" && port != "443") {
		writeSSRFForbidden(w, "destination blocked by SSRF policy")
		return
	}

	normalizedHost, err := ssrf.NormalizeHostname(host)
	if err != nil {
		writeSSRFForbidden(w, "destination blocked by SSRF policy")
		return
	}

	addrs, err := s.validator.ValidateHost(r.Context(), normalizedHost)
	if err != nil || len(addrs) == 0 {
		if errors.Is(err, ssrf.ErrDNSResolutionFailed) {
			if isDNSInfraError(r.Context(), err) {
				s.recordSessionInfraError(sessionToken, normalizedHost, "", err)
			}
			http.Error(w, "temporary DNS resolution failure", http.StatusServiceUnavailable)
			return
		}
		writeSSRFForbidden(w, "destination blocked by SSRF policy")
		return
	}

	var (
		upConn      net.Conn
		upBufReader *bufio.Reader
	)
	if upstreamProxyURL != "" {
		// Pin the upstream proxy CONNECT target to a locally validated public IP
		// so the upstream proxy never re-resolves DNS after validation; the
		// adapter's tunneled TLS ClientHello still sends the original hostname SNI.
		upConn, upBufReader, err = s.dialUpstreamConnectPinned(r.Context(), upstreamProxyURL, addrs, port)
		if err != nil {
			http.Error(w, "upstream proxy tunnel failed", http.StatusBadGateway)
			return
		}
	} else {
		upConn, err = s.dialPinned(r.Context(), "tcp", addrs, port)
		if err != nil {
			http.Error(w, "upstream connection failed", http.StatusBadGateway)
			return
		}
	}
	defer upConn.Close()

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "tunnel hijacking unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, clientRW, err := hijacker.Hijack()
	if err != nil {
		return
	}
	defer clientConn.Close()

	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	// Flush any bytes already buffered by the HTTP server or upstream response reader.
	var upReader io.Reader = upConn
	if upBufReader != nil && upBufReader.Buffered() > 0 {
		upReader = upBufReader
	}
	var clientReader io.Reader = clientConn
	if clientRW != nil && clientRW.Reader.Buffered() > 0 {
		clientReader = clientRW.Reader
	}

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upConn, clientReader)
		closeWrite(upConn)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(clientConn, upReader)
		closeWrite(clientConn)
		done <- struct{}{}
	}()
	<-done
	<-done
}

func (s *Server) handleHTTP(w http.ResponseWriter, r *http.Request, sessionToken, upstreamProxyURL string) {
	if r.URL == nil || (r.URL.Scheme != "http" && r.URL.Scheme != "https") {
		writeSSRFForbidden(w, "destination blocked by SSRF policy")
		return
	}

	target, addrs, err := s.validator.ValidateURL(r.Context(), r.URL.String())
	if err != nil || len(addrs) == 0 {
		if errors.Is(err, ssrf.ErrDNSResolutionFailed) {
			if isDNSInfraError(r.Context(), err) {
				s.recordSessionInfraError(sessionToken, r.URL.Hostname(), "", err)
			}
			http.Error(w, "temporary DNS resolution failure", http.StatusServiceUnavailable)
			return
		}
		writeSSRFForbidden(w, "destination blocked by SSRF policy")
		return
	}

	parsedTarget, err := url.Parse(target.URL)
	if err != nil {
		writeSSRFForbidden(w, "destination blocked by SSRF policy")
		return
	}

	hostHeader := target.Host
	if (target.Scheme == "http" && target.Port != "" && target.Port != "80") ||
		(target.Scheme == "https" && target.Port != "" && target.Port != "443") {
		hostHeader = net.JoinHostPort(target.Host, target.Port)
	}

	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	outReq.URL = parsedTarget
	outReq.Host = hostHeader
	stripHopByHopHeaders(outReq.Header)

	pinnedAddrs := append([]netip.Addr(nil), addrs...)
	targetPort := target.Port

	var tr *http.Transport
	if upstreamProxyURL != "" {
		if _, parseErr := parseUpstreamProxyURL(upstreamProxyURL); parseErr != nil {
			http.Error(w, "upstream proxy misconfigured", http.StatusBadGateway)
			return
		}
		var tlsCfg *tls.Config
		if strings.EqualFold(parsedTarget.Scheme, "https") {
			tlsCfg = &tls.Config{
				ServerName: target.Host,
				RootCAs:    s.originTLSRootCAs,
				MinVersion: tls.VersionTLS12,
			}
		}
		// Tunnel both plain HTTP and absolute-form HTTPS requests via upstream
		// CONNECT to the locally validated IP. That way:
		//  1. Upstream proxy TLS uses its own ServerName inside dialUpstreamConnect.
		//  2. The upstream proxy cannot re-resolve the hostname.
		//  3. The origin receives the exact original HTTP Host header and TLS SNI.
		tr = &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				conn, br, dialErr := s.dialUpstreamConnectPinned(ctx, upstreamProxyURL, pinnedAddrs, targetPort)
				if dialErr != nil {
					return nil, dialErr
				}
				if br != nil && br.Buffered() > 0 {
					return &bufferedConn{Conn: conn, reader: br}, nil
				}
				return conn, nil
			},
			TLSClientConfig:    tlsCfg,
			DisableKeepAlives:  true,
			DisableCompression: true,
		}
	} else {
		tr = &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return s.dialPinned(ctx, network, pinnedAddrs, targetPort)
			},
			DisableKeepAlives:  true,
			DisableCompression: true,
		}
	}
	defer tr.CloseIdleConnections()

	resp, err := tr.RoundTrip(outReq)
	if err != nil {
		http.Error(w, "upstream request failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	if isRedirectStatus(resp.StatusCode) {
		locs := resp.Header.Values("Location")
		if len(locs) > 1 {
			writeSSRFForbidden(w, "redirect destination blocked by SSRF policy")
			return
		}
		if len(locs) == 1 {
			if loc := strings.TrimSpace(locs[0]); loc != "" {
				validated, _, redirErr := s.validator.ResolveAndValidateRedirect(r.Context(), target.URL, loc, 1)
				if redirErr != nil {
					if errors.Is(redirErr, ssrf.ErrDNSResolutionFailed) {
						if isDNSInfraError(r.Context(), redirErr) {
							redirHost := ""
							if parsedLoc, parseErr := url.Parse(loc); parseErr == nil {
								redirHost = parsedLoc.Hostname()
							}
							s.recordSessionInfraError(sessionToken, redirHost, target.Host, redirErr)
						}
						http.Error(w, "temporary DNS resolution failure", http.StatusServiceUnavailable)
						return
					}
					writeSSRFForbidden(w, "redirect destination blocked by SSRF policy")
					return
				}
				resp.Header.Set("Location", validated.URL)
			}
		}
	}

	dstHeaders := w.Header()
	for k, vals := range resp.Header {
		for _, v := range vals {
			dstHeaders.Add(k, v)
		}
	}
	stripHopByHopHeaders(dstHeaders)
	dstHeaders.Del(SSRFBlockedHeader)
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func writeSSRFForbidden(w http.ResponseWriter, msg string) {
	w.Header().Set(SSRFBlockedHeader, "true")
	http.Error(w, msg, http.StatusForbidden)
}

func (s *Server) dialPinned(ctx context.Context, network string, addrs []netip.Addr, port string) (net.Conn, error) {
	dialCtx, cancel := context.WithTimeout(ctx, s.dialTimeout)
	defer cancel()

	var lastErr error
	for _, ip := range addrs {
		if err := ssrf.ValidateAddr(ip); err != nil {
			return nil, err
		}
		conn, err := s.dialContext(dialCtx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errors.New("egressproxy: no reachable validated IP addresses")
}

func (s *Server) dialUpstreamConnectPinned(ctx context.Context, upstreamProxyURL string, addrs []netip.Addr, targetPort string) (net.Conn, *bufio.Reader, error) {
	dialCtx, cancel := context.WithTimeout(ctx, s.dialTimeout)
	defer cancel()

	var lastErr error
	for _, ip := range addrs {
		if err := ssrf.ValidateAddr(ip); err != nil {
			return nil, nil, err
		}
		conn, br, err := s.dialUpstreamConnect(dialCtx, upstreamProxyURL, ip.String(), targetPort)
		if err == nil {
			return conn, br, nil
		}
		lastErr = err
	}
	if lastErr != nil {
		return nil, nil, lastErr
	}
	return nil, nil, errors.New("egressproxy: no reachable validated IP addresses")
}

func (s *Server) dialUpstreamConnect(ctx context.Context, upstreamProxyURL, targetHost, targetPort string) (net.Conn, *bufio.Reader, error) {
	u, err := parseUpstreamProxyURL(upstreamProxyURL)
	if err != nil {
		return nil, nil, err
	}

	proxyAddr := u.Host
	if u.Port() == "" {
		if strings.EqualFold(u.Scheme, "https") {
			proxyAddr = net.JoinHostPort(u.Hostname(), "443")
		} else {
			proxyAddr = net.JoinHostPort(u.Hostname(), "80")
		}
	}

	dialCtx, cancel := context.WithTimeout(ctx, s.dialTimeout)
	defer cancel()

	conn, err := s.upstreamDialContext(dialCtx, "tcp", proxyAddr)
	if err != nil {
		return nil, nil, errors.New("egressproxy: upstream proxy dial failed")
	}

	if strings.EqualFold(u.Scheme, "https") {
		tlsConn := tls.Client(conn, &tls.Config{
			ServerName: u.Hostname(),
			RootCAs:    s.upstreamTLSRootCAs,
			MinVersion: tls.VersionTLS12,
		})
		if err := tlsConn.HandshakeContext(dialCtx); err != nil {
			_ = conn.Close()
			return nil, nil, errors.New("egressproxy: upstream proxy TLS handshake failed")
		}
		conn = tlsConn
	}

	authority := net.JoinHostPort(targetHost, targetPort)
	var sb strings.Builder
	sb.WriteString("CONNECT ")
	sb.WriteString(authority)
	sb.WriteString(" HTTP/1.1\r\nHost: ")
	sb.WriteString(authority)
	sb.WriteString("\r\n")
	if u.User != nil {
		user := u.User.Username()
		pass, _ := u.User.Password()
		creds := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
		sb.WriteString("Proxy-Authorization: Basic ")
		sb.WriteString(creds)
		sb.WriteString("\r\n")
	}
	sb.WriteString("\r\n")

	if dl, ok := dialCtx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(s.dialTimeout))
	}
	if _, err := io.WriteString(conn, sb.String()); err != nil {
		_ = conn.Close()
		return nil, nil, errors.New("egressproxy: write upstream CONNECT failed")
	}

	br := bufio.NewReader(conn)
	dummyReq := &http.Request{Method: http.MethodConnect}
	resp, err := http.ReadResponse(br, dummyReq)
	if err != nil {
		_ = conn.Close()
		return nil, nil, errors.New("egressproxy: read upstream CONNECT response failed")
	}
	_ = resp.Body.Close()
	_ = conn.SetDeadline(time.Time{})

	if resp.StatusCode != http.StatusOK {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("egressproxy: upstream proxy rejected CONNECT with HTTP %d", resp.StatusCode)
	}

	return conn, br, nil
}

func parseUpstreamProxyURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Hostname() == "" {
		return nil, errors.New("egressproxy: invalid upstream proxy URL")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("egressproxy: unsupported upstream proxy scheme %q", scheme)
	}
	return u, nil
}

func stripHopByHopHeaders(h http.Header) {
	if connHdr := h.Get("Connection"); connHdr != "" {
		for _, f := range strings.Split(connHdr, ",") {
			if name := strings.TrimSpace(f); name != "" {
				h.Del(name)
			}
		}
	}
	for _, hdr := range hopByHopHeaders {
		h.Del(hdr)
	}
}

func isRedirectStatus(code int) bool {
	return code >= 300 && code <= 399
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}
