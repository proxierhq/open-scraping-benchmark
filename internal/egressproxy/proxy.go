package egressproxy

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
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
	token            string
	upstreamProxyURL string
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

// ServeHTTP enforces optional session authentication and SSRF destination
// validation for both HTTPS CONNECT tunnels and plain HTTP proxy requests.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	upstreamURL, ok := s.authenticate(r)
	if !ok {
		w.Header().Set("Proxy-Authenticate", `Basic realm="proxier-egress"`)
		http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
		return
	}

	if r.Method == http.MethodConnect {
		s.handleConnect(w, r, upstreamURL)
		return
	}
	s.handleHTTP(w, r, upstreamURL)
}

func (s *Server) authenticate(r *http.Request) (upstreamURL string, ok bool) {
	authHeader := strings.TrimSpace(r.Header.Get("Proxy-Authorization"))
	if authHeader != "" {
		if token, parsed := parseBasicProxyToken(authHeader); parsed {
			s.mu.RLock()
			entry, exists := s.sessions[token]
			s.mu.RUnlock()
			if exists && subtle.ConstantTimeCompare([]byte(entry.token), []byte(token)) == 1 {
				if entry.upstreamProxyURL != "" {
					return entry.upstreamProxyURL, true
				}
				return s.defaultUpstreamURL, true
			}
			if s.requireSessionAuth {
				return "", false
			}
		} else if s.requireSessionAuth {
			return "", false
		}
	}

	if s.requireSessionAuth {
		return "", false
	}
	return s.defaultUpstreamURL, true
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

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request, upstreamProxyURL string) {
	authority := strings.TrimSpace(r.Host)
	if authority == "" {
		authority = strings.TrimSpace(r.RequestURI)
	}
	host, port, err := net.SplitHostPort(authority)
	if err != nil || host == "" || (port != "80" && port != "443") {
		http.Error(w, "destination blocked by SSRF policy", http.StatusForbidden)
		return
	}

	normalizedHost, err := ssrf.NormalizeHostname(host)
	if err != nil {
		http.Error(w, "destination blocked by SSRF policy", http.StatusForbidden)
		return
	}

	addrs, err := s.validator.ValidateHost(r.Context(), normalizedHost)
	if err != nil || len(addrs) == 0 {
		http.Error(w, "destination blocked by SSRF policy", http.StatusForbidden)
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

func (s *Server) handleHTTP(w http.ResponseWriter, r *http.Request, upstreamProxyURL string) {
	if r.URL == nil || (r.URL.Scheme != "http" && r.URL.Scheme != "https") {
		http.Error(w, "destination blocked by SSRF policy", http.StatusForbidden)
		return
	}

	target, addrs, err := s.validator.ValidateURL(r.Context(), r.URL.String())
	if err != nil || len(addrs) == 0 {
		http.Error(w, "destination blocked by SSRF policy", http.StatusForbidden)
		return
	}

	parsedTarget, err := url.Parse(target.URL)
	if err != nil {
		http.Error(w, "destination blocked by SSRF policy", http.StatusForbidden)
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

	var tr *http.Transport
	if upstreamProxyURL != "" {
		parsedUpstream, parseErr := parseUpstreamProxyURL(upstreamProxyURL)
		if parseErr != nil {
			http.Error(w, "upstream proxy misconfigured", http.StatusBadGateway)
			return
		}
		var tlsCfg *tls.Config
		if strings.EqualFold(parsedTarget.Scheme, "https") {
			tlsCfg = &tls.Config{
				ServerName: target.Host,
				MinVersion: tls.VersionTLS12,
			}
		}
		tr = &http.Transport{
			Proxy:              http.ProxyURL(parsedUpstream),
			DialContext:        s.upstreamDialContext,
			TLSClientConfig:    tlsCfg,
			DisableKeepAlives:  true,
			DisableCompression: true,
		}
	} else {
		pinnedAddrs := append([]netip.Addr(nil), addrs...)
		targetPort := target.Port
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

	var resp *http.Response
	if upstreamProxyURL != "" {
		canRetryBody := r.Body == nil || r.Body == http.NoBody
		var lastErr error
		for i, ip := range addrs {
			if valErr := ssrf.ValidateAddr(ip); valErr != nil {
				http.Error(w, "destination blocked by SSRF policy", http.StatusForbidden)
				return
			}
			pinnedHost := net.JoinHostPort(ip.String(), target.Port)
			pinnedURL := *parsedTarget
			pinnedURL.Host = pinnedHost
			if strings.EqualFold(pinnedURL.Scheme, "http") {
				// Go's net/http Request.WriteProxy overwrites the proxy request-URI host
				// with req.Host unless URL.Opaque is set. Setting Opaque to "//<ip>:<port><path>"
				// sends the pinned IP in the absolute-form proxy request line while keeping
				// the original target hostname in the Host header.
				escapedPath := pinnedURL.EscapedPath()
				if escapedPath == "" {
					escapedPath = "/"
				}
				pinnedURL.Opaque = "//" + pinnedHost + escapedPath
			}

			attemptReq := outReq
			if i > 0 {
				attemptReq = r.Clone(r.Context())
				attemptReq.RequestURI = ""
				stripHopByHopHeaders(attemptReq.Header)
			}
			attemptReq.URL = &pinnedURL
			attemptReq.Host = hostHeader

			resp, err = tr.RoundTrip(attemptReq)
			if err == nil {
				lastErr = nil
				break
			}
			lastErr = err
			if !canRetryBody {
				break
			}
		}
		err = lastErr
	} else {
		resp, err = tr.RoundTrip(outReq)
	}
	if err != nil {
		http.Error(w, "upstream request failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	if isRedirectStatus(resp.StatusCode) {
		locs := resp.Header.Values("Location")
		if len(locs) > 1 {
			http.Error(w, "redirect destination blocked by SSRF policy", http.StatusForbidden)
			return
		}
		if len(locs) == 1 {
			if loc := strings.TrimSpace(locs[0]); loc != "" {
				validated, _, redirErr := s.validator.ResolveAndValidateRedirect(r.Context(), target.URL, loc, 1)
				if redirErr != nil {
					http.Error(w, "redirect destination blocked by SSRF policy", http.StatusForbidden)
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
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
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
