package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	DefaultTurnstileVerifyURL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
	defaultTurnstileTimeout   = 5 * time.Second
	maxTurnstileResponseBytes = 64 << 10 // 64 KiB
)

// TurnstileVerifier validates a Cloudflare Turnstile response token.
type TurnstileVerifier interface {
	Verify(ctx context.Context, token string, remoteIP string) (bool, error)
}

// CloudflareTurnstileVerifier verifies Turnstile tokens against Cloudflare's
// siteverify endpoint with redirects disabled, a 5s timeout, and zero secret leakage.
type CloudflareTurnstileVerifier struct {
	secretKey  string
	verifyURL  string
	httpClient *http.Client
}

// NewCloudflareTurnstileVerifier constructs a verifier targeting Cloudflare's siteverify API.
// If verifyURL is empty, DefaultTurnstileVerifyURL is used.
func NewCloudflareTurnstileVerifier(secretKey, verifyURL string, httpClient *http.Client) (*CloudflareTurnstileVerifier, error) {
	secretKey = strings.TrimSpace(secretKey)
	if secretKey == "" {
		return nil, errors.New("turnstile secret key is required")
	}
	if strings.TrimSpace(verifyURL) == "" {
		verifyURL = DefaultTurnstileVerifyURL
	}
	parsed, err := url.Parse(verifyURL)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "https" && parsed.Scheme != "http") {
		return nil, errors.New("turnstile verify URL must be a valid http(s) URL")
	}

	var cloned http.Client
	if httpClient != nil {
		cloned = *httpClient
	}
	cloned.Timeout = defaultTurnstileTimeout
	cloned.CheckRedirect = func(*http.Request, []*http.Request) error {
		return errors.New("turnstile redirects are not allowed")
	}

	return &CloudflareTurnstileVerifier{
		secretKey:  secretKey,
		verifyURL:  verifyURL,
		httpClient: &cloned,
	}, nil
}

type turnstileResponse struct {
	Success    bool     `json:"success"`
	ErrorCodes []string `json:"error-codes"`
}

// Verify checks token with Cloudflare Turnstile siteverify.
// Empty tokens fail closed immediately with (false, nil).
func (v *CloudflareTurnstileVerifier) Verify(ctx context.Context, token string, remoteIP string) (bool, error) {
	if v == nil || v.secretKey == "" {
		return false, errors.New("turnstile verifier is not configured")
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return false, nil
	}

	form := url.Values{}
	form.Set("secret", v.secretKey)
	form.Set("response", token)
	if ip := strings.TrimSpace(remoteIP); ip != "" {
		form.Set("remoteip", ip)
	}

	reqCtx, cancel := context.WithTimeout(ctx, defaultTurnstileTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, v.verifyURL, strings.NewReader(form.Encode()))
	if err != nil {
		return false, errors.New("turnstile: build request failed")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := v.httpClient.Do(req)
	if err != nil {
		// Never return raw transport errors that could embed form/request details.
		return false, errors.New("turnstile: verification request failed")
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return false, fmt.Errorf("turnstile: siteverify returned HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxTurnstileResponseBytes+1))
	if err != nil {
		return false, errors.New("turnstile: read response failed")
	}
	if len(body) > maxTurnstileResponseBytes {
		return false, errors.New("turnstile: response exceeded maximum size")
	}

	var parsed turnstileResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return false, errors.New("turnstile: decode response failed")
	}
	return parsed.Success, nil
}
