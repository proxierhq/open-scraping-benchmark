package api

import (
	"crypto/sha256"
	"crypto/subtle"
	"net/http"
)

const InternalTokenHeader = "X-Internal-Token"

// RequireInternalToken enforces shared-secret authentication on /internal/v1/* endpoints.
// It fails closed with HTTP 401 when the configured secret is empty, the header is missing,
// or the constant-time token comparison fails.
func RequireInternalToken(secret string) func(http.Handler) http.Handler {
	secretHash := sha256.Sum256([]byte(secret))

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if secret == "" {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
				return
			}

			provided := r.Header.Get(InternalTokenHeader)
			if provided == "" {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
				return
			}

			providedHash := sha256.Sum256([]byte(provided))
			if subtle.ConstantTimeCompare(providedHash[:], secretHash[:]) != 1 {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}
