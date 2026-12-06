package blobstore

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
)

const screenshotsPrefix = "/api/v1/screenshots/"

// ServeScreenshotHandler returns an http.Handler that serves stored WebP
// screenshots with strict ID validation and privacy/security headers.
//
// It accepts {id} from Go 1.22+ ServeMux path values (e.g.
// "GET /api/v1/screenshots/{id}"), direct "/api/v1/screenshots/<id>[.webp]"
// paths, or stripped "/<id>[.webp]" paths. Both "<32-hex>" and "<32-hex>.webp"
// are accepted; invalid or missing IDs return 404.
func ServeScreenshotHandler(store BlobStore) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		if store == nil {
			http.NotFound(w, r)
			return
		}

		id, ok := extractScreenshotID(r)
		if !ok {
			http.NotFound(w, r)
			return
		}

		data, err := store.GetWebP(r.Context(), id)
		if err != nil {
			if errors.Is(err, ErrNotFound) || errors.Is(err, ErrInvalidID) {
				http.NotFound(w, r)
				return
			}
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "image/webp")
		w.Header().Set("X-Robots-Tag", "noindex")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "private, max-age=3600")
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.WriteHeader(http.StatusOK)

		if r.Method != http.MethodHead {
			_, _ = w.Write(data)
		}
	})
}

func extractScreenshotID(r *http.Request) (string, bool) {
	// Reject any raw path traversal segments or encoded slashes before extraction.
	if strings.Contains(r.URL.Path, "..") || strings.Contains(r.URL.RawPath, "..") {
		return "", false
	}

	raw := r.PathValue("id")
	if raw == "" {
		switch {
		case strings.HasPrefix(r.URL.Path, screenshotsPrefix):
			raw = strings.TrimPrefix(r.URL.Path, screenshotsPrefix)
		default:
			raw = strings.TrimPrefix(r.URL.Path, "/")
		}
	}

	if raw == "" || strings.ContainsRune(raw, '/') || strings.ContainsRune(raw, '\\') {
		return "", false
	}

	id := strings.TrimSuffix(raw, webpExt)
	if !IsValidID(id) {
		return "", false
	}
	return id, true
}
