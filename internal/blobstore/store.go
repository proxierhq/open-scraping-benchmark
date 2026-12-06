package blobstore

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	// DefaultMaxBlobBytes caps stored WebP screenshots at 2 MiB.
	DefaultMaxBlobBytes = 2 << 20

	// BlobIDBytes is the number of cryptographic random bytes used per blob ID
	// (16 bytes -> 32 lowercase hex characters).
	BlobIDBytes = 16

	// BlobIDHexLength is the exact length of a valid opaque screenshot ID.
	BlobIDHexLength = BlobIDBytes * 2

	webpExt = ".webp"
)

var (
	// ErrNotFound indicates no blob exists for the given ID.
	ErrNotFound = errors.New("blobstore: blob not found")

	// ErrInvalidID indicates an ID failed strict ^[a-f0-9]{32}$ validation.
	ErrInvalidID = errors.New("blobstore: invalid blob ID")

	// ErrInvalidWebP indicates payload bytes lack valid RIFF....WEBP magic bytes.
	ErrInvalidWebP = errors.New("blobstore: invalid WebP image data")

	// ErrTooLarge indicates payload bytes exceed the configured maximum size cap.
	ErrTooLarge = errors.New("blobstore: blob exceeds maximum allowed size")
)

var (
	riffMagic = []byte("RIFF")
	webpMagic = []byte("WEBP")
)

// BlobStore abstracts opaque binary storage for compressed WebP screenshots.
type BlobStore interface {
	PutWebP(ctx context.Context, data []byte) (id string, err error)
	GetWebP(ctx context.Context, id string) ([]byte, error)
	Delete(ctx context.Context, id string) error
}

// StoreOption configures LocalNVMeStore.
type StoreOption func(*LocalNVMeStore)

// WithMaxBytes overrides the default 2 MiB maximum blob size cap.
func WithMaxBytes(maxBytes int) StoreOption {
	return func(s *LocalNVMeStore) {
		if maxBytes > 0 {
			s.maxBytes = maxBytes
		}
	}
}

// LocalNVMeStore persists WebP screenshots on a local filesystem directory
// using non-discoverable 32-char lowercase hex IDs and atomic rename writes.
type LocalNVMeStore struct {
	baseDir    string
	maxBytes   int
	randReader io.Reader
}

// NewLocalNVMeStore initializes a LocalNVMeStore rooted at baseDir, creating
// baseDir if it does not already exist.
func NewLocalNVMeStore(baseDir string, opts ...StoreOption) (*LocalNVMeStore, error) {
	trimmed := strings.TrimSpace(baseDir)
	if trimmed == "" {
		return nil, errors.New("blobstore: base directory is required")
	}

	absDir, err := filepath.Abs(filepath.Clean(trimmed))
	if err != nil {
		return nil, fmt.Errorf("blobstore: resolve base directory: %w", err)
	}

	if err := os.MkdirAll(absDir, 0o750); err != nil {
		return nil, fmt.Errorf("blobstore: create base directory: %w", err)
	}

	info, err := os.Stat(absDir)
	if err != nil {
		return nil, fmt.Errorf("blobstore: stat base directory: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("blobstore: %q is not a directory", absDir)
	}

	s := &LocalNVMeStore{
		baseDir:    absDir,
		maxBytes:   DefaultMaxBlobBytes,
		randReader: rand.Reader,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s, nil
}

// IsValidID reports whether id strictly matches ^[a-f0-9]{32}$.
func IsValidID(id string) bool {
	if len(id) != BlobIDHexLength {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		isDigit := c >= '0' && c <= '9'
		isLowerHex := c >= 'a' && c <= 'f'
		if !isDigit && !isLowerHex {
			return false
		}
	}
	return true
}

// IsValidWebP reports whether data begins with valid RIFF....WEBP magic bytes.
func IsValidWebP(data []byte) bool {
	return len(data) >= 12 &&
		bytes.Equal(data[0:4], riffMagic) &&
		bytes.Equal(data[8:12], webpMagic)
}

func (s *LocalNVMeStore) blobPath(id string) (string, error) {
	if !IsValidID(id) {
		return "", ErrInvalidID
	}

	filename := id + webpExt
	fullPath := filepath.Clean(filepath.Join(s.baseDir, filename))

	rel, err := filepath.Rel(s.baseDir, fullPath)
	if err != nil || rel != filename || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		return "", ErrInvalidID
	}

	return fullPath, nil
}

// PutWebP validates WebP magic bytes and size cap, generates a cryptographically
// random 32-char lowercase hex ID, and atomically writes the blob with 0600 perms.
func (s *LocalNVMeStore) PutWebP(ctx context.Context, data []byte) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if len(data) > s.maxBytes {
		return "", fmt.Errorf("%w: %d bytes exceeds limit of %d bytes", ErrTooLarge, len(data), s.maxBytes)
	}
	if !IsValidWebP(data) {
		return "", ErrInvalidWebP
	}

	reader := s.randReader
	if reader == nil {
		reader = rand.Reader
	}

	var rawID [BlobIDBytes]byte
	if _, err := io.ReadFull(reader, rawID[:]); err != nil {
		return "", fmt.Errorf("blobstore: generate blob ID: %w", err)
	}
	id := hex.EncodeToString(rawID[:])

	targetPath, err := s.blobPath(id)
	if err != nil {
		return "", err
	}

	tmpFile, err := os.CreateTemp(s.baseDir, ".tmp-"+id+"-*")
	if err != nil {
		return "", fmt.Errorf("blobstore: create temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		return "", fmt.Errorf("blobstore: chmod temp file: %w", err)
	}
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return "", fmt.Errorf("blobstore: write temp file: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return "", fmt.Errorf("blobstore: sync temp file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return "", fmt.Errorf("blobstore: close temp file: %w", err)
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return "", fmt.Errorf("blobstore: atomic rename: %w", err)
	}

	cleanup = false
	return id, nil
}

// GetWebP reads and returns the stored WebP screenshot bytes for id.
func (s *LocalNVMeStore) GetWebP(ctx context.Context, id string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	targetPath, err := s.blobPath(id)
	if err != nil {
		return nil, err
	}

	info, err := os.Lstat(targetPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("blobstore: stat blob: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, ErrNotFound
	}
	if info.Size() > int64(s.maxBytes) {
		return nil, fmt.Errorf("%w: stored blob size %d exceeds limit %d", ErrTooLarge, info.Size(), s.maxBytes)
	}

	data, err := os.ReadFile(targetPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("blobstore: read blob: %w", err)
	}
	return data, nil
}

// Delete removes the stored screenshot blob for id, returning ErrNotFound if absent.
func (s *LocalNVMeStore) Delete(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	targetPath, err := s.blobPath(id)
	if err != nil {
		return err
	}

	if err := os.Remove(targetPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ErrNotFound
		}
		return fmt.Errorf("blobstore: delete blob: %w", err)
	}
	return nil
}
