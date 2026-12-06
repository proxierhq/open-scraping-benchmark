package blobstore

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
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

	tempSuffixBytes = 8
	webpExt         = ".webp"
)

var (
	// ErrNotFound indicates no blob exists for the given ID.
	ErrNotFound = errors.New("blobstore: blob not found")

	// ErrInvalidID indicates an ID failed strict ^[a-f0-9]{32}$ validation.
	ErrInvalidID = errors.New("blobstore: invalid blob ID")

	// ErrInvalidWebP indicates payload bytes lack valid RIFF....WEBP header or matching RIFF size.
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
// anchored via os.Root, using non-discoverable 32-char lowercase hex IDs and
// atomic rename writes.
type LocalNVMeStore struct {
	baseDir    string
	root       *os.Root
	maxBytes   int
	randReader io.Reader
}

// NewLocalNVMeStore initializes a LocalNVMeStore anchored to baseDir via
// os.OpenRoot, creating baseDir if it does not already exist.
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

	root, err := os.OpenRoot(absDir)
	if err != nil {
		return nil, fmt.Errorf("blobstore: open root directory: %w", err)
	}

	s := &LocalNVMeStore{
		baseDir:    absDir,
		root:       root,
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

// Close releases the underlying os.Root directory handle.
func (s *LocalNVMeStore) Close() error {
	if s == nil || s.root == nil {
		return nil
	}
	return s.root.Close()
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

// IsValidWebP reports whether data begins with valid RIFF....WEBP magic bytes
// and its little-endian RIFF chunk size matches the total payload length
// (riffSize >= 4 and uint64(riffSize)+8 == uint64(len(data))).
func IsValidWebP(data []byte) bool {
	if len(data) < 12 {
		return false
	}
	if !bytes.Equal(data[0:4], riffMagic) || !bytes.Equal(data[8:12], webpMagic) {
		return false
	}
	riffSize := binary.LittleEndian.Uint32(data[4:8])
	if riffSize < 4 {
		return false
	}
	return uint64(riffSize)+8 == uint64(len(data))
}

func blobFilename(id string) (string, error) {
	if !IsValidID(id) {
		return "", ErrInvalidID
	}
	return id + webpExt, nil
}

// PutWebP validates WebP magic bytes, RIFF size, and size cap, generates a
// cryptographically random 32-char lowercase hex ID, and atomically writes the
// blob inside the anchored root directory with 0600 permissions.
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

	var rawRand [BlobIDBytes + tempSuffixBytes]byte
	if _, err := io.ReadFull(reader, rawRand[:]); err != nil {
		return "", fmt.Errorf("blobstore: generate blob ID: %w", err)
	}
	id := hex.EncodeToString(rawRand[:BlobIDBytes])
	tmpSuffix := hex.EncodeToString(rawRand[BlobIDBytes:])

	filename, err := blobFilename(id)
	if err != nil {
		return "", err
	}
	tmpName := ".tmp-" + id + "-" + tmpSuffix

	tmpFile, err := s.root.OpenFile(tmpName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", fmt.Errorf("blobstore: create temp file: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = s.root.Remove(tmpName)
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
	if err := s.root.Rename(tmpName, filename); err != nil {
		return "", fmt.Errorf("blobstore: atomic rename: %w", err)
	}

	cleanup = false
	return id, nil
}

// GetWebP opens the blob anchored to os.Root, rejects symlinks (both external
// via os.Root confinement and internal via Lstat + os.SameFile verification),
// verifies regular file type and size cap on the opened file descriptor, and
// reads bounded bytes from that same file descriptor to prevent TOCTOU races.
func (s *LocalNVMeStore) GetWebP(ctx context.Context, id string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	filename, err := blobFilename(id)
	if err != nil {
		return nil, err
	}

	linfo, err := s.root.Lstat(filename)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || strings.Contains(err.Error(), "escapes from parent") {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("blobstore: lstat blob: %w", err)
	}
	if !linfo.Mode().IsRegular() {
		return nil, ErrNotFound
	}

	f, err := s.root.Open(filename)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || strings.Contains(err.Error(), "escapes from parent") {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("blobstore: open blob: %w", err)
	}
	defer func() {
		_ = f.Close()
	}()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("blobstore: stat open blob: %w", err)
	}
	if !info.Mode().IsRegular() || !os.SameFile(linfo, info) {
		return nil, ErrNotFound
	}
	if info.Size() > int64(s.maxBytes) {
		return nil, fmt.Errorf("%w: stored blob size %d exceeds limit %d", ErrTooLarge, info.Size(), s.maxBytes)
	}

	data, err := io.ReadAll(io.LimitReader(f, int64(s.maxBytes)+1))
	if err != nil {
		return nil, fmt.Errorf("blobstore: read blob: %w", err)
	}
	if len(data) > s.maxBytes {
		return nil, fmt.Errorf("%w: stored blob exceeds limit of %d bytes", ErrTooLarge, s.maxBytes)
	}
	return data, nil
}

// Delete removes the stored screenshot blob for id inside the anchored root
// directory, returning ErrNotFound if absent.
func (s *LocalNVMeStore) Delete(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	filename, err := blobFilename(id)
	if err != nil {
		return err
	}

	if err := s.root.Remove(filename); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ErrNotFound
		}
		return fmt.Errorf("blobstore: delete blob: %w", err)
	}
	return nil
}
