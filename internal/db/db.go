package db

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/proxierhq/open-scraping-benchmark/migrations"
)

// benchMigrationLockID is a dedicated PostgreSQL advisory lock key for serializing
// `bench` schema migrations across concurrent engine startups.
const benchMigrationLockID int64 = 0x70726f7869657201

// NewPool creates and verifies a pgxpool connection pool for PostgreSQL.
func NewPool(ctx context.Context, databaseURL string) (*pgxpool.Pool, error) {
	if strings.TrimSpace(databaseURL) == "" {
		return nil, errors.New("DATABASE_URL is required")
	}

	poolCfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, errors.New("invalid DATABASE_URL: failed to parse connection string")
	}
	poolCfg.MaxConns = 10
	poolCfg.MinConns = 1
	poolCfg.MaxConnLifetime = 30 * time.Minute
	poolCfg.MaxConnIdleTime = 5 * time.Minute

	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return nil, fmt.Errorf("connect postgres pool: %w", err)
	}

	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}

	return pool, nil
}

// Migrate applies all embedded SQL migrations strictly inside the `bench` schema.
// It returns the number of newly applied migrations.
func Migrate(ctx context.Context, pool *pgxpool.Pool) (int, error) {
	return MigrateFS(ctx, pool, migrations.FS)
}

// MigrateFS applies sorted *.sql files from fsys strictly inside the `bench` schema,
// recording applied versions in `bench.schema_migrations`.
func MigrateFS(ctx context.Context, pool *pgxpool.Pool, fsys fs.FS) (int, error) {
	if pool == nil {
		return 0, errors.New("postgres pool is nil")
	}

	files, err := listSQLFiles(fsys)
	if err != nil {
		return 0, err
	}

	conn, err := pool.Acquire(ctx)
	if err != nil {
		return 0, fmt.Errorf("acquire migration connection: %w", err)
	}
	defer conn.Release()

	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1)", benchMigrationLockID); err != nil {
		return 0, fmt.Errorf("acquire bench migration lock: %w", err)
	}
	defer func() {
		unlockCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = conn.Exec(unlockCtx, "SELECT pg_advisory_unlock($1)", benchMigrationLockID)
	}()

	if _, err := conn.Exec(ctx, `CREATE SCHEMA IF NOT EXISTS bench`); err != nil {
		return 0, fmt.Errorf("ensure bench schema: %w", err)
	}
	if _, err := conn.Exec(ctx, `
		CREATE TABLE IF NOT EXISTS bench.schema_migrations (
			version    TEXT PRIMARY KEY,
			applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		)
	`); err != nil {
		return 0, fmt.Errorf("ensure bench.schema_migrations: %w", err)
	}

	applied := make(map[string]struct{})
	rows, err := conn.Query(ctx, `SELECT version FROM bench.schema_migrations`)
	if err != nil {
		return 0, fmt.Errorf("query applied migrations: %w", err)
	}
	for rows.Next() {
		var version string
		if err := rows.Scan(&version); err != nil {
			rows.Close()
			return 0, fmt.Errorf("scan migration version: %w", err)
		}
		applied[version] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, fmt.Errorf("iterate applied migrations: %w", err)
	}
	rows.Close()

	appliedCount := 0
	for _, filename := range files {
		if _, done := applied[filename]; done {
			continue
		}

		sqlBytes, err := fs.ReadFile(fsys, filename)
		if err != nil {
			return appliedCount, fmt.Errorf("read migration %s: %w", filename, err)
		}

		tx, err := conn.Begin(ctx)
		if err != nil {
			return appliedCount, fmt.Errorf("begin migration %s: %w", filename, err)
		}

		if _, err := tx.Exec(ctx, string(sqlBytes)); err != nil {
			_ = tx.Rollback(ctx)
			return appliedCount, fmt.Errorf("execute migration %s: %w", filename, err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO bench.schema_migrations (version) VALUES ($1)`, filename); err != nil {
			_ = tx.Rollback(ctx)
			return appliedCount, fmt.Errorf("record migration %s: %w", filename, err)
		}
		if err := tx.Commit(ctx); err != nil {
			return appliedCount, fmt.Errorf("commit migration %s: %w", filename, err)
		}
		appliedCount++
	}

	return appliedCount, nil
}

func listSQLFiles(fsys fs.FS) ([]string, error) {
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return nil, fmt.Errorf("read migrations directory: %w", err)
	}
	var files []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if strings.HasSuffix(strings.ToLower(path.Ext(name)), ".sql") {
			files = append(files, name)
		}
	}
	slices.Sort(files)
	return files, nil
}
