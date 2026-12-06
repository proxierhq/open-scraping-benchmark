package migrations

import "embed"

// FS embeds all SQL migrations owned by the Go benchmark engine (`bench` schema only).
//
//go:embed *.sql
var FS embed.FS
