package verdict

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// DefaultVisibleTextMaxRunes is the default maximum rune length for persisted
// and judge-evaluated visible text samples (well within the DB 600-char CHECK).
const DefaultVisibleTextMaxRunes = 500

// SanitizeVisibleText strips NUL and control characters, collapses all runs of
// whitespace into single ASCII spaces, trims leading/trailing whitespace, and
// caps the output cleanly at maxRunes UTF-8 runes without splitting multi-byte
// characters.
func SanitizeVisibleText(raw string, maxRunes int) string {
	if maxRunes <= 0 || raw == "" {
		return ""
	}

	var b strings.Builder
	// Pre-allocate conservatively without over-allocating on huge inputs.
	initCap := len(raw)
	if maxBytesGuess := maxRunes * 4; initCap > maxBytesGuess {
		initCap = maxBytesGuess
	}
	b.Grow(initCap)

	writtenRunes := 0
	pendingSpace := false

	for i := 0; i < len(raw); {
		r, size := utf8.DecodeRuneInString(raw[i:])
		i += size

		// Drop invalid UTF-8 byte sequences.
		if r == utf8.RuneError && size == 1 {
			continue
		}

		// Collapse all whitespace (including \t, \n, \r, NBSP, etc.) into a single space.
		if unicode.IsSpace(r) {
			if writtenRunes > 0 {
				pendingSpace = true
			}
			continue
		}

		// Strip NUL and all remaining C0/DEL/C1 control characters.
		if r == 0 || unicode.IsControl(r) {
			continue
		}

		if pendingSpace {
			// Ensure we never end with a trailing space when hitting maxRunes.
			if writtenRunes+2 > maxRunes {
				break
			}
			b.WriteByte(' ')
			writtenRunes++
			pendingSpace = false
		}

		if writtenRunes >= maxRunes {
			break
		}
		b.WriteRune(r)
		writtenRunes++
	}

	return b.String()
}
