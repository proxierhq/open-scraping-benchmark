package verdict

import (
	"math"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestSanitizeVisibleTextControlAndWhitespace(t *testing.T) {
	raw := " \t\n\x00Hello\x07\x1f   world\r\n\tfrom\u00a0\u0085Proxier\x7f! \n\t "
	got := SanitizeVisibleText(raw, DefaultVisibleTextMaxRunes)
	want := "Hello world from Proxier!"
	if got != want {
		t.Fatalf("SanitizeVisibleText() = %q, want %q", got, want)
	}
}

func TestSanitizeVisibleTextUTF8RuneCapping(t *testing.T) {
	// Multi-byte CJK and emoji runes: each rune is 3-4 bytes.
	raw := strings.Repeat("日本語🚀", 200) // 800 runes, > 2600 bytes
	got := SanitizeVisibleText(raw, DefaultVisibleTextMaxRunes)

	if !utf8.ValidString(got) {
		t.Fatalf("SanitizeVisibleText produced invalid UTF-8")
	}
	if runes := utf8.RuneCountInString(got); runes != DefaultVisibleTextMaxRunes {
		t.Fatalf("rune count = %d, want %d", runes, DefaultVisibleTextMaxRunes)
	}
}

func TestSanitizeVisibleTextNoTrailingSpaceAtLimit(t *testing.T) {
	// "abc def" capped at 4 runes should not end with a trailing space ("abc ", len 4).
	got := SanitizeVisibleText("abc   def", 4)
	if got != "abc" {
		t.Fatalf("SanitizeVisibleText(\"abc   def\", 4) = %q, want %q", got, "abc")
	}
}

func TestSanitizeVisibleTextDropsInvalidUTF8AndHandlesZeroMax(t *testing.T) {
	raw := "ok" + string([]byte{0xff, 0xfe}) + " text"
	got := SanitizeVisibleText(raw, 50)
	if !utf8.ValidString(got) || got != "ok text" {
		t.Fatalf("SanitizeVisibleText(invalid utf8) = %q, want %q", got, "ok text")
	}
	if empty := SanitizeVisibleText("hello", 0); empty != "" {
		t.Fatalf("SanitizeVisibleText(maxRunes=0) = %q, want empty", empty)
	}
	if empty := SanitizeVisibleText("hello", -5); empty != "" {
		t.Fatalf("SanitizeVisibleText(maxRunes=-5) = %q, want empty", empty)
	}
	if full := SanitizeVisibleText("hello   world", math.MaxInt); full != "hello world" {
		t.Fatalf("SanitizeVisibleText(math.MaxInt) = %q, want %q", full, "hello world")
	}
}
