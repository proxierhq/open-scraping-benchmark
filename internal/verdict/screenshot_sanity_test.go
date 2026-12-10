package verdict

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"image"
	"image/color"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/image/webp"
)

// bitWriter packs bits LSB-first for VP8L lossless WebP encoding in tests.
type bitWriter struct {
	buf  []byte
	cur  uint64
	bits uint
}

func (bw *bitWriter) writeBits(val uint64, n uint) {
	bw.cur |= (val & ((uint64(1) << n) - 1)) << bw.bits
	bw.bits += n
	for bw.bits >= 8 {
		bw.buf = append(bw.buf, byte(bw.cur&0xff))
		bw.cur >>= 8
		bw.bits -= 8
	}
}

func (bw *bitWriter) bytes() []byte {
	if bw.bits > 0 {
		bw.buf = append(bw.buf, byte(bw.cur&0xff))
		bw.cur = 0
		bw.bits = 0
	}
	return bw.buf
}

// writeSimplePrefixCode writes a VP8L simple Huffman code for 1 or 2 8-bit symbols.
func writeSimplePrefixCode(bw *bitWriter, syms []uint8) {
	bw.writeBits(1, 1) // is_simple = 1
	if len(syms) == 1 {
		bw.writeBits(0, 1) // num_symbols - 1 = 0 (1 symbol)
		bw.writeBits(1, 1) // is_first_8bits = 1
		bw.writeBits(uint64(syms[0]), 8)
		return
	}
	bw.writeBits(1, 1) // num_symbols - 1 = 1 (2 symbols)
	bw.writeBits(1, 1) // is_first_8bits = 1
	bw.writeBits(uint64(syms[0]), 8)
	bw.writeBits(uint64(syms[1]), 8)
}

// encodeTestWebP encodes an opaque NRGBA image whose R, G, and B channels each
// contain at most 2 distinct byte values into a valid lossless VP8L WebP payload.
func encodeTestWebP(t *testing.T, img *image.NRGBA) []byte {
	t.Helper()
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	if w <= 0 || h <= 0 {
		t.Fatalf("invalid test image size %dx%d", w, h)
	}

	collectChannel := func(offset int) []uint8 {
		seen := make(map[uint8]bool)
		var vals []uint8
		for y := 0; y < h; y++ {
			for x := 0; x < w; x++ {
				v := img.Pix[img.PixOffset(b.Min.X+x, b.Min.Y+y)+offset]
				if !seen[v] {
					seen[v] = true
					vals = append(vals, v)
				}
			}
		}
		if len(vals) > 2 {
			t.Fatalf("encodeTestWebP channel %d has %d distinct values (max 2)", offset, len(vals))
		}
		return vals
	}

	rSyms := collectChannel(0)
	gSyms := collectChannel(1)
	bSyms := collectChannel(2)

	var bw bitWriter
	bw.writeBits(0x2f, 8)         // VP8L signature
	bw.writeBits(uint64(w-1), 14) // width - 1
	bw.writeBits(uint64(h-1), 14) // height - 1
	bw.writeBits(0, 1)            // alpha_is_used = 0
	bw.writeBits(0, 3)            // version = 0
	bw.writeBits(0, 1)            // no transforms
	bw.writeBits(0, 1)            // no color cache
	bw.writeBits(0, 1)            // no meta Huffman codes

	// Prefix code group order: Green, Red, Blue, Alpha, Distance.
	writeSimplePrefixCode(&bw, gSyms)
	writeSimplePrefixCode(&bw, rSyms)
	writeSimplePrefixCode(&bw, bSyms)
	writeSimplePrefixCode(&bw, []uint8{255}) // Alpha = 255
	writeSimplePrefixCode(&bw, []uint8{0})   // Distance = 0 (unused)

	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			off := img.PixOffset(b.Min.X+x, b.Min.Y+y)
			r := img.Pix[off]
			g := img.Pix[off+1]
			bl := img.Pix[off+2]

			if len(gSyms) == 2 {
				if g == gSyms[1] {
					bw.writeBits(1, 1)
				} else {
					bw.writeBits(0, 1)
				}
			}
			if len(rSyms) == 2 {
				if r == rSyms[1] {
					bw.writeBits(1, 1)
				} else {
					bw.writeBits(0, 1)
				}
			}
			if len(bSyms) == 2 {
				if bl == bSyms[1] {
					bw.writeBits(1, 1)
				} else {
					bw.writeBits(0, 1)
				}
			}
		}
	}

	vp8l := bw.bytes()
	pad := len(vp8l) & 1
	chunkLen := 8 + len(vp8l) + pad
	out := make([]byte, 12+chunkLen)
	copy(out[0:4], "RIFF")
	binary.LittleEndian.PutUint32(out[4:8], uint32(4+chunkLen))
	copy(out[8:12], "WEBP")
	copy(out[12:16], "VP8L")
	binary.LittleEndian.PutUint32(out[16:20], uint32(len(vp8l)))
	copy(out[20:20+len(vp8l)], vp8l)

	// Sanity-check that golang.org/x/image/webp decodes our generated fixture cleanly.
	if decoded, err := webp.Decode(bytes.NewReader(out)); err != nil {
		t.Fatalf("generated test WebP failed decode: %v", err)
	} else if decoded.Bounds().Dx() != w || decoded.Bounds().Dy() != h {
		t.Fatalf("decoded bounds = %v, want %dx%d", decoded.Bounds(), w, h)
	}
	return out
}

func fillRect(img *image.NRGBA, x0, y0, x1, y1 int, c color.NRGBA) {
	for y := y0; y < y1; y++ {
		for x := x0; x < x1; x++ {
			img.SetNRGBA(x, y, c)
		}
	}
}

func makeBlankWhiteWebP(t *testing.T) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, 200, 150))
	fillRect(img, 0, 0, 200, 150, color.NRGBA{255, 255, 255, 255})
	return encodeTestWebP(t, img)
}

func makeEmptyBodyHeaderWebP(t *testing.T) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, 200, 150))
	fillRect(img, 0, 0, 200, 150, color.NRGBA{255, 255, 255, 255})
	// Dark navigation header occupies top 18% (above body region y = 20%..90%).
	fillRect(img, 0, 0, 200, 27, color.NRGBA{24, 34, 48, 255})
	return encodeTestWebP(t, img)
}

func makeSparseInterstitialWebP(t *testing.T) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, 200, 150))
	fillRect(img, 0, 0, 200, 150, color.NRGBA{255, 255, 255, 255})
	// Subtle top bar.
	fillRect(img, 0, 0, 200, 24, color.NRGBA{32, 32, 32, 255})
	// Small centered card/button in body region (y = 30..135, 105*200 = 21000 px):
	// 50x24 solid dark card = 1200 px (~5.7% of body -> bdom = ~0.943),
	// perimeter edges ~ 2*(50+24) = 148 px (~0.007 < 0.022).
	fillRect(img, 75, 65, 125, 89, color.NRGBA{32, 32, 32, 255})
	return encodeTestWebP(t, img)
}

func makeRichPopulatedWebP(t *testing.T) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, 200, 150))
	fillRect(img, 0, 0, 200, 150, color.NRGBA{255, 255, 255, 255})
	dark := color.NRGBA{25, 35, 55, 255}
	// Header bar.
	fillRect(img, 0, 0, 200, 20, dark)
	// Dense product cards & text rows throughout body region (y = 20%..90%).
	for row := 28; row < 140; row += 16 {
		for col := 8; col < 192; col += 32 {
			fillRect(img, col, row, col+22, row+6, dark)
			fillRect(img, col, row+8, col+18, row+11, dark)
		}
	}
	return encodeTestWebP(t, img)
}

func makeVP8LHeaderOnlyWebP(w, h int) []byte {
	var bw bitWriter
	bw.writeBits(0x2f, 8)         // VP8L signature
	bw.writeBits(uint64(w-1), 14) // width - 1
	bw.writeBits(uint64(h-1), 14) // height - 1
	bw.writeBits(0, 1)            // alpha_is_used = 0
	bw.writeBits(0, 3)            // version = 0
	vp8l := bw.bytes()            // 5 bytes
	pad := len(vp8l) & 1
	chunkLen := 8 + len(vp8l) + pad
	out := make([]byte, 12+chunkLen)
	copy(out[0:4], "RIFF")
	binary.LittleEndian.PutUint32(out[4:8], uint32(4+chunkLen))
	copy(out[8:12], "WEBP")
	copy(out[12:16], "VP8L")
	binary.LittleEndian.PutUint32(out[16:20], uint32(len(vp8l)))
	copy(out[20:20+len(vp8l)], vp8l)
	return out
}

func makeMinimalistTopText1280x720WebP(t *testing.T) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, 1280, 720))
	fillRect(img, 0, 0, 1280, 720, color.NRGBA{255, 255, 255, 255})
	ink := color.NRGBA{0, 0, 0, 255}
	// Four readable dark horizontal text lines placed strictly above the 20% body cutoff
	// (y < 144 on 720px height): ~4,160 dark px out of 921,600 (dom ~99.55%, std ~17).
	for _, y := range []int{28, 54, 80, 106} {
		fillRect(img, 60, y, 580, y+2, ink)
	}
	return encodeTestWebP(t, img)
}

func makeMinimalistText1280x720WebP(t *testing.T) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, 1280, 720))
	fillRect(img, 0, 0, 1280, 720, color.NRGBA{255, 255, 255, 255})
	ink := color.NRGBA{0, 0, 0, 255}
	// Four readable dark horizontal lines of text inside the body region (y = 20%..90% -> 144..648):
	// 4 lines x 580px x 2px = 4,640 dark px out of 921,600 (~0.50% -> dom ~99.5%, std ~18).
	for _, y := range []int{200, 240, 280, 320} {
		fillRect(img, 120, y, 700, y+2, ink)
	}
	return encodeTestWebP(t, img)
}

func TestAnalyzeScreenshotFixtures(t *testing.T) {
	t.Run("no_screenshot on nil or empty bytes", func(t *testing.T) {
		if got := AnalyzeScreenshot(nil); got.Quality != EvidenceNoScreenshot {
			t.Fatalf("Quality = %q, want %q", got.Quality, EvidenceNoScreenshot)
		}
		if got := AnalyzeScreenshot([]byte{}); got.Quality != EvidenceNoScreenshot {
			t.Fatalf("Quality = %q, want %q", got.Quality, EvidenceNoScreenshot)
		}
	})

	t.Run("decode_error on corrupt bytes", func(t *testing.T) {
		if got := AnalyzeScreenshot([]byte("not a webp image")); got.Quality != EvidenceDecodeError {
			t.Fatalf("Quality = %q, want %q", got.Quality, EvidenceDecodeError)
		}
	})

	t.Run("decode_error on oversized WebP headers before full decode", func(t *testing.T) {
		cases := []struct {
			name string
			w, h int
		}{
			{"huge 16000x16000 bomb header", 16000, 16000},
			{"width exceeds 2560", 2561, 720},
			{"height exceeds 2560", 720, 2561},
			{"pixels exceed 4M cap (2560x2560)", 2560, 2560},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				hdr := makeVP8LHeaderOnlyWebP(tc.w, tc.h)
				cfg, err := webp.DecodeConfig(bytes.NewReader(hdr))
				if err != nil || cfg.Width != tc.w || cfg.Height != tc.h {
					t.Fatalf("DecodeConfig = (%dx%d, %v), want (%dx%d, nil)", cfg.Width, cfg.Height, err, tc.w, tc.h)
				}
				decodeCalled := false
				got := analyzeScreenshotWithDecoder(hdr, func(r io.Reader) (image.Image, error) {
					decodeCalled = true
					return webp.Decode(r)
				})
				if got.Quality != EvidenceDecodeError {
					t.Fatalf("AnalyzeScreenshot(%dx%d) = %q, want %q", tc.w, tc.h, got.Quality, EvidenceDecodeError)
				}
				if decodeCalled {
					t.Fatalf("full webp.Decode was invoked for oversized %dx%d header; pre-decode guard failed", tc.w, tc.h)
				}
			})
		}
	})

	t.Run("degraded_blank on pure white canvas", func(t *testing.T) {
		stats := AnalyzeScreenshot(makeBlankWhiteWebP(t))
		if stats.Quality != EvidenceDegradedBlank {
			t.Fatalf("Quality = %q, want %q (stats=%+v)", stats.Quality, EvidenceDegradedBlank, stats)
		}
		if stats.LuminanceStdDev >= 5.0 || stats.DominantBucketFrac < 0.985 {
			t.Errorf("unexpected blank stats: %+v", stats)
		}
	})

	t.Run("degraded_empty_body on dark header over empty white body", func(t *testing.T) {
		stats := AnalyzeScreenshot(makeEmptyBodyHeaderWebP(t))
		if stats.Quality != EvidenceDegradedEmptyBody {
			t.Fatalf("Quality = %q, want %q (stats=%+v)", stats.Quality, EvidenceDegradedEmptyBody, stats)
		}
		if stats.BodyDominantFrac < 0.95 || stats.BodyEdgeDensity >= 0.015 || stats.BodyLuminanceStdDev >= 8.0 {
			t.Errorf("unexpected empty-body stats: %+v", stats)
		}
	})

	t.Run("degraded_sparse on sparse centered interstitial card", func(t *testing.T) {
		stats := AnalyzeScreenshot(makeSparseInterstitialWebP(t))
		if stats.Quality != EvidenceDegradedSparse {
			t.Fatalf("Quality = %q, want %q (stats=%+v)", stats.Quality, EvidenceDegradedSparse, stats)
		}
		if stats.BodyDominantFrac < 0.92 || stats.BodyEdgeDensity >= 0.022 {
			t.Errorf("unexpected sparse stats: %+v", stats)
		}
	})

	t.Run("verified on minimalist 1280x720 white page with 4 readable dark text lines", func(t *testing.T) {
		webpBytes := makeMinimalistText1280x720WebP(t)
		stats := AnalyzeScreenshot(webpBytes)
		if stats.Quality != EvidenceVerified {
			t.Fatalf("Quality = %q, want %q (stats=%+v)", stats.Quality, EvidenceVerified, stats)
		}
		if stats.LuminanceStdDev < 14.0 || stats.LuminanceStdDev > 24.0 {
			t.Errorf("LuminanceStdDev = %.2f, expected ~18", stats.LuminanceStdDev)
		}
		if stats.DominantBucketFrac < 0.99 || stats.DominantBucketFrac > 0.999 {
			t.Errorf("DominantBucketFrac = %.4f, expected ~0.995", stats.DominantBucketFrac)
		}

		// Confirm Engine.Evaluate passes a minimalist rendered text page cleanly on Tier 1.
		res := NewEngine(nil).Evaluate(context.Background(), Input{
			TargetURL:         "https://minimal.example.com/status",
			FinalURL:          "https://minimal.example.com/status",
			HTTPStatus:        200,
			Title:             "Minimalist Status Page",
			ContentType:       "text/html; charset=utf-8",
			BodyBytes:         2400,
			VisibleTextSample: strings.Repeat("All API endpoints and background job queues are operational with normal latency across all regions. ", 3),
			ScreenshotBytes:   webpBytes,
		})
		if res.Verdict != VerdictPass || res.EvidenceQuality != EvidenceVerified {
			t.Fatalf("Engine.Evaluate = (%q, %q, %q), want (pass, verified)", res.Verdict, res.Reason, res.EvidenceQuality)
		}
	})

	t.Run("verified on minimalist 1280x720 white page with 4 readable lines above 20% body cutoff", func(t *testing.T) {
		webpBytes := makeMinimalistTopText1280x720WebP(t)
		stats := AnalyzeScreenshot(webpBytes)
		if stats.Quality != EvidenceVerified {
			t.Fatalf("Quality = %q, want %q (stats=%+v)", stats.Quality, EvidenceVerified, stats)
		}
		if stats.LuminanceStdDev < 14.0 || stats.LuminanceStdDev > 22.0 {
			t.Errorf("LuminanceStdDev = %.2f, expected ~17", stats.LuminanceStdDev)
		}
		if stats.DominantBucketFrac < 0.99 || stats.DominantBucketFrac > 0.999 {
			t.Errorf("DominantBucketFrac = %.4f, expected ~0.9955", stats.DominantBucketFrac)
		}

		res := NewEngine(nil).Evaluate(context.Background(), Input{
			TargetURL:         "https://notes.example.com/v2.1",
			FinalURL:          "https://notes.example.com/v2.1",
			HTTPStatus:        200,
			Title:             "Release Notes v2.1",
			ContentType:       "text/html; charset=utf-8",
			BodyBytes:         2200,
			VisibleTextSample: strings.Repeat("Release v2.1 fixes scheduler drift and adds streaming metrics export. ", 4),
			ScreenshotBytes:   webpBytes,
		})
		if res.Verdict != VerdictPass || res.EvidenceQuality != EvidenceVerified {
			t.Fatalf("Engine.Evaluate = (%q, %q, %q), want (pass, verified)", res.Verdict, res.Reason, res.EvidenceQuality)
		}
	})

	t.Run("verified on rich populated image", func(t *testing.T) {
		stats := AnalyzeScreenshot(makeRichPopulatedWebP(t))
		if stats.Quality != EvidenceVerified {
			t.Fatalf("Quality = %q, want %q (stats=%+v)", stats.Quality, EvidenceVerified, stats)
		}
	})
}

func TestEngineScreenshotSanityAndTier2Guards(t *testing.T) {
	richText := strings.Repeat("Detailed technical specifications, verified pricing, customer reviews, and stock status. ", 5)
	blankWebP := makeBlankWhiteWebP(t)
	emptyBodyWebP := makeEmptyBodyHeaderWebP(t)
	sparseWebP := makeSparseInterstitialWebP(t)
	richWebP := makeRichPopulatedWebP(t)

	boolPtr := func(v bool) *bool { return &v }
	floatPtr := func(v float64) *float64 { return &v }

	t.Run("rich page with verified screenshot passes Tier 1 without invoking Tier 2", func(t *testing.T) {
		spy := &spyJudge{decision: JudgeDecision{Verdict: VerdictBlocked, Model: "jev-1.14.0"}}
		engine := NewEngine(spy)
		res := engine.Evaluate(context.Background(), Input{
			TargetURL:         "https://shop.example.com/product/1",
			FinalURL:          "https://shop.example.com/product/1",
			HTTPStatus:        200,
			Title:             "Wireless Headphones - Shop",
			ContentType:       "text/html",
			BodyBytes:         42000,
			VisibleTextSample: richText,
			ScreenshotBytes:   richWebP,
		})
		if res.Verdict != VerdictPass || res.Source != SourceTier1 || res.EvidenceQuality != EvidenceVerified {
			t.Fatalf("got (%q, %q, %q), want (pass, tier1, verified)", res.Verdict, res.Source, res.EvidenceQuality)
		}
		if spy.calls.Load() != 0 {
			t.Fatalf("Tier 2 judge called %d times, want 0", spy.calls.Load())
		}
	})

	t.Run("Tier 1 pass downgraded to blocked on degraded_blank screenshot in pure Tier 1 mode", func(t *testing.T) {
		engine := NewEngine(nil)
		res := engine.Evaluate(context.Background(), Input{
			TargetURL:         "https://shop.example.com/product/1",
			FinalURL:          "https://shop.example.com/product/1",
			HTTPStatus:        200,
			Title:             "Product Page",
			ContentType:       "text/html",
			BodyBytes:         42000,
			VisibleTextSample: richText,
			ScreenshotBytes:   blankWebP,
		})
		if res.Verdict != VerdictBlocked || res.Reason != "screenshot_blank_ambiguous" || res.EvidenceQuality != EvidenceDegradedBlank {
			t.Fatalf("got (%q, %q, %q), want (blocked, screenshot_blank_ambiguous, degraded_blank)", res.Verdict, res.Reason, res.EvidenceQuality)
		}
	})

	t.Run("Tier 1 pass downgraded to ambiguous on degraded_empty_body screenshot and sent to Tier 2", func(t *testing.T) {
		spy := &spyJudge{
			decision: JudgeDecision{
				Verdict:              VerdictPass,
				Confidence:           floatPtr(0.75), // < 0.85 -> must be downgraded!
				IsBlockedOrChallenge: boolPtr(false),
				Model:                "jev-1.14.0",
			},
		}
		engine := NewEngine(spy)
		res := engine.Evaluate(context.Background(), Input{
			TargetURL:         "https://www.amazon.com/dp/B09V3KXJPB",
			FinalURL:          "https://www.amazon.com/dp/B09V3KXJPB",
			HTTPStatus:        200,
			Title:             "Amazon.com",
			ContentType:       "text/html",
			BodyBytes:         48000,
			VisibleTextSample: richText,
			ScreenshotBytes:   emptyBodyWebP,
		})
		if spy.calls.Load() != 1 {
			t.Fatalf("expected Tier 2 judge to be invoked once, got %d", spy.calls.Load())
		}
		if res.Verdict != VerdictBlocked || res.Reason != "evidence_empty_body_downgraded" || res.EvidenceQuality != EvidenceDegradedEmptyBody {
			t.Fatalf("got (%q, %q, %q), want (blocked, evidence_empty_body_downgraded, degraded_empty_body)", res.Verdict, res.Reason, res.EvidenceQuality)
		}
	})

	t.Run("degraded_blank with thin text < 80 downgraded even if Jev passes with 0.99 confidence", func(t *testing.T) {
		spy := &spyJudge{
			decision: JudgeDecision{
				Verdict:              VerdictPass,
				Confidence:           floatPtr(0.99),
				IsBlockedOrChallenge: boolPtr(false),
				Model:                "jev-1.14.0",
			},
		}
		engine := NewEngine(spy)
		res := engine.Evaluate(context.Background(), Input{
			TargetURL:         "https://shell.example.com/",
			HTTPStatus:        200,
			Title:             "Store",
			ContentType:       "text/html",
			BodyBytes:         22000,
			VisibleTextSample: "Loading storefront...",
			ScreenshotBytes:   blankWebP,
		})
		if res.Verdict != VerdictBlocked || res.Reason != "evidence_blank_downgraded" {
			t.Fatalf("got (%q, %q), want (blocked, evidence_blank_downgraded)", res.Verdict, res.Reason)
		}
	})

	t.Run("Jev pass with is_blocked_or_challenge=true is overridden to blocked", func(t *testing.T) {
		spy := &spyJudge{
			decision: JudgeDecision{
				Verdict:              VerdictPass,
				Confidence:           floatPtr(0.92),
				IsBlockedOrChallenge: boolPtr(true),
				Model:                "jev-1.14.0",
			},
		}
		engine := NewEngine(spy)
		res := engine.Evaluate(context.Background(), Input{
			TargetURL:         "https://example.com/item",
			HTTPStatus:        200,
			Title:             "Notice",
			ContentType:       "text/html",
			BodyBytes:         2500,
			VisibleTextSample: "Please wait while we prepare your browsing session for this storefront.",
		})
		if res.Verdict != VerdictBlocked || res.Reason != "jev_challenge_flag_override" || res.Source != SourceTier2Jev {
			t.Fatalf("got (%q, %q, %q), want (blocked, jev_challenge_flag_override, tier2_jev)", res.Verdict, res.Reason, res.Source)
		}
	})

	t.Run("Jev pass on empty visible text without verified screenshot is overridden to blocked", func(t *testing.T) {
		spy := &spyJudge{
			decision: JudgeDecision{
				Verdict:              VerdictPass,
				Confidence:           floatPtr(0.95),
				IsBlockedOrChallenge: boolPtr(false),
				Model:                "jev-1.14.0",
			},
		}
		engine := NewEngine(spy)
		res := engine.Evaluate(context.Background(), Input{
			TargetURL:         "https://f5-shell.example.com/catalog",
			HTTPStatus:        200,
			Title:             "Catalog",
			ContentType:       "text/html",
			BodyBytes:         35000,
			VisibleTextSample: "",
		})
		if res.Verdict != VerdictBlocked || res.Reason != "jev_empty_shell_override" || res.EvidenceQuality != EvidenceNoScreenshot {
			t.Fatalf("got (%q, %q, %q), want (blocked, jev_empty_shell_override, no_screenshot)", res.Verdict, res.Reason, res.EvidenceQuality)
		}
	})

	t.Run("Jev low confidence (< 0.55) pass on sparse/thin evidence is overridden to blocked", func(t *testing.T) {
		spy := &spyJudge{
			decision: JudgeDecision{
				Verdict:              VerdictPass,
				Confidence:           floatPtr(0.49),
				IsBlockedOrChallenge: boolPtr(false),
				Model:                "jev-1.14.0",
			},
		}
		engine := NewEngine(spy)
		res := engine.Evaluate(context.Background(), Input{
			TargetURL:         "https://interstitial.example.com/",
			HTTPStatus:        200,
			Title:             "Hold on",
			ContentType:       "text/html",
			BodyBytes:         4500,
			VisibleTextSample: "Confirm your browser settings and click below to view the requested storefront catalog.",
			ScreenshotBytes:   sparseWebP,
		})
		if res.Verdict != VerdictBlocked || res.Reason != "jev_low_confidence_override" || res.EvidenceQuality != EvidenceDegradedSparse {
			t.Fatalf("got (%q, %q, %q), want (blocked, jev_low_confidence_override, degraded_sparse)", res.Verdict, res.Reason, res.EvidenceQuality)
		}
	})

	t.Run("visually verified screenshot with empty visible_text_sample records text_missing", func(t *testing.T) {
		engine := NewEngine(nil)
		res := engine.Evaluate(context.Background(), Input{
			TargetURL:         "https://spa.example.com/deals",
			HTTPStatus:        200,
			Title:             "Daily Deals",
			ContentType:       "text/html",
			BodyBytes:         45000,
			VisibleTextSample: "",
			ScreenshotBytes:   richWebP,
		})
		if res.EvidenceQuality != EvidenceTextMissing {
			t.Fatalf("EvidenceQuality = %q, want %q", res.EvidenceQuality, EvidenceTextMissing)
		}
		if res.Verdict != VerdictBlocked {
			t.Fatalf("Verdict = %q, want blocked in pure Tier 1 mode", res.Verdict)
		}
	})

	t.Run("Tier 1 ambiguous live response with blank WebP forces blocked fallback", func(t *testing.T) {
		// 320-rune live unknown domain response normally gets Tier1Ambiguous with FallbackVerdict: VerdictPass.
		// With a blank WebP screenshot, fallback MUST be forced to VerdictBlocked (both pure Tier 1 and Jev error fallback).
		live320 := strings.Repeat("Navigation header item summary text. ", 9) // ~333 runes (< 350)
		in := Input{
			TargetURL:           "https://live-unknown.example.com/page",
			FinalURL:            "https://live-unknown.example.com/page",
			HTTPStatus:          200,
			Title:               "Live Page",
			ContentType:         "text/html",
			BodyBytes:           12000,
			VisibleTextSample:   live320,
			IsLiveUnknownDomain: true,
			ScreenshotBytes:     blankWebP,
		}
		// Pure Tier 1 mode.
		pureRes := NewEngine(nil).Evaluate(context.Background(), in)
		if pureRes.Verdict != VerdictBlocked || pureRes.EvidenceQuality != EvidenceDegradedBlank {
			t.Fatalf("pure Tier 1 = (%q, %q, %q), want (blocked, degraded_blank)", pureRes.Verdict, pureRes.Reason, pureRes.EvidenceQuality)
		}
		// Tier 2 error fallback mode.
		failingJudge := &spyJudge{err: context.DeadlineExceeded}
		fbRes := NewEngine(failingJudge).Evaluate(context.Background(), in)
		if fbRes.Verdict != VerdictBlocked || fbRes.Source != SourceTier1Fallback || fbRes.EvidenceQuality != EvidenceDegradedBlank {
			t.Fatalf("Tier 2 fallback = (%q, %q, %q), want (blocked, tier1_fallback, degraded_blank)", fbRes.Verdict, fbRes.Source, fbRes.EvidenceQuality)
		}
	})

	t.Run("empty-body WebP with long text is downgraded to blocked even when Jev passes at confidence 1.0", func(t *testing.T) {
		spy := &spyJudge{
			decision: JudgeDecision{
				Verdict:              VerdictPass,
				Confidence:           floatPtr(1.0),
				HasConfidence:        true,
				IsBlockedOrChallenge: boolPtr(false),
				Model:                "jev-1.14.0",
			},
		}
		engine := NewEngine(spy)
		res := engine.Evaluate(context.Background(), Input{
			TargetURL:         "https://www.amazon.com/dp/B09V3KXJPB",
			FinalURL:          "https://www.amazon.com/dp/B09V3KXJPB",
			HTTPStatus:        200,
			Title:             "Amazon.com",
			ContentType:       "text/html",
			BodyBytes:         52000,
			VisibleTextSample: strings.Repeat("Header menu account orders cart navigation links accessibility footer. ", 12),
			ScreenshotBytes:   emptyBodyWebP,
		})
		if spy.calls.Load() != 1 {
			t.Fatalf("expected Tier 2 judge to be invoked once, got %d", spy.calls.Load())
		}
		if res.Verdict != VerdictBlocked || res.Reason != "evidence_empty_body_downgraded" || res.EvidenceQuality != EvidenceDegradedEmptyBody {
			t.Fatalf("got (%q, %q, %q), want (blocked, evidence_empty_body_downgraded, degraded_empty_body)", res.Verdict, res.Reason, res.EvidenceQuality)
		}
	})

	t.Run("blank WebP with long text is downgraded to blocked even when Jev passes at confidence 1.0", func(t *testing.T) {
		spy := &spyJudge{
			decision: JudgeDecision{
				Verdict:              VerdictPass,
				Confidence:           floatPtr(1.0),
				HasConfidence:        true,
				IsBlockedOrChallenge: boolPtr(false),
				Model:                "jev-1.14.0",
			},
		}
		engine := NewEngine(spy)
		res := engine.Evaluate(context.Background(), Input{
			TargetURL:         "https://shell.example.com/item",
			HTTPStatus:        200,
			Title:             "Store",
			ContentType:       "text/html",
			BodyBytes:         32000,
			VisibleTextSample: richText,
			ScreenshotBytes:   blankWebP,
		})
		if res.Verdict != VerdictBlocked || res.Reason != "evidence_blank_downgraded" || res.EvidenceQuality != EvidenceDegradedBlank {
			t.Fatalf("got (%q, %q, %q), want (blocked, evidence_blank_downgraded, degraded_blank)", res.Verdict, res.Reason, res.EvidenceQuality)
		}
	})

	t.Run("Jev pass with explicit confidence 0.0 on soft-wall probe is overridden to blocked", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"model": "jev-1.14.0",
				"answers": {
					"verdict": {"choice": "pass", "confidence": 0.0},
					"is_blocked_or_challenge": {"noul": false}
				}
			}`))
		}))
		defer srv.Close()

		judge, err := NewJevJudge(JevConfig{APIKey: "ts_key", Model: "jev-1.14.0", BaseURL: srv.URL})
		if err != nil {
			t.Fatalf("NewJevJudge: %v", err)
		}
		engine := NewEngine(judge)
		res := engine.Evaluate(context.Background(), Input{
			TargetURL:         "https://news.example.com/story",
			FinalURL:          "https://news.example.com/story",
			HTTPStatus:        200,
			Title:             "Security Check",
			ContentType:       "text/html",
			BodyBytes:         8000,
			VisibleTextSample: "We detected unusual activity from your network. Please enable cookies and refresh to continue reading. " + richText,
		})
		if res.Verdict != VerdictBlocked || res.Reason != "jev_low_confidence_override" || res.Source != SourceTier2Jev {
			t.Fatalf("got (%q, %q, %q), want (blocked, jev_low_confidence_override, tier2_jev)", res.Verdict, res.Reason, res.Source)
		}
		if res.Confidence == nil || *res.Confidence != 0.0 {
			t.Fatalf("Confidence = %v, want explicit 0.0", res.Confidence)
		}
	})

	t.Run("Engine passes tier1_reason and evidence_quality through to live JevJudge HTTP payload", func(t *testing.T) {
		var gotState jevState
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req jevRequest
			if err := decodeTestJSON(r, &req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			gotState = req.State
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"model": "jev-1.14.0",
				"answers": {
					"verdict": {"choice": "blocked", "confidence": 0.96},
					"is_blocked_or_challenge": {"noul": true}
				}
			}`))
		}))
		defer srv.Close()

		judge, err := NewJevJudge(JevConfig{APIKey: "ts_key", Model: "jev-1.14.0", BaseURL: srv.URL})
		if err != nil {
			t.Fatalf("NewJevJudge: %v", err)
		}
		engine := NewEngine(judge)
		res := engine.Evaluate(context.Background(), Input{
			TargetURL:         "https://www.amazon.com/dp/B09V3KXJPB",
			FinalURL:          "https://www.amazon.com/dp/B09V3KXJPB",
			HTTPStatus:        200,
			Title:             "Amazon.com",
			ContentType:       "text/html",
			BodyBytes:         50000,
			VisibleTextSample: richText,
			ScreenshotBytes:   emptyBodyWebP,
		})
		if res.Verdict != VerdictBlocked {
			t.Fatalf("Verdict = %q, want blocked", res.Verdict)
		}
		if gotState.Tier1Reason != "screenshot_empty_body_ambiguous" {
			t.Errorf("jevState.Tier1Reason = %q, want screenshot_empty_body_ambiguous", gotState.Tier1Reason)
		}
		if gotState.EvidenceQuality != string(EvidenceDegradedEmptyBody) {
			t.Errorf("jevState.EvidenceQuality = %q, want %q", gotState.EvidenceQuality, EvidenceDegradedEmptyBody)
		}
		if gotState.VisibleTextChars != len(strings.TrimSpace(richText)) {
			t.Errorf("jevState.VisibleTextChars = %d, want %d", gotState.VisibleTextChars, len(strings.TrimSpace(richText)))
		}
		if gotState.VisibleTextRatio == nil || *gotState.VisibleTextRatio <= 0 {
			t.Errorf("jevState.VisibleTextRatio = %v, want positive ratio", gotState.VisibleTextRatio)
		}
	})

	t.Run("large real HTTP-200 page with >=2000 visible chars passes Tier 1 without low_text_ratio escalation", func(t *testing.T) {
		spy := &spyJudge{
			decision: JudgeDecision{
				Verdict: VerdictBlocked,
				Model:   "jev-1.14.0",
			},
		}
		engine := NewEngine(spy)
		sample := strings.Repeat("Product listing details, reviews, specifications and price summary. ", 60) // ~4080 runes
		res := engine.Evaluate(context.Background(), Input{
			TargetURL:         "https://shop.example.com/item",
			FinalURL:          "https://shop.example.com/item",
			HTTPStatus:        200,
			Title:             "Oxford Shirt | Shop",
			ContentType:       "text/html; charset=utf-8",
			BodyBytes:         1_850_000,
			VisibleTextSample: sample,
			VisibleTextChars:  12_500,
		})
		if spy.calls.Load() != 0 {
			t.Fatalf("expected Tier 2 judge not to be invoked for rich 1.85MB page, got %d calls", spy.calls.Load())
		}
		if res.Verdict != VerdictPass || res.Reason != "ok_content_threshold" {
			t.Fatalf("got (%q, %q), want (pass, ok_content_threshold)", res.Verdict, res.Reason)
		}
	})

	t.Run("large HTTP-200 JS challenge shell with thin visible text still escalates as low_text_ratio_ambiguous", func(t *testing.T) {
		t1 := ClassifyTier1(Input{
			TargetURL:         "https://shop.example.com/item",
			HTTPStatus:        200,
			Title:             "Shop",
			ContentType:       "text/html",
			BodyBytes:         1_200_000,
			VisibleTextSample: strings.Repeat("Loading application shell please wait ", 6), // ~228 runes (< 2000)
			VisibleTextChars:  228,
		})
		if t1.Outcome != Tier1Ambiguous || t1.FallbackVerdict != VerdictBlocked || t1.Reason != "low_text_ratio_ambiguous" {
			t.Fatalf("got (%q, %q, %q), want (ambiguous, blocked, low_text_ratio_ambiguous)", t1.Outcome, t1.FallbackVerdict, t1.Reason)
		}
	})

	t.Run("strong rendered 1.2MB HTTP-200 page with blank Xvfb frame preserves pass and records degraded_blank", func(t *testing.T) {
		spy := &spyJudge{
			decision: JudgeDecision{
				Verdict: VerdictBlocked,
				Model:   "jev-1.14.0",
			},
		}
		engine := NewEngine(spy)
		res := engine.Evaluate(context.Background(), Input{
			TargetURL:             "https://www.imdb.com/chart/top/",
			FinalURL:              "https://www.imdb.com/chart/top/",
			HTTPStatus:            200,
			Title:                 "IMDb Top 250 movies",
			ContentType:           "text/html",
			BodyBytes:             1_250_000,
			VisibleTextSample:     strings.Repeat("The Shawshank Redemption 1994 9.3 The Godfather 1972 9.2 ", 50),
			VisibleTextChars:      4_500,
			VisibleTextIsRendered: true,
			ContenderKind:         "browser",
			ScreenshotBytes:       blankWebP,
		})
		if res.Verdict != VerdictPass || res.EvidenceQuality != EvidenceDegradedBlank {
			t.Fatalf("got (%q, %q, %q), want (pass, degraded_blank)", res.Verdict, res.Reason, res.EvidenceQuality)
		}
	})

	t.Run("unrendered raw HTML fallback on 1.2MB blank page cannot bypass low-ratio or blank-screenshot guards", func(t *testing.T) {
		engine := NewEngine(nil)
		res := engine.Evaluate(context.Background(), Input{
			TargetURL:             "https://hidden-shell.example.com/page",
			FinalURL:              "https://hidden-shell.example.com/page",
			HTTPStatus:            200,
			Title:                 "Hidden Shell",
			ContentType:           "text/html",
			BodyBytes:             1_200_000,
			VisibleTextSample:     strings.Repeat("Hidden non-rendered boilerplate text in raw HTML fallback. ", 40),
			VisibleTextChars:      2_249,
			VisibleTextIsRendered: false,
			ContenderKind:         "browser",
			ScreenshotBytes:       blankWebP,
		})
		if res.Verdict != VerdictBlocked || res.EvidenceQuality != EvidenceDegradedBlank {
			t.Fatalf("got (%q, %q, %q), want (blocked, degraded_blank)", res.Verdict, res.Reason, res.EvidenceQuality)
		}
	})

	t.Run("Jev receives up to 2000 runes of visible text and true VisibleTextChars", func(t *testing.T) {
		longSample := strings.Repeat("Cookie banner text. ", 30) + "REAL_PRODUCT_CATALOG_BODY " + strings.Repeat("Item description. ", 80)
		req := buildJevRequest("jev-1.14.0", Input{
			TargetURL:         "https://shop.example.com/catalog",
			HTTPStatus:        200,
			Title:             "Catalog",
			ContentType:       "text/html",
			BodyBytes:         200_000,
			VisibleTextSample: longSample,
			VisibleTextChars:  8_000,
		}, "")
		if !strings.Contains(req.State.VisibleTextSample, "REAL_PRODUCT_CATALOG_BODY") {
			t.Fatalf("Jev sample truncated before main body: len=%d", len(req.State.VisibleTextSample))
		}
		if req.State.VisibleTextChars != 8_000 {
			t.Fatalf("VisibleTextChars = %d, want 8000", req.State.VisibleTextChars)
		}
		if req.State.VisibleTextRatio == nil || *req.State.VisibleTextRatio != 0.04 {
			t.Fatalf("VisibleTextRatio = %v, want 0.04", req.State.VisibleTextRatio)
		}
	})
}

func decodeTestJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	return json.NewDecoder(r.Body).Decode(dst)
}
