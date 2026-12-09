package verdict

import (
	"bytes"
	"image"
	"io"
	"math"
	"strings"

	"golang.org/x/image/webp"
)

// EvidenceQuality classifies the visual and text evidence integrity of an attempt.
type EvidenceQuality string

const (
	EvidenceUnknown           EvidenceQuality = "unknown"
	EvidenceVerified          EvidenceQuality = "verified"
	EvidenceDegradedBlank     EvidenceQuality = "degraded_blank"
	EvidenceDegradedEmptyBody EvidenceQuality = "degraded_empty_body"
	EvidenceDegradedSparse    EvidenceQuality = "degraded_sparse"
	EvidenceTextMissing       EvidenceQuality = "text_missing"
	EvidenceNoScreenshot      EvidenceQuality = "no_screenshot"
	EvidenceDecodeError       EvidenceQuality = "decode_error"
)

// Valid reports whether q is one of the persisted evidence_quality values.
func (q EvidenceQuality) Valid() bool {
	switch q {
	case EvidenceUnknown,
		EvidenceVerified,
		EvidenceDegradedBlank,
		EvidenceDegradedEmptyBody,
		EvidenceDegradedSparse,
		EvidenceTextMissing,
		EvidenceNoScreenshot,
		EvidenceDecodeError:
		return true
	default:
		return false
	}
}

// IsBlankOrEmptyBody reports whether q indicates a blank canvas or empty-body shell.
func (q EvidenceQuality) IsBlankOrEmptyBody() bool {
	return q == EvidenceDegradedBlank || q == EvidenceDegradedEmptyBody
}

// IsMismatch reports whether q represents degraded or inconsistent evidence when paired with a pass verdict.
func (q EvidenceQuality) IsMismatch() bool {
	switch q {
	case EvidenceDegradedBlank,
		EvidenceDegradedEmptyBody,
		EvidenceDegradedSparse,
		EvidenceTextMissing,
		EvidenceDecodeError:
		return true
	default:
		return false
	}
}

const (
	blankMaxStdDev           = 5.0
	blankMinDominantFrac     = 0.985
	blankSoftMaxStdDev       = 8.0
	blankSoftMinDominantFrac = 0.992
	blankSoftMaxEdgeDensity  = 0.002
	emptyBodyMinDominantFrac = 0.95
	emptyBodyMaxEdgeDensity  = 0.015
	emptyBodyMaxStdDev       = 8.0
	sparseMinDominantFrac    = 0.92
	sparseMaxEdgeDensity     = 0.022
	sparseMaxEdgeToInk       = 0.35
	edgeGradientThreshold    = 18
	lumaBucketCount          = 32 // 256 luminance levels grouped into width-8 buckets (luma >> 3)
	maxAnalyzeDimension      = 2560
	maxAnalyzePixels         = 4_000_000
)

// ScreenshotStats holds deterministic luminance and body-region edge statistics
// computed from a decoded WebP screenshot.
type ScreenshotStats struct {
	Quality             EvidenceQuality
	Width               int
	Height              int
	LuminanceMean       float64
	LuminanceStdDev     float64
	DominantBucketFrac  float64
	FullEdgeDensity     float64
	BodyLuminanceStdDev float64
	BodyDominantFrac    float64
	BodyEdgeDensity     float64
}

func validAnalyzeDimensions(w, h int) bool {
	return w > 0 && h > 0 &&
		w <= maxAnalyzeDimension && h <= maxAnalyzeDimension &&
		int64(w)*int64(h) <= maxAnalyzePixels
}

// AnalyzeScreenshot validates WebP header dimensions before decoding and classifies
// visual integrity using full-frame luminance spread/dominance/edges and body-region
// (y = 20%..90%) variance, dominance, and gradient edge density.
func AnalyzeScreenshot(webpBytes []byte) ScreenshotStats {
	return analyzeScreenshotWithDecoder(webpBytes, webp.Decode)
}

func analyzeScreenshotWithDecoder(webpBytes []byte, decodeFn func(io.Reader) (image.Image, error)) ScreenshotStats {
	if len(webpBytes) == 0 {
		return ScreenshotStats{Quality: EvidenceNoScreenshot}
	}

	cfg, err := webp.DecodeConfig(bytes.NewReader(webpBytes))
	if err != nil || !validAnalyzeDimensions(cfg.Width, cfg.Height) {
		return ScreenshotStats{Quality: EvidenceDecodeError}
	}

	img, err := decodeFn(bytes.NewReader(webpBytes))
	if err != nil {
		return ScreenshotStats{Quality: EvidenceDecodeError}
	}
	return analyzeImage(img)
}

func analyzeImage(img image.Image) ScreenshotStats {
	if img == nil {
		return ScreenshotStats{Quality: EvidenceDecodeError}
	}
	luma, w, h := extractLuma(img)
	if w <= 0 || h <= 0 || len(luma) != w*h {
		return ScreenshotStats{Quality: EvidenceDecodeError}
	}

	totalPixels := len(luma)
	var (
		sum       uint64
		sumSq     uint64
		buckets   [lumaBucketCount]int
		fullEdges int
	)
	for y := 0; y < h; y++ {
		rowStart := y * w
		hasBelow := y+1 < h
		for x := 0; x < w; x++ {
			idx := rowStart + x
			v := luma[idx]
			u := uint64(v)
			sum += u
			sumSq += u * u
			buckets[v>>3]++

			p := int(v)
			isEdge := false
			if x+1 < w {
				dx := p - int(luma[idx+1])
				if dx < 0 {
					dx = -dx
				}
				if dx > edgeGradientThreshold {
					isEdge = true
				}
			}
			if !isEdge && hasBelow {
				dy := p - int(luma[idx+w])
				if dy < 0 {
					dy = -dy
				}
				if dy > edgeGradientThreshold {
					isEdge = true
				}
			}
			if isEdge {
				fullEdges++
			}
		}
	}

	maxBucket := 0
	for _, count := range buckets {
		if count > maxBucket {
			maxBucket = count
		}
	}

	mean := float64(sum) / float64(totalPixels)
	variance := float64(sumSq)/float64(totalPixels) - mean*mean
	if variance < 0 {
		variance = 0
	}
	stdDev := math.Sqrt(variance)
	domFrac := float64(maxBucket) / float64(totalPixels)
	fullEdgeDensity := float64(fullEdges) / float64(totalPixels)

	yStart := (h * 20) / 100
	yEnd := (h * 90) / 100
	if yEnd <= yStart {
		yStart = 0
		yEnd = h
	}

	var (
		bodySum     uint64
		bodySumSq   uint64
		bodyBuckets [lumaBucketCount]int
		bodyPixels  int
		bodyEdges   int
	)
	for y := yStart; y < yEnd; y++ {
		rowStart := y * w
		hasBelow := y+1 < yEnd
		for x := 0; x < w; x++ {
			idx := rowStart + x
			v := luma[idx]
			u := uint64(v)
			bodySum += u
			bodySumSq += u * u
			p := int(v)
			bodyBuckets[p>>3]++
			bodyPixels++

			isEdge := false
			if x+1 < w {
				dx := p - int(luma[idx+1])
				if dx < 0 {
					dx = -dx
				}
				if dx > edgeGradientThreshold {
					isEdge = true
				}
			}
			if !isEdge && hasBelow {
				dy := p - int(luma[idx+w])
				if dy < 0 {
					dy = -dy
				}
				if dy > edgeGradientThreshold {
					isEdge = true
				}
			}
			if isEdge {
				bodyEdges++
			}
		}
	}

	maxBodyBucket := 0
	for _, count := range bodyBuckets {
		if count > maxBodyBucket {
			maxBodyBucket = count
		}
	}

	bodyMean := float64(bodySum) / float64(bodyPixels)
	bodyVariance := float64(bodySumSq)/float64(bodyPixels) - bodyMean*bodyMean
	if bodyVariance < 0 {
		bodyVariance = 0
	}
	bodyStdDev := math.Sqrt(bodyVariance)
	bodyDomFrac := float64(maxBodyBucket) / float64(bodyPixels)
	bodyEdgeDensity := float64(bodyEdges) / float64(bodyPixels)
	bodyNonDomPixels := bodyPixels - maxBodyBucket
	bodyEdgeToInk := 0.0
	if bodyNonDomPixels > 0 {
		bodyEdgeToInk = float64(bodyEdges) / float64(bodyNonDomPixels)
	}

	stats := ScreenshotStats{
		Width:               w,
		Height:              h,
		LuminanceMean:       mean,
		LuminanceStdDev:     stdDev,
		DominantBucketFrac:  domFrac,
		FullEdgeDensity:     fullEdgeDensity,
		BodyLuminanceStdDev: bodyStdDev,
		BodyDominantFrac:    bodyDomFrac,
		BodyEdgeDensity:     bodyEdgeDensity,
	}

	fullNonDomPixels := totalPixels - maxBucket
	fullEdgeToInk := 0.0
	if fullNonDomPixels > 0 {
		fullEdgeToInk = float64(fullEdges) / float64(fullNonDomPixels)
	}
	// Minimalist text-only pages rendered near the top of a plain canvas have crisp thin
	// ink strokes (high edge-to-ink ratio, >= 98% background, stdDev >= 5) rather than a
	// solid dark/colored navigation banner over an empty unhydrated body shell.
	isMinimalistTopText := domFrac >= 0.98 &&
		stdDev >= blankMaxStdDev &&
		fullEdgeToInk >= sparseMaxEdgeToInk

	isBlank := (stdDev < blankMaxStdDev && domFrac >= blankMinDominantFrac) ||
		(stdDev < blankSoftMaxStdDev && domFrac >= blankSoftMinDominantFrac && fullEdgeDensity < blankSoftMaxEdgeDensity)
	isEmptyBody := !isMinimalistTopText &&
		bodyDomFrac >= emptyBodyMinDominantFrac &&
		bodyEdgeDensity < emptyBodyMaxEdgeDensity &&
		bodyStdDev < emptyBodyMaxStdDev
	isSparse := !isMinimalistTopText &&
		bodyDomFrac >= sparseMinDominantFrac &&
		bodyEdgeDensity < sparseMaxEdgeDensity &&
		bodyEdgeToInk < sparseMaxEdgeToInk

	switch {
	case isBlank:
		stats.Quality = EvidenceDegradedBlank
	case isEmptyBody:
		stats.Quality = EvidenceDegradedEmptyBody
	case isSparse:
		stats.Quality = EvidenceDegradedSparse
	default:
		stats.Quality = EvidenceVerified
	}

	return stats
}

func extractLuma(img image.Image) ([]uint8, int, int) {
	bounds := img.Bounds()
	w := bounds.Dx()
	h := bounds.Dy()
	if !validAnalyzeDimensions(w, h) {
		return nil, 0, 0
	}

	luma := make([]uint8, w*h)

	switch src := img.(type) {
	case *image.YCbCr:
		for y := 0; y < h; y++ {
			off := src.YOffset(bounds.Min.X, bounds.Min.Y+y)
			copy(luma[y*w:(y+1)*w], src.Y[off:off+w])
		}
		return luma, w, h

	case *image.NYCbCrA:
		for y := 0; y < h; y++ {
			off := src.YOffset(bounds.Min.X, bounds.Min.Y+y)
			copy(luma[y*w:(y+1)*w], src.Y[off:off+w])
		}
		return luma, w, h

	case *image.Gray:
		for y := 0; y < h; y++ {
			off := src.PixOffset(bounds.Min.X, bounds.Min.Y+y)
			copy(luma[y*w:(y+1)*w], src.Pix[off:off+w])
		}
		return luma, w, h

	case *image.NRGBA:
		for y := 0; y < h; y++ {
			pixOff := src.PixOffset(bounds.Min.X, bounds.Min.Y+y)
			dstRow := y * w
			for x := 0; x < w; x++ {
				p := pixOff + x*4
				r := uint32(src.Pix[p])
				g := uint32(src.Pix[p+1])
				b := uint32(src.Pix[p+2])
				luma[dstRow+x] = uint8((299*r + 587*g + 114*b + 500) / 1000)
			}
		}
		return luma, w, h

	case *image.RGBA:
		for y := 0; y < h; y++ {
			pixOff := src.PixOffset(bounds.Min.X, bounds.Min.Y+y)
			dstRow := y * w
			for x := 0; x < w; x++ {
				p := pixOff + x*4
				r := uint32(src.Pix[p])
				g := uint32(src.Pix[p+1])
				b := uint32(src.Pix[p+2])
				luma[dstRow+x] = uint8((299*r + 587*g + 114*b + 500) / 1000)
			}
		}
		return luma, w, h

	default:
		for y := 0; y < h; y++ {
			dstRow := y * w
			sy := bounds.Min.Y + y
			for x := 0; x < w; x++ {
				r, g, b, _ := img.At(bounds.Min.X+x, sy).RGBA()
				r8 := r >> 8
				g8 := g >> 8
				b8 := b >> 8
				luma[dstRow+x] = uint8((299*r8 + 587*g8 + 114*b8 + 500) / 1000)
			}
		}
		return luma, w, h
	}
}

// resolveEvidenceQualities returns (visualQuality, evidenceQuality).
// When the screenshot is visually populated (`verified`) yet uncapped visible text is empty,
// evidenceQuality is promoted to `text_missing` while visualQuality preserves `verified`.
func resolveEvidenceQualities(input Input, uncappedRunes int) (EvidenceQuality, EvidenceQuality) {
	var visual EvidenceQuality
	if pre := EvidenceQuality(strings.TrimSpace(string(input.EvidenceQuality))); pre != "" && pre.Valid() && pre != EvidenceUnknown {
		visual = pre
	} else if len(input.ScreenshotBytes) > 0 {
		visual = AnalyzeScreenshot(input.ScreenshotBytes).Quality
	} else {
		visual = EvidenceNoScreenshot
	}

	evidence := visual
	if evidence == EvidenceVerified && uncappedRunes == 0 {
		evidence = EvidenceTextMissing
	}
	return visual, evidence
}
