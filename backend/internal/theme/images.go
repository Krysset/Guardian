package theme

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"image/jpeg"
	"image/png"
	"io"
	"math"
	"os"
	"strings"

	"guardian/internal/media"
)

const (
	// maxImageFile is the largest background, logo or favicon file read.
	maxImageFile = 50 << 20
	// maxSVGFile is the largest SVG read.
	maxSVGFile = 1 << 20
	// maxPixels bounds a decoded image, so a small file cannot claim a huge one.
	maxPixels = 40_000_000
	// minLogo is the shortest longest side of a PNG logo, and the side of a PNG favicon.
	minLogo = 512
)

// backgroundWidths are the widths the background is made in. Only those the image reaches are made, and an
// image narrower than the first is used as it is: nothing is ever enlarged.
var backgroundWidths = []int{640, 1280, 1920, 2560}

func readFile(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %w", path, errors.Unwrap(err))
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %w", path, err)
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s is larger than %d MB", path, limit>>20)
	}
	return b, nil
}

// decode reads a PNG or JPEG (as the formats allow) within the pixel limit.
func decode(path string, b []byte, formats ...string) (*image.RGBA, error) {
	cfg, format, err := image.DecodeConfig(bytes.NewReader(b))
	if err != nil || !contains(formats, format) {
		return nil, fmt.Errorf("%s is not a %s image", path, strings.Join(formats, " or "))
	}
	if cfg.Width*cfg.Height > maxPixels {
		return nil, fmt.Errorf("%s is %d×%d pixels: at most 40 megapixels", path, cfg.Width, cfg.Height)
	}
	var img image.Image
	if format == "png" {
		img, err = png.Decode(bytes.NewReader(b))
	} else {
		img, err = jpeg.Decode(bytes.NewReader(b))
	}
	if err != nil {
		return nil, fmt.Errorf("%s cannot be read: %w", path, err)
	}
	return media.ToRGBA(img), nil
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// addBackground makes the background in each width it reaches, as JPEG on the background colour (for any
// transparency), and media queries that pick the smallest one covering the window at its pixel density.
func (t *Theme) addBackground(path string, signIn, ui *rules) error {
	b, err := readFile(path, maxImageFile)
	if err != nil {
		return err
	}
	src, err := decode(path, b, "jpeg", "png")
	if err != nil {
		return err
	}
	w, h := src.Bounds().Dx(), src.Bounds().Dy()
	var widths []int
	for _, bw := range backgroundWidths {
		if bw <= w {
			widths = append(widths, bw)
		}
	}
	if len(widths) == 0 {
		widths = []int{w}
	}
	bg := defaultPageBg
	if c, ok := signIn.props["--page-bg"]; ok {
		bg = mustColor(c)
	}
	urls := make([]string, len(widths))
	for i, bw := range widths {
		bh := int(math.Max(1, math.Round(float64(h)*float64(bw)/float64(w))))
		scaled := src
		if bw != w {
			scaled = media.Scale(src, bw, bh)
		}
		flat := image.NewRGBA(scaled.Bounds())
		draw.Draw(flat, flat.Bounds(), image.NewUniform(bg.color()), image.Point{}, draw.Src)
		draw.Draw(flat, flat.Bounds(), scaled, image.Point{}, draw.Over)
		var out bytes.Buffer
		if err := jpeg.Encode(&out, flat, &jpeg.Options{Quality: 80}); err != nil {
			return err
		}
		urls[i] = t.add(fmt.Sprintf("theme-bg-%d.jpg", bw), File{Body: out.Bytes(), Type: "image/jpeg"})
	}
	aspect := float64(w) / float64(h)
	for _, r := range []*rules{signIn, ui} {
		r.set("--page-image", "url("+urls[0]+")")
		for i := 1; i < len(widths); i++ {
			r.medias = append(r.medias, mediaRule{query: coverQuery(widths[i-1], aspect), prop: "--page-image",
				value: "url(" + urls[i] + ")"})
		}
	}
	return nil
}

// coverQuery matches windows where an image prev pixels wide is too small to cover the window at its pixel
// density (1, 2 or 3 device pixels per CSS pixel): the window is wider than prev, or taller than prev's
// height at the image's aspect ratio (a cover background fills the height of a tall window).
func coverQuery(prev int, aspect float64) string {
	var parts []string
	for d := 1; d <= 3; d++ {
		res := ""
		if d > 1 {
			res = fmt.Sprintf("(min-resolution: %ddppx) and ", d)
		}
		parts = append(parts,
			fmt.Sprintf("%s(min-width: %dpx)", res, prev/d+1),
			fmt.Sprintf("%s(min-height: %dpx)", res, int(float64(prev)/aspect)/d+1))
	}
	return strings.Join(parts, ", ")
}

// defaultPageBg is the colour behind the built-in background (--page-bg in both stylesheets).
var defaultPageBg = mustColor("#2c4a3a")

// color is the colour as an opaque image colour.
func (c rgb) color() color.Color {
	return color.RGBA{uint8(round(c.r)), uint8(round(c.g)), uint8(round(c.b)), 0xff}
}

// isSVG reports whether b is an SVG document: XML whose first element is <svg>.
func isSVG(b []byte) bool {
	d := xml.NewDecoder(bytes.NewReader(b))
	d.Strict = false
	for {
		tok, err := d.Token()
		if err != nil {
			return false
		}
		if el, ok := tok.(xml.StartElement); ok {
			return el.Name.Local == "svg"
		}
	}
}

// readLogoFile reads an SVG or a PNG for the logo or favicon.
func readLogoFile(path string) (svg []byte, img *image.RGBA, err error) {
	b, err := readFile(path, maxImageFile)
	if err != nil {
		return nil, nil, err
	}
	if isSVG(b) {
		if len(b) > maxSVGFile {
			return nil, nil, fmt.Errorf("%s: an SVG may be at most 1 MB", path)
		}
		return b, nil, nil
	}
	img, err = decode(path, b, "png")
	if err != nil {
		return nil, nil, fmt.Errorf("%s is neither an SVG nor a PNG image", path)
	}
	return nil, img, nil
}

func encodePNG(img *image.RGBA) []byte {
	var out bytes.Buffer
	(&png.Encoder{CompressionLevel: png.BestCompression}).Encode(&out, img)
	return out.Bytes()
}

// addLogo uses an SVG, or a PNG with transparency at least 512 pixels on its longest side, for the logo cut
// out of the sign-in panel: only its shape counts, as with the built-in logo.
func (t *Theme) addLogo(path string, signIn *rules) error {
	svg, img, err := readLogoFile(path)
	if err != nil {
		return err
	}
	var url string
	if svg != nil {
		url = t.add("theme-logo.svg", File{Body: svg, Type: "image/svg+xml", SVG: true})
	} else {
		w, h := img.Bounds().Dx(), img.Bounds().Dy()
		if max(w, h) < minLogo {
			return fmt.Errorf("%s is %d×%d pixels: a PNG logo needs at least %d pixels on its longest side", path, w, h, minLogo)
		}
		if media.Opaque(img) {
			return fmt.Errorf("%s has no transparency: the logo is cut out of the sign-in panel by its shape, so a PNG needs a transparent background", path)
		}
		if max(w, h) > minLogo {
			nw, nh := minLogo, int(math.Max(1, math.Round(float64(h)*minLogo/float64(w))))
			if h > w {
				nw, nh = int(math.Max(1, math.Round(float64(w)*minLogo/float64(h)))), minLogo
			}
			img = media.Scale(img, nw, nh)
		}
		url = t.add("theme-logo.png", File{Body: encodePNG(img), Type: "image/png"})
	}
	signIn.set("--logo", "url("+url+")")
	return nil
}

// addFavicon uses an SVG as it is, or makes a square PNG of at least 512 pixels into the browser's icon
// (64 pixels) and the icon iOS shows (180 pixels).
func (t *Theme) addFavicon(path string) error {
	svg, img, err := readLogoFile(path)
	if err != nil {
		return err
	}
	if svg != nil {
		t.add("theme-favicon.svg", File{Body: svg, Type: "image/svg+xml", SVG: true})
		t.Favicon = "theme-favicon.svg"
		return nil
	}
	w, h := img.Bounds().Dx(), img.Bounds().Dy()
	if w != h || w < minLogo {
		return fmt.Errorf("%s is %d×%d pixels: a PNG favicon must be square, at least %d×%d", path, w, h, minLogo, minLogo)
	}
	t.add("theme-favicon.png", File{Body: encodePNG(media.Scale(img, 64, 64)), Type: "image/png"})
	t.add("theme-apple-icon.png", File{Body: encodePNG(media.Scale(img, 180, 180)), Type: "image/png"})
	t.Favicon, t.AppleIcon = "theme-favicon.png", "theme-apple-icon.png"
	return nil
}
