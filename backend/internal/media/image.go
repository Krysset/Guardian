// Package media prepares uploaded images (profile pictures, app logos) for Guardian to serve: it decodes
// them, refuses what is not a reasonable image, scales them down and encodes them again. Nothing of the
// upload is kept but its pixels: no metadata (camera, place, time), no other chunks, and no format a browser
// could take for something else (SVG, HTML).
package media

import (
	"bytes"
	"context"
	"errors"
	"image"
	"image/color"
	"image/draw"
	"image/gif"
	"image/jpeg"
	"image/png"
	"io"
	"time"
)

const (
	// MaxUpload is the largest file accepted.
	MaxUpload = 5 << 20
	// maxSide is the largest width or height stored; larger images are scaled down to it. The management UI
	// scales to the same size before it uploads (shrinkTo in ImageUpload.svelte): keep the two equal.
	maxSide = 512
	// maxDecoded bounds the memory one image takes while it is prepared: the decoded pixels in their own
	// format plus the RGBA copy they are scaled from. It is counted from the file's header before anything
	// is decoded, so a small file cannot open into a huge image (a decompression bomb): 128 MiB is a colour
	// photo of about 19 megapixels, an 8-bit PNG of about 16, a 16-bit PNG of about 11. A pixel count alone
	// would not do: a 16-bit PNG takes twice the memory of an 8-bit one of the same size.
	maxDecoded = 128 << 20
)

// openWait is how long an upload waits for the one before it to be prepared (see opening).
var openWait = 5 * time.Second

// opening lets one image be prepared at a time, so uploads at once never add up beyond maxDecoded: with the
// password checks (4 at 64 MiB) that keeps Guardian within its memory (charts/guardian/values.yaml).
var opening = make(chan struct{}, 1)

var (
	// ErrUnsupported: the file is not a PNG, JPEG or GIF image.
	ErrUnsupported = errors.New("the file must be a PNG, JPEG or GIF image")
	// ErrTooLarge: the file, or the memory its pixels need, is beyond the limits.
	ErrTooLarge = errors.New("the image is too large: up to 5 MB and about 16 megapixels")
	// ErrBusy: other images were being prepared for longer than openWait.
	ErrBusy = errors.New("other images are being prepared; try again in a moment")
)

// decodedSize is the memory an image of cfg takes while it is prepared: its pixels as Go decodes them, and
// the RGBA copy (4 bytes a pixel). A format it does not know counts as the largest, 8 bytes a pixel.
func decodedSize(cfg image.Config) int64 {
	perPixel := int64(8)
	switch cfg.ColorModel {
	case color.GrayModel, color.AlphaModel:
		perPixel = 1
	case color.Gray16Model, color.Alpha16Model:
		perPixel = 2
	case color.YCbCrModel: // 4:4:4 at most
		perPixel = 3
	case color.RGBAModel, color.NRGBAModel, color.CMYKModel:
		perPixel = 4
	}
	if _, ok := cfg.ColorModel.(color.Palette); ok {
		perPixel = 1
	}
	return int64(cfg.Width) * int64(cfg.Height) * (perPixel + 4)
}

// Prepare decodes an uploaded image and returns it ready to store: at most maxSide pixels a side, as PNG
// when it has transparency (logos) and as JPEG otherwise. One image is prepared at a time; it waits up to
// openWait for its turn (ErrBusy), or until ctx ends.
func Prepare(ctx context.Context, upload []byte) (contentType string, body []byte, err error) {
	if len(upload) > MaxUpload {
		return "", nil, ErrTooLarge
	}
	cfg, format, err := image.DecodeConfig(bytes.NewReader(upload))
	if err != nil || (format != "png" && format != "jpeg" && format != "gif") {
		return "", nil, ErrUnsupported
	}
	if cfg.Width <= 0 || cfg.Height <= 0 || decodedSize(cfg) > maxDecoded {
		return "", nil, ErrTooLarge
	}
	wait := time.NewTimer(openWait)
	defer wait.Stop()
	select {
	case opening <- struct{}{}:
		defer func() { <-opening }()
	case <-wait.C:
		return "", nil, ErrBusy
	case <-ctx.Done():
		return "", nil, ctx.Err()
	}
	var src image.Image
	switch format {
	case "png":
		src, err = png.Decode(bytes.NewReader(upload))
	case "jpeg":
		src, err = jpeg.Decode(bytes.NewReader(upload))
	case "gif":
		src, err = gif.Decode(bytes.NewReader(upload)) // the first frame
	}
	if err != nil {
		return "", nil, ErrUnsupported
	}
	img := scaleDown(src, maxSide)
	var out bytes.Buffer
	if opaque(img) {
		err = jpeg.Encode(&out, img, &jpeg.Options{Quality: 85})
		contentType = "image/jpeg"
	} else {
		err = (&png.Encoder{CompressionLevel: png.BestCompression}).Encode(&out, img)
		contentType = "image/png"
	}
	return contentType, out.Bytes(), err
}

// ReadUpload reads at most MaxUpload bytes of r, and ErrTooLarge if there is more.
func ReadUpload(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, MaxUpload+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxUpload {
		return nil, ErrTooLarge
	}
	return b, nil
}

// scaleDown returns src as RGBA, scaled so neither side exceeds max.
func scaleDown(src image.Image, max int) *image.RGBA {
	b := src.Bounds()
	w, h := b.Dx(), b.Dy()
	if w <= max && h <= max {
		return ToRGBA(src)
	}
	nw, nh := max, h*max/w
	if h > w {
		nw, nh = w*max/h, max
	}
	return Scale(ToRGBA(src), maxInt(nw, 1), maxInt(nh, 1))
}

// ToRGBA returns src as an RGBA image whose bounds start at 0,0.
func ToRGBA(src image.Image) *image.RGBA {
	b := src.Bounds()
	out := image.NewRGBA(image.Rect(0, 0, b.Dx(), b.Dy()))
	draw.Draw(out, out.Bounds(), src, b.Min, draw.Src)
	return out
}

// Scale returns src scaled to nw by nh pixels, for shrinking (box filter: each output pixel is the average
// of the source pixels it covers, in premultiplied alpha, as RGBA stores them).
func Scale(src *image.RGBA, nw, nh int) *image.RGBA {
	w, h := src.Bounds().Dx(), src.Bounds().Dy()
	out := image.NewRGBA(image.Rect(0, 0, nw, nh))
	for y := 0; y < nh; y++ {
		y0, y1 := y*h/nh, maxInt((y+1)*h/nh, y*h/nh+1)
		for x := 0; x < nw; x++ {
			x0, x1 := x*w/nw, maxInt((x+1)*w/nw, x*w/nw+1)
			var r, g, bl, a, n uint64
			for sy := y0; sy < y1; sy++ {
				row := src.Pix[sy*src.Stride:]
				for sx := x0; sx < x1; sx++ {
					p := row[sx*4 : sx*4+4]
					r, g, bl, a, n = r+uint64(p[0]), g+uint64(p[1]), bl+uint64(p[2]), a+uint64(p[3]), n+1
				}
			}
			o := out.Pix[y*out.Stride+x*4:]
			o[0], o[1], o[2], o[3] = uint8(r/n), uint8(g/n), uint8(bl/n), uint8(a/n)
		}
	}
	return out
}

// Opaque reports whether every pixel of img is fully opaque.
func Opaque(img *image.RGBA) bool { return opaque(img) }

func opaque(img *image.RGBA) bool {
	for i := 3; i < len(img.Pix); i += 4 {
		if img.Pix[i] != 0xff {
			return false
		}
	}
	return true
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
