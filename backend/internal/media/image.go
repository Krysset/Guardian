// Package media prepares uploaded images (profile pictures, app logos) for Guardian to serve: it decodes
// them, refuses what is not a reasonable image, scales them down and encodes them again. Nothing of the
// upload is kept but its pixels: no metadata (camera, place, time), no other chunks, and no format a browser
// could take for something else (SVG, HTML).
package media

import (
	"bytes"
	"errors"
	"image"
	"image/color"
	"image/draw"
	"image/gif"
	"image/jpeg"
	"image/png"
	"io"
)

const (
	// MaxUpload is the largest file accepted.
	MaxUpload = 5 << 20
	// MaxSide is the largest width or height stored; larger images are scaled down to it.
	MaxSide = 512
	// maxPixels bounds the decoded size, so a small file cannot claim a huge image (a decompression bomb).
	maxPixels = 40_000_000
)

var (
	// ErrUnsupported: the file is not a PNG, JPEG or GIF image.
	ErrUnsupported = errors.New("the file must be a PNG, JPEG or GIF image")
	// ErrTooLarge: the file or its pixel size is beyond the limits.
	ErrTooLarge = errors.New("the image is too large: up to 5 MB and 40 megapixels")
)

// Prepare decodes an uploaded image and returns it ready to store: at most MaxSide pixels a side, as PNG
// when it has transparency (logos) and as JPEG otherwise.
func Prepare(upload []byte) (contentType string, body []byte, err error) {
	if len(upload) > MaxUpload {
		return "", nil, ErrTooLarge
	}
	cfg, format, err := image.DecodeConfig(bytes.NewReader(upload))
	if err != nil || (format != "png" && format != "jpeg" && format != "gif") {
		return "", nil, ErrUnsupported
	}
	if cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width*cfg.Height > maxPixels {
		return "", nil, ErrTooLarge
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
	img := scaleDown(src, MaxSide)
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

// scaleDown returns src as RGBA, scaled so neither side exceeds max (box filter: each output pixel is the
// average of the source pixels it covers, in premultiplied alpha).
func scaleDown(src image.Image, max int) *image.RGBA {
	b := src.Bounds()
	w, h := b.Dx(), b.Dy()
	if w <= max && h <= max {
		out := image.NewRGBA(image.Rect(0, 0, w, h))
		draw.Draw(out, out.Bounds(), src, b.Min, draw.Src)
		return out
	}
	nw, nh := max, h*max/w
	if h > w {
		nw, nh = w*max/h, max
	}
	nw, nh = maxInt(nw, 1), maxInt(nh, 1)
	out := image.NewRGBA(image.Rect(0, 0, nw, nh))
	for y := 0; y < nh; y++ {
		y0, y1 := b.Min.Y+y*h/nh, b.Min.Y+maxInt((y+1)*h/nh, y*h/nh+1)
		for x := 0; x < nw; x++ {
			x0, x1 := b.Min.X+x*w/nw, b.Min.X+maxInt((x+1)*w/nw, x*w/nw+1)
			var r, g, bl, a, n uint64
			for sy := y0; sy < y1; sy++ {
				for sx := x0; sx < x1; sx++ {
					cr, cg, cb, ca := src.At(sx, sy).RGBA()
					r, g, bl, a, n = r+uint64(cr), g+uint64(cg), bl+uint64(cb), a+uint64(ca), n+1
				}
			}
			out.SetRGBA64(x, y, color.RGBA64{R: uint16(r / n), G: uint16(g / n), B: uint16(bl / n), A: uint16(a / n)})
		}
	}
	return out
}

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
