// Package media prepares uploaded images (profile pictures, app logos) for Guardian to serve: it decodes
// them, refuses what is not a reasonable image, scales them down and encodes them again. Nothing of the
// upload is kept but its pixels: no metadata (camera, place, time), no other chunks, and no format a browser
// could take for something else (SVG, HTML).
package media

import (
	"bytes"
	"errors"
	"image"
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
