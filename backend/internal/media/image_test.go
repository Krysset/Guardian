package media

import (
	"bytes"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"testing"
)

func encodePNG(t *testing.T, img image.Image) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// Uploads are re-encoded: a large photo becomes a JPEG of at most 512 pixels a side, a logo with
// transparency stays a PNG with it, and what is not an image (an SVG, HTML, a huge claimed size) is refused.
//
// Covers: U7, A17
func TestUploadsAreReencoded(t *testing.T) {
	photo := image.NewRGBA(image.Rect(0, 0, 2000, 1000))
	for y := 0; y < 1000; y++ {
		for x := 0; x < 2000; x++ {
			photo.Set(x, y, color.RGBA{uint8(x), uint8(y), 90, 255})
		}
	}
	var jpg bytes.Buffer
	jpeg.Encode(&jpg, photo, nil)
	ct, body, err := Prepare(jpg.Bytes())
	if err != nil || ct != "image/jpeg" {
		t.Fatalf("a photo: %s, %v", ct, err)
	}
	if cfg, _ := jpeg.DecodeConfig(bytes.NewReader(body)); cfg.Width != 512 || cfg.Height != 256 {
		t.Errorf("scaled to %dx%d, want 512x256", cfg.Width, cfg.Height)
	}

	logo := image.NewNRGBA(image.Rect(0, 0, 64, 64))
	logo.Set(10, 10, color.NRGBA{255, 0, 0, 255})
	ct, body, err = Prepare(encodePNG(t, logo))
	if err != nil || ct != "image/png" {
		t.Fatalf("a transparent logo: %s, %v", ct, err)
	}
	out, _ := png.Decode(bytes.NewReader(body))
	if _, _, _, a := out.At(0, 0).RGBA(); a != 0 {
		t.Error("transparency was lost")
	}

	for name, upload := range map[string][]byte{
		"svg":   []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`),
		"html":  []byte(`<html><body>hi</body></html>`),
		"empty": nil,
	} {
		if _, _, err := Prepare(upload); err != ErrUnsupported {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A PNG header claiming 100000 x 100000 pixels is refused before decoding.
	bomb := encodePNG(t, image.NewGray(image.Rect(0, 0, 1, 1)))
	bomb[16], bomb[17], bomb[18], bomb[19] = 0, 1, 0x86, 0xa0
	bomb[20], bomb[21], bomb[22], bomb[23] = 0, 1, 0x86, 0xa0
	if _, _, err := Prepare(bomb); err != ErrTooLarge && err != ErrUnsupported {
		t.Errorf("a decompression bomb: %v", err)
	}
	if _, _, err := Prepare(make([]byte, MaxUpload+1)); err != ErrTooLarge {
		t.Errorf("an oversized file: %v", err)
	}
}
