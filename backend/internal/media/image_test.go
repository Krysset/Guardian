package media

import (
	"bytes"
	"context"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"testing"
	"time"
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
	ct, body, err := Prepare(context.Background(), jpg.Bytes())
	if err != nil || ct != "image/jpeg" {
		t.Fatalf("a photo: %s, %v", ct, err)
	}
	if cfg, _ := jpeg.DecodeConfig(bytes.NewReader(body)); cfg.Width != 512 || cfg.Height != 256 {
		t.Errorf("scaled to %dx%d, want 512x256", cfg.Width, cfg.Height)
	}

	logo := image.NewNRGBA(image.Rect(0, 0, 64, 64))
	logo.Set(10, 10, color.NRGBA{255, 0, 0, 255})
	ct, body, err = Prepare(context.Background(), encodePNG(t, logo))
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
		if _, _, err := Prepare(context.Background(), upload); err != ErrUnsupported {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A PNG header claiming 100000 x 100000 pixels is refused before decoding.
	bomb := encodePNG(t, image.NewGray(image.Rect(0, 0, 1, 1)))
	bomb[16], bomb[17], bomb[18], bomb[19] = 0, 1, 0x86, 0xa0
	bomb[20], bomb[21], bomb[22], bomb[23] = 0, 1, 0x86, 0xa0
	if _, _, err := Prepare(context.Background(), bomb); err != ErrTooLarge && err != ErrUnsupported {
		t.Errorf("a decompression bomb: %v", err)
	}
	if _, _, err := Prepare(context.Background(), make([]byte, MaxUpload+1)); err != ErrTooLarge {
		t.Errorf("an oversized file: %v", err)
	}
}

// A small file that opens into a huge image is refused before it is decoded: what counts is the memory its
// pixels take, so a 16-bit PNG is held to fewer pixels than an 8-bit one, and an ordinary phone photo
// passes. One image is prepared at a time; an upload that waits too long for its turn is told to try again.
//
// Covers: U7, A17
func TestImagesAreLimitedByTheMemoryTheyTake(t *testing.T) {
	deep := encodePNG(t, image.NewNRGBA64(image.Rect(0, 0, 6300, 6300))) // 40 MP, 16-bit: a few hundred KB
	if len(deep) > MaxUpload {
		t.Fatalf("the test file is %d bytes", len(deep))
	}
	if _, _, err := Prepare(context.Background(), deep); err != ErrTooLarge {
		t.Errorf("a 40-megapixel 16-bit PNG: %v, want ErrTooLarge", err)
	}
	for name, c := range map[string]struct {
		cfg  image.Config
		fits bool
	}{
		"12 MP phone photo":   {image.Config{ColorModel: color.YCbCrModel, Width: 4000, Height: 3000}, true},
		"16 MP 8-bit PNG":     {image.Config{ColorModel: color.NRGBAModel, Width: 4000, Height: 4000}, true},
		"16 MP 16-bit PNG":    {image.Config{ColorModel: color.NRGBA64Model, Width: 4000, Height: 4000}, false},
		"24 MP camera photo":  {image.Config{ColorModel: color.YCbCrModel, Width: 6000, Height: 4000}, false},
		"64 MP grey scan":     {image.Config{ColorModel: color.GrayModel, Width: 8000, Height: 8000}, false},
		"10 MP palette image": {image.Config{ColorModel: color.Palette{color.Black, color.White}, Width: 3000, Height: 3000}, true},
	} {
		if fits := decodedSize(c.cfg) <= maxDecoded; fits != c.fits {
			t.Errorf("%s: fits %v, want %v (%d MB)", name, fits, c.fits, decodedSize(c.cfg)>>20)
		}
	}

	// While another image is being prepared, an upload waits for its turn, and gives up after openWait.
	defer func(w time.Duration) { openWait = w }(openWait)
	openWait = 50 * time.Millisecond
	opening <- struct{}{}
	small := encodePNG(t, image.NewNRGBA(image.Rect(0, 0, 8, 8)))
	if _, _, err := Prepare(context.Background(), small); err != ErrBusy {
		t.Errorf("while another is prepared: %v, want ErrBusy", err)
	}
	<-opening
	if _, _, err := Prepare(context.Background(), small); err != nil {
		t.Errorf("after it: %v", err)
	}
}
