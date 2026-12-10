package theme

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

// rgb is a colour in sRGB, each channel 0-255.
type rgb struct{ r, g, b float64 }

var (
	white = rgb{255, 255, 255}
	black = rgb{0, 0, 0}
)

// parseColor reads #rgb or #rrggbb.
func parseColor(s string) (rgb, error) {
	h := strings.TrimPrefix(strings.TrimSpace(s), "#")
	if !strings.HasPrefix(strings.TrimSpace(s), "#") || (len(h) != 3 && len(h) != 6) {
		return rgb{}, fmt.Errorf("%q is not a colour: use #rgb or #rrggbb", s)
	}
	if len(h) == 3 {
		h = string([]byte{h[0], h[0], h[1], h[1], h[2], h[2]})
	}
	v, err := strconv.ParseUint(h, 16, 32)
	if err != nil {
		return rgb{}, fmt.Errorf("%q is not a colour: use #rgb or #rrggbb", s)
	}
	return rgb{float64(v >> 16 & 0xff), float64(v >> 8 & 0xff), float64(v & 0xff)}, nil
}

func mustColor(s string) rgb {
	c, err := parseColor(s)
	if err != nil {
		panic(err)
	}
	return c
}

// mix returns c moved t of the way (0-1) towards o.
func (c rgb) mix(o rgb, t float64) rgb {
	return rgb{c.r + (o.r-c.r)*t, c.g + (o.g-c.g)*t, c.b + (o.b-c.b)*t}
}

func (c rgb) lighten(t float64) rgb { return c.mix(white, t) }
func (c rgb) darken(t float64) rgb  { return c.mix(black, t) }

func round(v float64) int { return int(math.Round(math.Max(0, math.Min(255, v)))) }

// hex is the colour as #rrggbb.
func (c rgb) hex() string { return fmt.Sprintf("#%02x%02x%02x", round(c.r), round(c.g), round(c.b)) }

// alpha is the colour with an opacity, as rgba().
func (c rgb) alpha(a float64) string {
	return fmt.Sprintf("rgba(%d, %d, %d, %s)", round(c.r), round(c.g), round(c.b), strconv.FormatFloat(a, 'f', -1, 64))
}

// luminance is the relative luminance of WCAG 2.
func (c rgb) luminance() float64 {
	ch := func(v float64) float64 {
		v = float64(round(v)) / 255
		if v <= 0.03928 {
			return v / 12.92
		}
		return math.Pow((v+0.055)/1.055, 2.4)
	}
	return 0.2126*ch(c.r) + 0.7152*ch(c.g) + 0.0722*ch(c.b)
}

// contrast is the WCAG 2 contrast ratio of two colours (1 to 21).
func contrast(a, b rgb) float64 {
	la, lb := a.luminance(), b.luminance()
	if la < lb {
		la, lb = lb, la
	}
	return (la + 0.05) / (lb + 0.05)
}

// readableOn darkens (on a light background) or lightens (on a dark one) c in small steps until it has at
// least the given contrast with bg, keeping its hue as long as it can.
func readableOn(c, bg rgb, ratio float64) rgb {
	towards := black
	if bg.luminance() < 0.18 {
		towards = white
	}
	for t := 0.0; t <= 1; t += 0.02 {
		if m := c.mix(towards, t); contrast(m, bg) >= ratio {
			return m
		}
	}
	return towards
}
