package httpx

import (
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"guardian/internal/settings"
)

// ClientIP returns the caller's address. Behind an ingress/load balancer the TCP peer is the proxy, so
// with TRUSTED_PROXY_HOPS=n the address is taken n entries from the RIGHT of X-Forwarded-For (the entries
// appended by your own proxies; anything further left is client-supplied and spoofable).
func ClientIP(r *http.Request) string {
	if hops := settings.Get().TrustedProxyHops; hops > 0 && fromTrustedProxy(r) {
		parts := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
		if n := len(parts); n >= hops {
			if ip := net.ParseIP(strings.TrimSpace(parts[n-hops])); ip != nil {
				return ip.String()
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || net.ParseIP(host) == nil {
		return ""
	}
	return host
}

// fromTrustedProxy reports whether the request's TCP peer is one of TRUSTED_PROXY_CIDRS (or any peer when
// the list is empty).
func fromTrustedProxy(r *http.Request) bool {
	trusted := settings.Get().TrustedProxies
	if len(trusted) == 0 {
		return true
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, p := range trusted {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// LimitAddress is the address rate limits count under: an IPv4 address as it is, and an IPv6 address as
// its /64 network, because one home or server usually gets a whole /64 and could otherwise take a fresh
// address for every attempt.
func LimitAddress(ip string) string {
	parsed := net.ParseIP(ip)
	if parsed == nil || parsed.To4() != nil {
		return ip
	}
	return parsed.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

// SafeReturnTo only allows returning to our own /authorize endpoint or to a page of the management UI
// (/account and /admin, with their pages and query strings); anything else is dropped, which prevents open
// redirects.
func SafeReturnTo(p string) string {
	if strings.HasPrefix(p, "/authorize?") {
		return p
	}
	// An email confirmation link, opened again after signing in.
	if rest, ok := strings.CutPrefix(p, "/confirm?token="); ok && rest != "" && !strings.ContainsAny(rest, "/\\#&?") {
		return p
	}
	for _, area := range []string{"/account", "/admin"} {
		rest, ok := strings.CutPrefix(p, area)
		if !ok || (rest != "" && rest[0] != '/' && rest[0] != '?') {
			continue
		}
		// The path stays on this origin and in its area: no "//", no backslashes, no "..", no
		// percent-encoding (%2e%2e is ".." to a browser; the areas' paths are ids and words), only
		// printable ASCII.
		path, _, _ := strings.Cut(rest, "?")
		if strings.Contains(path, "//") || strings.Contains(path, "..") || strings.Contains(path, "%") || strings.ContainsAny(p, "\\#") {
			return ""
		}
		for _, c := range p {
			if c <= ' ' || c > '~' {
				return ""
			}
		}
		return p
	}
	return ""
}

// ValidAppRedirectURI checks a redirect or post-logout URI an app registers: what ValidRedirectURI allows,
// and for apps without a secret (native apps) also a private-use scheme (RFC 8252 section 7.1).
func ValidAppRedirectURI(raw string, native bool) bool {
	return ValidRedirectURI(raw) || (native && PrivateUseURI(raw))
}

// privateUseScheme is a URI scheme in reverse domain name form, such as com.example.app: lowercase, and
// with at least one dot, as RFC 8252 asks so that apps' schemes do not clash.
var privateUseScheme = regexp.MustCompile(`^[a-z][a-z0-9+-]*(\.[a-z0-9+-]+)+$`)

// PrivateUseURI reports whether raw is a native app's redirect URI with a private-use scheme, such as
// com.example.app:/callback, without a fragment or user info.
func PrivateUseURI(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Fragment != "" || u.User != nil || u.Opaque != "" {
		return false
	}
	scheme := raw[:max(strings.IndexByte(raw, ':'), 0)]
	return privateUseScheme.MatchString(scheme) && (u.Path != "" || u.Host != "")
}

// RedirectURIMatches reports whether given is one of the registered URIs. The match is exact, except that
// for a native app (anyPort: an app without a secret) a loopback IP address (127.0.0.1 or [::1]) over http
// matches with any port: it listens on whichever port is free (RFC 8252 section 7.3). "localhost" still
// matches exactly, as the RFC advises against it.
func RedirectURIMatches(registered []string, given string, anyPort bool) bool {
	if slices.Contains(registered, given) {
		return true
	}
	if !anyPort {
		return false
	}
	g, err := url.Parse(given)
	if err != nil || g.Scheme != "http" || !loopbackIP(g.Hostname()) || g.Fragment != "" || g.User != nil {
		return false
	}
	for _, r := range registered {
		u, err := url.Parse(r)
		if err == nil && u.Scheme == "http" && u.Hostname() == g.Hostname() && u.EscapedPath() == g.EscapedPath() &&
			u.RawQuery == g.RawQuery && u.User == nil {
			return true
		}
	}
	return false
}

func loopbackIP(host string) bool { return host == "127.0.0.1" || host == "::1" }

// NativeRedirect reports whether a redirect URI reaches a native app on the person's device: a loopback
// address or a private-use scheme. Any program on the device can listen on a loopback port, and any app can
// claim a scheme, so Guardian cannot know which app receives the code (RFC 8252 section 8.6).
func NativeRedirect(raw string) bool {
	if PrivateUseURI(raw) {
		return true
	}
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "http" && (loopbackIP(u.Hostname()) || u.Hostname() == "localhost")
}

// ValidRedirectURI: absolute, no fragment, https (http only for localhost development).
func ValidRedirectURI(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Fragment != "" || u.User != nil {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	host := u.Hostname()
	return u.Scheme == "http" && (host == "localhost" || host == "127.0.0.1" || host == "::1")
}
