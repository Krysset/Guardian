package s3

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// AWS Signature Version 4, as S3 and the stores that speak its API (Garage, MinIO, Backblaze B2, Cloudflare
// R2) take it in the Authorization header. Only what Guardian sends is handled: no presigned URLs, no
// chunked uploads; the payload is hashed up front.

const (
	algorithm      = "AWS4-HMAC-SHA256"
	timeFormat     = "20060102T150405Z"
	dateFormat     = "20060102"
	emptyHash      = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	unsignedHeader = "user-agent" // proxies may change it; never signed
)

// sign adds x-amz-date, x-amz-content-sha256 and the Authorization header to req, whose body hashes to
// payloadHash (hex SHA-256).
func sign(req *http.Request, accessKey, secretKey, region string, payloadHash string, now time.Time) {
	now = now.UTC()
	req.Header.Set("X-Amz-Date", now.Format(timeFormat))
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	scope := now.Format(dateFormat) + "/" + region + "/s3/aws4_request"
	canonical, signed := canonicalRequest(req, payloadHash)
	toSign := algorithm + "\n" + now.Format(timeFormat) + "\n" + scope + "\n" + hexSHA256([]byte(canonical))
	key := hmacSHA256([]byte("AWS4"+secretKey), now.Format(dateFormat))
	key = hmacSHA256(key, region)
	key = hmacSHA256(key, "s3")
	key = hmacSHA256(key, "aws4_request")
	signature := hex.EncodeToString(hmacSHA256(key, toSign))
	req.Header.Set("Authorization", algorithm+" Credential="+accessKey+"/"+scope+
		", SignedHeaders="+signed+", Signature="+signature)
}

// canonicalRequest returns the canonical request of req and its signed header names.
func canonicalRequest(req *http.Request, payloadHash string) (string, string) {
	headers := map[string]string{"host": hostOf(req)}
	for name, values := range req.Header {
		lower := strings.ToLower(name)
		if lower == "authorization" || lower == unsignedHeader {
			continue
		}
		trimmed := make([]string, len(values))
		for i, v := range values {
			trimmed[i] = strings.Join(strings.Fields(v), " ")
		}
		headers[lower] = strings.Join(trimmed, ",")
	}
	names := make([]string, 0, len(headers))
	for name := range headers {
		names = append(names, name)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, name := range names {
		b.WriteString(name + ":" + headers[name] + "\n")
	}
	signed := strings.Join(names, ";")
	return req.Method + "\n" + escapePath(req.URL.EscapedPath(), req.URL.Path) + "\n" + canonicalQuery(req.URL.Query()) +
		"\n" + b.String() + "\n" + signed + "\n" + payloadHash, signed
}

func hostOf(req *http.Request) string {
	if req.Host != "" {
		return req.Host
	}
	return req.URL.Host
}

// escapePath is the path with every byte outside RFC 3986's unreserved set percent-encoded, except '/'.
// S3 encodes the key once (no double encoding, unlike other AWS services).
func escapePath(_, path string) string {
	if path == "" {
		return "/"
	}
	return uriEncode(path, false)
}

func canonicalQuery(q url.Values) string {
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		vs := append([]string(nil), q[k]...)
		sort.Strings(vs)
		for _, v := range vs {
			parts = append(parts, uriEncode(k, true)+"="+uriEncode(v, true))
		}
	}
	return strings.Join(parts, "&")
}

// uriEncode percent-encodes s as SigV4 wants: unreserved characters stay, '/' stays unless encodeSlash,
// and everything else becomes %XX with upper-case hex.
func uriEncode(s string, encodeSlash bool) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case 'A' <= c && c <= 'Z', 'a' <= c && c <= 'z', '0' <= c && c <= '9', c == '-', c == '_', c == '.', c == '~':
			b.WriteByte(c)
		case c == '/' && !encodeSlash:
			b.WriteByte(c)
		default:
			b.WriteString("%" + strings.ToUpper(hex.EncodeToString([]byte{c})))
		}
	}
	return b.String()
}

func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}

func hexSHA256(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// VerifySignature reports whether r carries a valid Signature Version 4 by accessKey and secretKey, made
// within 15 minutes, as a store checks it. For tests (s3test).
func VerifySignature(r *http.Request, accessKey, secretKey, region string) bool {
	auth := r.Header.Get("Authorization")
	var signedHeaders string
	for _, part := range strings.Split(strings.TrimPrefix(auth, algorithm+" "), ", ") {
		if v, ok := strings.CutPrefix(part, "SignedHeaders="); ok {
			signedHeaders = v
		}
	}
	now, err := time.Parse(timeFormat, r.Header.Get("X-Amz-Date"))
	if err != nil || signedHeaders == "" || time.Since(now).Abs() > 15*time.Minute {
		return false
	}
	clone := r.Clone(r.Context())
	clone.Header = http.Header{}
	for _, name := range strings.Split(signedHeaders, ";") {
		if name != "host" && name != "x-amz-date" && name != "x-amz-content-sha256" {
			clone.Header[http.CanonicalHeaderKey(name)] = r.Header.Values(name)
		}
	}
	sign(clone, accessKey, secretKey, region, r.Header.Get("X-Amz-Content-Sha256"), now)
	want := clone.Header.Get("Authorization")
	return hmac.Equal([]byte(auth), []byte(want))
}
