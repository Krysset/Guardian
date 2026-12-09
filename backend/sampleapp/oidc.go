package sampleapp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// The OpenID Connect side of the app, written from docs/INTEGRATION.md alone: discovery, the JWKS, the
// token endpoint, and checking the three kinds of token Guardian sends (ID, access and logout tokens).

// discovery is the part of /.well-known/openid-configuration the app uses.
type discovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
	EndSessionEndpoint    string `json:"end_session_endpoint"`
	IssParameterSupported bool   `json:"authorization_response_iss_parameter_supported"`
}

// provider is Guardian as the app sees it. Discovery is read once, at first use, so the app can start before
// Guardian does; the JWKS is read again when a token names a key the app does not know (a rotation).
type provider struct {
	issuer, clientID, clientSecret string
	client                         *http.Client
	now                            func() time.Time

	mu        sync.Mutex
	disc      *discovery
	keys      map[string]any // kid -> *rsa.PublicKey or *ecdsa.PublicKey
	keysFetch time.Time
}

func (p *provider) discovery(ctx context.Context) (*discovery, error) {
	p.mu.Lock()
	d := p.disc
	p.mu.Unlock()
	if d != nil {
		return d, nil
	}
	// Fetched without the lock held, so a slow Guardian holds up only the requests that need discovery.
	var fresh discovery
	if err := p.getJSON(ctx, strings.TrimSuffix(p.issuer, "/")+"/.well-known/openid-configuration", &fresh); err != nil {
		return nil, fmt.Errorf("discovery: %w", err)
	}
	// OIDC Discovery 1.0, section 4.3: the issuer in the document must be the one asked for.
	if fresh.Issuer != p.issuer {
		return nil, fmt.Errorf("discovery: issuer is %q, want %q", fresh.Issuer, p.issuer)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.disc == nil {
		p.disc = &fresh
	}
	return p.disc, nil
}

func (p *provider) getJSON(ctx context.Context, u string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: status %d", u, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(v)
}

// key is the public key with this kid, reading the JWKS again (at most every 10 seconds) when it is unknown.
// The JWKS is fetched without the lock held, so known keys keep working while it is read.
func (p *provider) key(ctx context.Context, kid string) (any, error) {
	d, err := p.discovery(ctx)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	if k, ok := p.keys[kid]; ok {
		p.mu.Unlock()
		return k, nil
	}
	if p.keys != nil && p.now().Sub(p.keysFetch) < 10*time.Second {
		p.mu.Unlock()
		return nil, fmt.Errorf("unknown signing key %q", kid)
	}
	p.keysFetch = p.now() // one reader at a time; the others wait for its result or the next window
	p.mu.Unlock()

	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := p.getJSON(ctx, d.JWKSURI, &set); err != nil {
		return nil, fmt.Errorf("jwks: %w", err)
	}
	keys := map[string]any{}
	for _, k := range set.Keys {
		if pub, err := k.public(); err == nil && k.Use != "enc" {
			keys[k.Kid] = pub
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.keys = keys
	if k, ok := p.keys[kid]; ok {
		return k, nil
	}
	return nil, fmt.Errorf("unknown signing key %q", kid)
}

// jwk is one key of the JWKS. Keys of other types (such as ML-DSA's "AKP") are skipped: this app is
// registered for RS256, the default.
type jwk struct {
	Kty, Kid, Use, Crv string
	N, E, X, Y         string
}

func (k jwk) public() (any, error) {
	b := func(s string) *big.Int {
		raw, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil || len(raw) == 0 {
			return nil
		}
		return new(big.Int).SetBytes(raw)
	}
	switch k.Kty {
	case "RSA":
		n, e := b(k.N), b(k.E)
		if n == nil || e == nil || !e.IsInt64() {
			return nil, errors.New("bad RSA key")
		}
		return &rsa.PublicKey{N: n, E: int(e.Int64())}, nil
	case "EC":
		x, y := b(k.X), b(k.Y)
		if k.Crv != "P-256" || x == nil || y == nil {
			return nil, errors.New("bad EC key")
		}
		return &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, nil
	}
	return nil, errors.New("unsupported key type " + k.Kty)
}

// Token types, from the JWT header "typ".
const (
	typID     = "id"
	typAccess = "at+jwt"
	typLogout = "logout+jwt"
)

// verify checks a token's signature, iss, aud, lifetime and header typ, and returns its claims. An ID token
// must not carry the typ of another kind of token, so neither can be passed off as one.
func (p *provider) verify(ctx context.Context, raw, typ string) (jwt.MapClaims, error) {
	opts := []jwt.ParserOption{
		jwt.WithValidMethods([]string{"RS256", "ES256"}),
		jwt.WithIssuer(p.issuer),
		jwt.WithAudience(p.clientID),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(30 * time.Second),
		jwt.WithTimeFunc(p.now),
	}
	if typ != typLogout {
		opts = append(opts, jwt.WithExpirationRequired())
	}
	claims := jwt.MapClaims{}
	tok, err := jwt.NewParser(opts...).ParseWithClaims(raw, claims, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		return p.key(ctx, kid)
	})
	if err != nil {
		return nil, err
	}
	got, _ := tok.Header["typ"].(string)
	got = strings.TrimPrefix(strings.ToLower(got), "application/")
	switch {
	case typ == typID && (got == typAccess || got == typLogout):
		return nil, fmt.Errorf("an ID token cannot have typ %q", got)
	case typ != typID && got != typ:
		return nil, fmt.Errorf("typ is %q, want %q", got, typ)
	}
	return claims, nil
}

// tokens is the token endpoint's answer.
type tokens struct {
	IDToken      string `json:"id_token"`
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int    `json:"expires_in"`
}

// errSignedOut is a refused refresh (400 invalid_grant): the user is signed out, disabled or no longer
// allowed in. Any other failure means Guardian could not be reached (INTEGRATION.md, section 4).
var errSignedOut = errors.New("guardian refused the grant")

// token calls the token endpoint with the app's credentials (client_secret_basic).
func (p *provider) token(ctx context.Context, form url.Values) (tokens, error) {
	d, err := p.discovery(ctx)
	if err != nil {
		return tokens{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return tokens{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	// RFC 6749, section 2.3.1: both are form-encoded before they go into the Basic header.
	req.SetBasicAuth(url.QueryEscape(p.clientID), url.QueryEscape(p.clientSecret))
	resp, err := p.client.Do(req)
	if err != nil {
		return tokens{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return tokens{}, err
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		json.Unmarshal(body, &e)
		if resp.StatusCode == http.StatusBadRequest && e.Error == "invalid_grant" {
			return tokens{}, errSignedOut
		}
		// Guardian's trace id finds its log lines for the request (INTEGRATION.md, "Errors and references").
		return tokens{}, fmt.Errorf("token endpoint: status %d %s (Guardian trace %s)", resp.StatusCode, e.Error,
			resp.Header.Get("X-Trace-Id"))
	}
	var t tokens
	if err := json.Unmarshal(body, &t); err != nil {
		return tokens{}, err
	}
	if t.IDToken == "" || t.AccessToken == "" {
		return tokens{}, errors.New("token endpoint: no ID or access token")
	}
	return t, nil
}

// random is a URL-safe random string, for state, nonce, PKCE, cookies and CSRF tokens.
func random() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// pkceChallenge is the S256 code challenge of a verifier (RFC 7636).
func pkceChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// claimString and claimStrings read claims of a verified token.
func claimString(c jwt.MapClaims, name string) string {
	s, _ := c[name].(string)
	return s
}

func claimStrings(c jwt.MapClaims, name string) []string {
	list, _ := c[name].([]any)
	out := make([]string, 0, len(list))
	for _, v := range list {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
