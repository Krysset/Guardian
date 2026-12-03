package auth

import (
	"crypto/mldsa"
	"errors"

	"github.com/golang-jwt/jwt/v5"
)

// MLDSA87 is the post-quantum signature algorithm of CNSA 2.0 (FIPS 204, ML-DSA-87), as JOSE names it
// (RFC 9964). Signatures are 4,627 bytes, so tokens signed with it are about 6 KB larger than with ES256.
const MLDSA87 = "ML-DSA-87"

// signingMethodMLDSA87 signs and verifies JWTs with ML-DSA-87. RFC 9964 signs the JWS signing input
// directly (no pre-hash) with an empty context.
type signingMethodMLDSA87 struct{}

var errNotMLDSA87 = errors.New("not an ML-DSA-87 key")

func (signingMethodMLDSA87) Alg() string { return MLDSA87 }

func (signingMethodMLDSA87) Sign(signingString string, key any) ([]byte, error) {
	sk, ok := key.(*mldsa.PrivateKey)
	if !ok || sk.PublicKey().Parameters() != mldsa.MLDSA87() {
		return nil, errNotMLDSA87
	}
	return sk.Sign(nil, []byte(signingString), nil)
}

func (signingMethodMLDSA87) Verify(signingString string, sig []byte, key any) error {
	pk, ok := key.(*mldsa.PublicKey)
	if !ok || pk.Parameters() != mldsa.MLDSA87() {
		return errNotMLDSA87
	}
	if err := mldsa.Verify(pk, []byte(signingString), sig, nil); err != nil {
		return jwt.ErrTokenSignatureInvalid
	}
	return nil
}

func init() {
	jwt.RegisterSigningMethod(MLDSA87, func() jwt.SigningMethod { return signingMethodMLDSA87{} })
}
