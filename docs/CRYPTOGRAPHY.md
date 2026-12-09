# Cryptography

Where Guardian uses cryptography, and how it follows CNSA 2.0, the NSA's post-quantum suite: ML-KEM-1024
for key establishment, ML-DSA-87 for signatures, AES-256 and SHA-384. CNSA 2.0 recommends using
post-quantum algorithms together with classical ones until 2030 (hybrid), and post-quantum ones only after.
Guardian aims to be **CNSA 2.0-ready**: it offers the post-quantum algorithms everywhere it can, while the
classical ones stay available for apps and servers that do not support them yet (owner, 2026-12-03).

The risk differs by use. Data encrypted today can be recorded and decrypted once a quantum computer exists
("harvest now, decrypt later"), so encryption and key exchange come first. A signature can only be forged
once that computer exists, so signatures can follow.

| Use | Algorithm | Post-quantum | Notes |
|---|---|---|---|
| Backups | age: ML-KEM-768 + X25519 (`age1pq1` keys), or X25519 | With `age-keygen -pq` keys | The most exposed: a copy taken today is kept for years. age offers ML-KEM-768, not 1024. |
| TLS from Guardian (Postgres, SMTP, back-channel logouts) | Hybrid SecP384r1MLKEM1024 first, then X25519MLKEM768, SecP256r1MLKEM768, then classical | `TLS_POST_QUANTUM` | `prefer` (default) falls back to classical key exchange; `require` accepts only TLS 1.3 with ML-KEM-1024. |
| TLS to Guardian | Your gateway or ingress | Your gateway's settings | See below. |
| Stored secrets (signing keys, authenticator secrets) | AES-256-GCM, keyring | Yes (symmetric, 256-bit) | |
| Sealed browser state (sign-in cookies, passkey challenges) | AES-256-GCM, a key derived from the keyring (HKDF-SHA-384, its own label) | Yes (symmetric) | Never the key that encrypts stored secrets, so neither can be swapped for the other. |
| Keyed hashes (rate-limit keys, lookups) | HMAC-SHA-256, a key derived from the keyring | Yes (symmetric) | |
| Backup and deletion log signatures | HMAC-SHA-384, keyed from the keyring (HKDF-SHA-384) | Yes (symmetric) | A backup or deletion log made without the keyring does not restore. |
| The bundled Postgres' certificate | RSA 4096, made by the chart, ten years | No (signature) | TLS 1.3 only; the key exchange is classical with postgres:16 (OpenSSL 3.0). |
| Token signatures (ID, access and logout tokens) | RS256 (default), ES256 or ML-DSA-87, per app | With ML-DSA-87 | RFC 9964; tokens of about 6.7 KB. RS256 stays the default: OIDC requires it, and most app libraries cannot verify ML-DSA yet. |
| Passwords | Argon2id | Yes | |
| One-time tokens, codes and links | 256-bit random values, stored as SHA-256 | Yes | |
| PKCE | SHA-256 (S256) | Yes | Fixed by RFC 7636. |
| Authenticator apps | HMAC-SHA1 (TOTP) | Yes | What authenticator apps support; symmetric. |
| Security keys and passkeys | The authenticator's choice (ES256, EdDSA, RS256) | No | Follows when authenticators offer post-quantum keys. |

## `TLS_POST_QUANTUM`

Every TLS connection Guardian opens offers, in this order: SecP384r1MLKEM1024 (ECDH P-384 together with
ML-KEM-1024, the CNSA 2.0 level, safe while either holds), X25519MLKEM768, SecP256r1MLKEM768, then the
classical X25519, P-256 and P-384. The server picks; it needs TLS 1.3 and a post-quantum capable TLS library
(OpenSSL 3.5 or newer, BoringSSL, Go 1.24 or newer).

- `prefer` (default): servers without post-quantum key exchange still work.
- `require`: only TLS 1.3 with SecP384r1MLKEM1024. Guardian refuses to start unless the database connection
  uses TLS (`DB_SSLMODE` require, verify-ca or verify-full) and SMTP uses TLS (`SMTP_SECURITY` starttls or
  tls). The chart refuses it with the bundled Postgres: postgres:16 is built with OpenSSL 3.0, which has no
  post-quantum key exchange. A server that cannot agree is refused, and Guardian logs why.

For Postgres, a server built with OpenSSL 3.5 or newer offers the hybrid groups when its `ssl_groups` (Postgres
18; `ssl_ecdh_curve` before) lists them, for example `ssl_groups = 'SecP384r1MLKEM1024:X25519MLKEM768:X25519'`.

## Connections to Guardian

Browsers and apps reach Guardian through your gateway or ingress, which ends TLS, so its settings decide the
key exchange. Use TLS 1.3 and enable the hybrid groups in its TLS library; for example, with an nginx-based
controller on OpenSSL 3.5 or newer, `ssl_ecdh_curve SecP384r1MLKEM1024:X25519MLKEM768:X25519:prime256v1`.
Current browsers offer X25519MLKEM768.

## ML-DSA-87 tokens

An app set to ML-DSA-87 (`signing_alg`, in its settings) gets its ID, access and logout tokens signed with
ML-DSA-87 (FIPS 204), as RFC 9964 defines it for JOSE: `"alg": "ML-DSA-87"`, and a JWKS key of type `AKP` with
the public key in `pub`. Like RS256 and ES256, the algorithm has its own key, rotated on the same schedule, and
its keys are always published, so an app can be switched at any time and its next token follows.

Its signatures are 4,627 bytes, so its tokens are about 6.7 KB, against about 1.1 KB with RS256. That fits an
`Authorization` header (servers commonly allow 8 KB) but not a cookie (4 KB): an app that keeps tokens in
cookies has to keep them on the server instead. Guardian needs Go 1.27 or newer, whose `crypto/mldsa` it uses.
