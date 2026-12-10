# Cryptography

Where Guardian uses cryptography, and how that measures up against the post-quantum guidelines of the
United States (NSA, NIST), Europe (the EU, Germany's BSI, France's ANSSI, Sweden's NCSC), the United Kingdom
(NCSC) and Australia (ASD). Checked 2026-12-09; the sources are at the end.

Guardian's approach (owner, 2026-12-03 and 2026-12-09): **offer post-quantum algorithms everywhere it can,
keep the classical ones for apps and servers that do not support them yet, and pair post-quantum with
classical (hybrid) where the protocol allows.** There is no strict mode that turns classical algorithms off.

The risk differs by use. Data encrypted today can be recorded and decrypted once a quantum computer exists
("harvest now, decrypt later"), so encryption and key exchange come first. A signature can only be forged
once that computer exists, so signatures can follow.

## The guidelines

They agree on the algorithms (ML-KEM for key exchange, ML-DSA for signatures, hash-based signatures for
software) and roughly on the dates, and disagree on one point: whether post-quantum algorithms should be
used alone or paired with a classical one.

| Guideline | Paired with classical? | Levels | Dates |
|---|---|---|---|
| **NSA, CNSA 2.0** (US national security systems) | Tolerated where interoperability needs it; post-quantum alone is the goal | ML-KEM-1024, ML-DSA-87, LMS/XMSS for software, AES-256, SHA-384 | Software signing and networking 2030, web, cloud and the rest 2033; procurement from 2027 |
| **NIST IR 8547** (final, October 2026) | Allowed | ML-KEM (768 the default), ML-DSA, SLH-DSA | RSA and elliptic curves at every key size (RS256, ES256 included) deprecated after 2030, disallowed after 2035. Federal high-value systems: post-quantum key exchange by end of 2030, signatures by end of 2031 |
| **EU** (coordinated roadmap; ECCG cryptographic mechanisms v2 for certification) | **Required** for ML-KEM and ML-DSA ("should not be used in a standalone way"); hash-based signatures may stand alone | ML-KEM, ML-DSA | National plans by end of 2026, high-risk uses by end of 2030, the rest by 2035 |
| **BSI** (Germany, TR-02102-1 2026-01) | Recommended | TLS 1.3 groups X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 | Classical key exchange alone not recommended after 2031; classical signatures end 2035; high-risk uses by end of 2030 |
| **ANSSI** (France) | Strongly recommended, for signatures too | ML-KEM, ML-DSA (FrodoKEM accepted) | Sensitive systems by end of 2030; product qualification requires post-quantum from 2027 |
| **NCSC** (Sweden) | Follows the EU | Follows the EU | Sensitive operations by 2030, everything by 2035 |
| **NCSC** (UK) | Acceptable as an interim step | ML-KEM, ML-DSA | Plan by 2028, priority systems by 2031, everything by 2035 |
| **ASD** (Australia, ISM) | Not recommended, not forbidden | ML-KEM-1024 and ML-DSA-87; 768 and 65 only until end of 2030 | Traditional asymmetric cryptography to stop by end of 2030 |

## How Guardian measures up

✓ meets it today, ✗ does not, ○ classical but allowed for now.

| Use | CNSA 2.0 | NIST | EU, BSI, ANSSI, Sweden | UK | ASD |
|---|---|---|---|---|---|
| TLS from Guardian (hybrid, ML-KEM-1024 first) | ✓ | ✓ | ✓ | ✓ | ✓ until 2030, then wants ML-KEM-1024 alone |
| TLS to the bundled Postgres (Postgres 18, hybrid) | ✓ | ✓ | ✓ | ✓ | ✓ until 2030 |
| Backups (age, ML-KEM-768 + X25519) | ✗ wants ML-KEM-1024 | ✓ | ✓ | ✓ | ✓ until 2030 |
| ML-DSA-87 tokens (post-quantum alone) | ✓ | ✓ | ✗ wants it paired | ✓ | ✓ |
| RS256 and ES256 tokens (the default) | ○ | ○ deprecated after 2030 | ○ until 2035 | ○ until 2035 | ○ until 2030 |
| Stored secrets, sealed state, backup signatures (AES-256, HMAC-SHA-384) | ✓ | ✓ | ✓ | ✓ | ✓ |
| Passwords (Argon2id), one-time tokens (SHA-256) | ✓ | ✓ | ✓ | ✓ | ✓ |
| Release images and the chart | ✗ not signed yet | ✗ | ✗ | ✗ | ✗ |
| Security keys and passkeys | ○ the authenticator's choice | ○ | ○ | ○ | ○ |
| TLS to Guardian | Your gateway's settings (see below) | | | | |

**Decided (owner, 2026-12-09):**
- **Paired token signatures** (`ML-DSA-87-ES384`, for the EU guidelines) wait until the JOSE composite
  signatures draft (`draft-ietf-jose-pq-composite-sigs`, at -06 in October 2026) is an RFC.
- **ML-KEM-1024 alone for TLS** (for CNSA 2.0 and ASD after 2030; Go 1.27 can do it) waits until someone
  needs it. It would be a third `TLS_POST_QUANTUM` value; the European guidelines advise against it.
- **The bundled Postgres is 18**, which offers post-quantum key exchange (done 2026-12-09).
- **Signed releases:** planned (`docs/ROADMAP.md`, "Signed releases"), on hold until closer to the 2030
  deadline, when post-quantum signing may be available.

Also known, no action planned: backups at ML-KEM-1024 depend on age offering it; passkeys follow when
authenticators and go-webauthn support ML-DSA; authenticator apps use HMAC-SHA1, which NIST disallows in
FIPS-validated modules after 2030, but which is symmetric and what nearly every app supports.

## Inventory

| Use | Algorithm | Post-quantum | Notes |
|---|---|---|---|
| Backups | age: ML-KEM-768 + X25519 (`age1pq1` keys), or X25519 | With `age-keygen -pq` keys | The most exposed: a copy taken today is kept for years. age offers ML-KEM-768, not 1024. |
| TLS from Guardian (Postgres, SMTP, back-channel logouts) | Hybrid SecP384r1MLKEM1024 first, then X25519MLKEM768, SecP256r1MLKEM768, then classical | `TLS_POST_QUANTUM` | `prefer` (default) falls back to classical key exchange; `require` accepts only TLS 1.3 with ML-KEM-1024. |
| The bundled Postgres | TLS 1.3; `ssl_groups` with the same hybrid groups first; an RSA 4096 certificate made by the chart | Key exchange yes, certificate no | Postgres 18 (OpenSSL 3.5). The certificate is a signature: forging it needs a quantum computer at the time of the connection. |
| TLS to Guardian | Your gateway or ingress | Your gateway's settings | See below. |
| Stored secrets (signing keys, authenticator secrets) | AES-256-GCM, keyring | Yes (symmetric, 256-bit) | |
| Sealed browser state (sign-in cookies, passkey challenges) | AES-256-GCM, a key derived from the keyring (HKDF-SHA-384, its own label) | Yes (symmetric) | Never the key that encrypts stored secrets, so neither can be swapped for the other. |
| Keyed hashes (rate-limit keys, lookups) | HMAC-SHA-256, a key derived from the keyring | Yes (symmetric) | |
| Backup and deletion log signatures | HMAC-SHA-384, keyed from the keyring (HKDF-SHA-384) | Yes (symmetric) | A backup or deletion log made without the keyring does not restore. |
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
  tls). A server that cannot agree is refused, and Guardian logs why. The chart refuses it only with a
  bundled Postgres older than 18.

**Postgres.** Only Postgres 18 or newer, built with OpenSSL 3.5 or newer (the official `postgres:18` image is),
can offer the hybrid groups, and only when its `ssl_groups` lists them: the default leaves them out. The
chart's bundled Postgres sets
`ssl_groups = 'SecP384r1MLKEM1024:X25519MLKEM768:SecP256r1MLKEM768:X25519:prime256v1:secp384r1'`; set the same
on an external Postgres. Older Postgres versions cannot be configured for them.

## Connections to Guardian

Browsers and apps reach Guardian through your gateway or ingress, which ends TLS, so its settings decide the
key exchange. Use TLS 1.3 and enable the hybrid groups in its TLS library; for example, with an nginx-based
controller on OpenSSL 3.5 or newer, `ssl_ecdh_curve SecP384r1MLKEM1024:X25519MLKEM768:X25519:prime256v1`.
Current browsers offer X25519MLKEM768, which every guideline above accepts.

## ML-DSA-87 tokens

An app set to ML-DSA-87 (`signing_alg`, in its settings) gets its ID, access and logout tokens signed with
ML-DSA-87 (FIPS 204), as RFC 9964 defines it for JOSE: `"alg": "ML-DSA-87"`, and a JWKS key of type `AKP` with
the public key in `pub`. Like RS256 and ES256, the algorithm has its own key, rotated on the same schedule, and
its keys are always published, so an app can be switched at any time and its next token follows.

Its signatures are 4,627 bytes, so its tokens are about 6.7 KB, against about 1.1 KB with RS256. That fits an
`Authorization` header (servers commonly allow 8 KB) but not a cookie (4 KB): an app that keeps tokens in
cookies has to keep them on the server instead. Guardian needs Go 1.27 or newer, whose `crypto/mldsa` it uses.

ML-DSA-87 alone meets CNSA 2.0, NIST, the UK and ASD. The EU, BSI and ANSSI want lattice signatures paired
with a classical one; that is the composite `ML-DSA-87-ES384`, which Guardian adds once its JOSE
specification is an RFC.

## Sources

Checked 2026-12-09.

- NSA, CNSA 2.0 and the joint NSA, CISA and ONCD guidance of 2026-12-03 (see `docs/ROADMAP.md`).
- NIST IR 8547, Transition to Post-Quantum Cryptography Standards (final, 2026-10-27):
  https://csrc.nist.gov/pubs/ir/8547/final
- EU, A Coordinated Implementation Roadmap for the Transition to Post-Quantum Cryptography (2025-06-23):
  https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography
- ECCG, Agreed Cryptographic Mechanisms v2 (EUCC certification).
- BSI, TR-02102-1 version 2026-01, and the German post-quantum roadmap of 2026-09-11.
- ANSSI, views on the post-quantum transition (2022, 2023) and its 2026 statement on AI and cryptography:
  https://cyber.gouv.fr/enjeux-technologiques/cryptographie-post-quantique/faq-pqc/
- NCSC (Sweden), Rekommendationer för övergången till kvantsäker kryptografi (2026).
- NCSC (UK), Timelines for migration to post-quantum cryptography: https://www.ncsc.gov.uk/guidance/pqc-migration-timelines
- ASD, Planning for post-quantum cryptography, and the ISM's guidelines for cryptography:
  https://www.cyber.gov.au/business-government/secure-design/planning-for-post-quantum-cryptography
- IETF, draft-ietf-jose-pq-composite-sigs: https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/
- PostgreSQL, `ssl_groups` (new in 18; earlier versions cannot use the hybrid groups).
