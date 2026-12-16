# Guardian architecture and design decisions

How Guardian is built and why. `docs/ROADMAP.md` (section 2) lists every design rule in detail;
`docs/INTEGRATION.md` is the guide for app developers.

## Requirements that drive the design

1. Sign-up is open to everyone (rate limited).
2. Group changes, logout and disabled accounts reach apps within a known, per-app window
   (`access_token_ttl_seconds`, at least 15 seconds), and at once for apps with back-channel logout.
3. Apps must not depend on Guardian for every request, so Guardian is not overloaded and a short Guardian
   outage does not take every app down.
4. Apps integrate with any standard OIDC library.
5. One Guardian deployment (frontend, backend, Postgres) that works with any number of replicas, in one or
   several clusters, against one shared Postgres. Prometheus scrapes its metrics.

## Decisions

| Decision | Why |
|---|---|
| **Groups**, not per-app permissions | Guardian knows who is in which group; each app decides what a group means. Groups are flat, membership can expire, and an app only ever sees the groups linked to it. Keeps Guardian simple and apps in charge of their own rules. |
| Access tokens are **short-lived signed JWTs** (`at+jwt`, RFC 9068) | Apps verify them locally (3, 4). They carry `sub`, `aud`, `scope`, `sid`, `amr` and `groups`, but no profile data, and are not stored. |
| **Every refresh re-checks live data** | Session, account, the app's access rule and groups are read from Postgres at each refresh, in one place (`issueTokens`). That is what bounds staleness to the token lifetime (2). |
| **Stable refresh tokens** for apps with a secret | One per sign-in, never replaced, valid while the session lives. Parallel refreshes and retries cannot trip a reuse detector; a stolen token is useless without the client secret. |
| **Rotating refresh tokens** for apps without a secret | Native and browser apps cannot keep a secret, so the token itself must expire with use: every refresh replaces it with the next of its sign-in. The one before gives back the same next token for `REFRESH_REUSE_GRACE` (30 s), so lost answers and parallel refreshes work; any older token ends the sign-in, because two parties hold it. A token is `rt1.<sign-in>.<number>.<MAC>` under the sign-in's own key (encrypted with the keyring), so one row per sign-in, updated in place, recognises every token it ever gave without storing any. |
| **CORS only on the OIDC endpoints**, for registered redirect origins | Browser apps without a server call `/token`, `/userinfo` and `/revoke` themselves. Never with credentials, so it cannot reach the person's Guardian session; the management API keeps its own origin check. |
| **Back-channel logout** on logout, account deletion and leaving a group | Makes those changes immediate for apps that support it (2). Delivery is best effort; the next refresh is the safety net. |
| The **access rule** is enforced by Guardian | With `groups`, accounts outside the app's linked groups never get a code or a token, at sign-in or at refresh. Apps do not have to remember to refuse them. |
| **Single-app groups** | A group made for one app can be bound to it for good, so it can never grant access to another app, not even by being moved. Binding and linking lock the same rows, so they cannot race. |
| **Sign-in pages rendered by the backend** | Go templates with embedded styles and scripts: they work without JavaScript, share the session cookie's origin, and allow a strict Content-Security-Policy (no inline styles or scripts). The management UI (0.4) is a separate frontend on the same origin. |
| An account with a **temporary password** gets nothing until it chooses its own | Login, Home and `/authorize` all send it to the new-password page first, so an admin-set password never reaches an app. |
| **No Redis, no cache** | Each refresh is a handful of indexed queries. Load scales with signed-in users times apps divided by the token lifetime, not with request rate. One component fewer to run and keep consistent. |
| **Two listeners**: public `:3001`, internal `:3002` | Metrics and probes are never reachable through the ingress, even if an ingress rule is wrong. |
| Rate limits in an UNLOGGED Postgres table | Correct across replicas without Redis; fine for login and sign-up volumes (1). |
| Sign-in failures count per **account and address**, never per account alone | By default 5 failures for one account from one address in 15 minutes refuse that pair, and 50 from one address refuse it for all accounts (both settings). Accounts are never locked, so nobody can lock out an owner by guessing from elsewhere. Honeypot fields on sign-up and forgot-password catch form-filling bots without a CAPTCHA. |
| The **management UI is a static single-page app** on the same origin | SvelteKit with `adapter-static`: nginx serves the files and one fallback page; all data comes from `/api/v1` with the session cookie, so no second server holds sessions or secrets. Its CSP allows only its own scripts (Kit's start script by hash). The font, background and logo are the backend's `/static/` files, shared with the sign-in pages. |
| The management UI steps up instead of signing out | A page that needs an administrator's or owner's rights answers `403 mfa_required` to a session that has not passed two-factor; the UI sends it to `/mfa/stepup`, which asks for a code (or sets two-factor up) and returns to the page. |
| Sign-in returns only to known places | `return_to` must be `/authorize?...` or a page under `/account` or `/admin` (no `//`, `..` or backslashes), so the sign-in pages cannot be used as an open redirect. |
| Client IP from `X-Forwarded-For` only with `TRUSTED_PROXY_HOPS`, and only from `TRUSTED_PROXY_CIDRS` | Behind an ingress the TCP peer is the proxy; trusting the header blindly lets attackers dodge limits. |
| Origin check on `/api`, SameSite=Lax cookies, CSRF tokens on HTML forms | CSRF defence for the browser API and sign-in pages. |
| The machine API uses Bearer tokens with Guardian as audience | An app reads its own groups and users without a user present. A user's access token (audience: the app) is never accepted there. |
| At most 4 concurrent argon2 hashes | Each hash needs 64 MiB; unbounded logins would exhaust a memory-limited pod. |
| Migrations with goose, embedded in the binary | One image, no SQL files beside it; a Postgres lock makes replicas take turns. |
| **Keys change on a schedule every replica runs** | Each minute every replica rereads the keyring file, advances the signing keys (whichever replica takes an advisory lock first does it; the others skip that minute), reloads them and re-encrypts values under old keyring keys. No leader, no restart; the database is the only shared state. |
| **The keyring's order is its roles** | The first key encrypts, every key decrypts. Rotating is: append, reorder, remove. Values name their key and carry their table, column and row as associated data, so a value cannot be moved to another row. |
| **Deletion waits, erasure is final** | A deleted account is disabled and its memberships are set aside (`held_memberships`), so it counts for nothing but can be restored whole. Erasure deletes the row (everything else cascades), strips IP addresses and personal details from its audit entries, and keeps only its id in `deletion_log`, which backups carry and restores re-apply. |
| **Audit retention is a delete every hour** | The hourly clean-up deletes entries older than `AUDIT_RETENTION` in batches of 5000, oldest first, so a first clean-up of a large log never holds locks for long. Every replica runs the clean-up and the daily summaries on a timer, but a round runs on one replica only: the first to take its advisory lock (`store.RunAlone`); the others skip it. No leader is needed, and if a replica stops, the next round of another one does the work. Single-app groups whose app was deleted go after the same period, when no entry about them is left. |
| **The UI is a separate image, routed by path** | The Gateway or Ingress sends exactly `/`, and `/account`, `/admin` and `/_app` with everything under them, to nginx serving the static app; everything else goes to the backend. One host and one session cookie, no CORS, and the UI's pods hold no secrets and need no egress. |
| **Migrations before Guardian starts, as their own role** | An init container in each backend pod runs `guardian migrate` as the migration role, which owns the database and its tables, under a Postgres lock (replicas take turns), and then grants Guardian's role reading and writing rows, emptying tables and using sequences, and default privileges for tables to come. The backend (`DB_MIGRATE=wait`) only checks that the schema is there, as a role that cannot change it. No hooks, so Helm and Argo CD behave the same. |
| **Scheduled backups need no shell** | The images are distroless, so `guardian backup --out-dir --keep` names, writes and prunes the files itself, with the deletion log next to each backup. |
| **No session until the second factor** | After the password, a sealed (AES-GCM, key encryption key) 10-minute cookie names the account and where sign-in continues. A setup is carried in a sealed token in the form. Nothing half-done is stored, and nothing needs cleaning up. |
| **Passkeys: the challenge travels sealed and is answered once** | A WebAuthn ceremony's state is sealed with the key encryption key into a token (a cookie on the sign-in pages, a field in the API), naming its kind and account; `used_challenge` makes each answer count once. No state waits in the database between the two steps. |
| **Key dialogs on the sign-in pages are form posts** | The page carries the options in a data attribute and `guardian.js` puts the browser's answer in a form field, so the pages need no `fetch` and their CSP stays as strict as before. |
| **Guessing codes is capped, and the owner is told** | 5 wrong authenticator codes per 15 minutes would still be 480 a day, without end, for whoever has the password. So at most 20 are checked a day (recovery codes and keys still work), and a wrong code after the right password emails the owner once a day (E16): a password someone else knows gets changed before a guess lands. |
| **A passkey is two factors** | Passkey sign-in requires user verification, so the session's amr is `hwk`, `user` and it counts as two-factor for administrators and apps that require it. A key after the password adds `hwk`. |
| **Administrators' rights need a two-factor session** | `AdminOnly` and group ownership answer `403 mfa_required` to a session whose `amr` lacks `otp`, so becoming an admin, or an admin session from before two-factor, cannot skip it. |
| **TOTP is Guardian's own code** | RFC 6238 with the fixed parameters every app supports is about 30 lines (tested against the RFC's vectors); a dependency would add more than it saves. The last used time step is stored, so a code works once. |
| **Confirming it's you has its own time** (`session.confirmed_at`) | Protected changes need `confirmed_at` within 5 minutes; signing in and `POST /me/reauth` move it. The OIDC `auth_time` moves only with a sign-in, so a code typed into the account area never satisfies an app's `max_age` or `prompt=login`, and passing a second factor alone moves neither. (Until 2026-11-30 reauth moved `auth_time`.) |
| **Email queued in memory**, sent in the background | Pages answer at once and in the same time whether or not an email goes out, so the reset page reveals nothing. A queued email is lost if the pod stops; the user asks for a new link. No outbox table to run. Four workers send, and a retry waits on a timer, not in a worker, so one slow mail server cannot hold up the rest. |
| **Back-channel logout queued**, 8 workers per replica | A slow or hanging app cannot hold up a sign-out or tie up the server; at most 1024 notices wait, more are dropped and counted. Best effort: a notice is lost if the pod stops. |
| **Password hashing bounded** | At most a few hashes run at once and 32 wait; beyond that sign-in and sign-up answer 503 at once instead of queueing until every request times out. |
| A **confirmation link shows a Confirm button, and signs in only the browser that signed up** | Mail filters open links by themselves, so opening a link confirms nothing: a person presses Confirm (a form with CSRF). A change of address is confirmed only in the account's own session, so the owner of an address cannot be made to confirm someone else's account. A cookie set at sign-up must match for the link to sign in; elsewhere it confirms without a session. |
| **Backups through the CLI**, encrypted with age to an offline key | `kubectl exec` access decides who can back up or restore; the cluster never holds the private key. Logical rows (JSON) instead of `pg_dump`, so a restore can check schema revision, keys and counts, and refuses to overwrite an installation in use. |
| **Go's memory limit set from the container's** (75 %, unless `GOMEMLIMIT` is set) | Each password check leaves 64 MiB of garbage; without a limit Go lets it pile up past the pod's memory limit and the pod is OOM-killed (8 sign-ins at once reached 614 MB against 512 MiB). With it, the collector keeps up. |
| **Every request body capped** (1 MiB, smaller where a handler knows its size) | Go reads up to 10 MB of a form by default; forty such requests would add hundreds of megabytes. |
| **Right passwords limited per account** (20 per login window), refused sign-ins written nowhere once the address is over its limit | One self-made account signing in over and over would keep the password checks busy; a flood of names from one address must not fill the counters. The per-address limit follows the name typed, so a username's failures never show on its email address. |
| **A few confirmation emails per address an hour** (3, whoever asks) | Sign-up and address changes let anyone choose the address; Guardian must not be a way to flood an inbox. Over the limit nothing is sent and the answer stays the same. |
| **At most 2 back-channel deliveries per address at a time**, each token signed per attempt | An app that hangs would otherwise hold every worker and starve the healthy apps; a job that waited never carries an expired token. |
| **One catalogue of errors** (`internal/fault`) | Every failure people, apps or developers can meet is a reason with a stable code, a status and the words people read, so a situation reads the same on the sign-in pages, in the API and in the management UI. What developers need goes into the answer's `detail`; the cause of a server error only into the log. |
| **A trace id per request**, accepted from `traceparent` | One id ties together the answer (`X-Trace-Id`, `trace_id` in errors, the reference on error pages), every log line of the request, and the emails and back-channel logouts it queued (sent on as `traceparent`). A server error or a panic is logged once, with its cause, route and stack. No tracing backend is needed: the logs are searched for the id. |
| Graceful shutdown, `/healthz`, `/readyz`, bounded DB pool | Rolling deployments without dropped requests; Postgres connections stay bounded. |

## Packages and the path of a request

The backend is one binary (`backend/cmd/guardian`); everything else is under `backend/internal`:

| Package | What it holds |
|---|---|
| `server` | Starts everything: config, database, keys, background jobs, the public and internal routers, shutdown. |
| `oidc` | The OpenID Connect endpoints: `/authorize`, consent, `/token`, `/revoke`, `/userinfo`, `/logout`, discovery, keys. |
| `web` | The sign-in pages (server-rendered): sign-in, sign-up, password, two-factor, confirmation links. |
| `api` | The JSON API (`/api/v1`) the management UI and machine clients use; `api/openapi.yaml` describes it. |
| `internalapi` | `/metrics`, `/healthz`, `/readyz`, on a port only reachable in the cluster. |
| `account` | What happens to accounts whatever asks for it: sign-up, confirmation, re-authentication, requests for access, notifications. |
| `auth`, `passkey` | Passwords, TOTP, tokens and keys; passkeys (WebAuthn). |
| `store` | Every database read and write, the schema and its migrations, the background clean-up. |
| `httpx` | What every handler shares: middleware, sessions, CSRF, client address, errors and how they are answered and logged. |
| `fault` | The catalogue of errors (see Decisions). |
| `config`, `settings` | `config` reads the environment at start; `settings` holds them as one read-only snapshot, set once at start, that every package reads (`settings.Get()`). |
| `logout`, `mail`, `media`, `s3`, `backup`, `theme`, `tlspolicy`, `trace` | Back-channel logout delivery, email, pictures and their storage, backups, the theme, TLS settings, trace ids. |
| `testutil` | Helpers for tests only. |

A request to the public port passes, in this order:

1. **`Trace`**: gives the request its trace id (or takes it from `traceparent`); every log line after this carries it.
2. **`Metrics`**: counts the answer and its duration by route. A read (`GET`, `HEAD`, `OPTIONS`) whose caller went away before the answer is counted as **499**, not as a server error.
3. **`Recover`**: a panic becomes a logged 500 instead of a dropped connection.
4. **`HSTS`**, **`MaxBody`**: the security header; the 1 MiB body cap.
5. **`FinishChanges`**: a change (`POST`, `PUT`, `PATCH`, `DELETE`) is finished even if its caller goes away, because stopping halfway would leave it unclear what happened. A read is not: its context ends with the caller.
6. The route: `oidc`, `web` or `api`. The session is read from its cookie (`httpx`); a database error there answers 503, not "signed out".
7. **`store`**: reads use the request's context, so an abandoned read stops at the database (`pool(ctx)`); writes and transactions run without it, for the same reason as step 5. Every statement also has the database's own limits (`DB_STATEMENT_TIMEOUT`, 15 seconds; `DB_LOCK_TIMEOUT`, 5), and the HTTP server gives a request 30 seconds to be read and 30 to be answered.

Errors are answered through `httpx.Fail`/`LogProblem`: the reason from `fault` goes to the caller, the cause to the log, once, with the trace id. A read abandoned by its caller is logged at debug level only: nothing went wrong on Guardian's side.

The background clean-up (`store.StartMaintenance`) runs hourly, outside any request. Each of its deletes has its own statement limit (5 minutes) instead of the 15 seconds meant for requests, and every run logs one `clean-up done` line with what it removed.

## Load and when to worry

The steady load is refreshes: about `signed-in users × apps ÷ token lifetime` per second. 10,000 signed-in
users with one app each on the default 300 seconds is about 33 refreshes per second. Each refresh is a few
indexed reads and one signature (RS256, or the cheaper ES256 for apps set to it).

Watch `guardian_http_request_duration_seconds{route="/token"}`, `guardian_tokens_issued_total` and the
`guardian_db_*` pool gauges (all metrics: METRICS.md). If they become a problem, in this order: longer token lifetimes for apps that do
not need short ones, PgBouncer, a bigger Postgres. Do not read from replicas for refreshes: replication lag
would let revoked access through.

## Diagrams

### Topology

```mermaid
flowchart LR
  B[Browser] -->|HTTPS| I[Ingress / Gateway]
  subgraph K[Kubernetes cluster]
    I -->|"/ (exactly), /account, /admin, /_app"| F["Frontend pods<br/>(nginx, static files)"]
    I -->|everything else| P
    subgraph G[Guardian backend pods]
      P["public :3001<br/>OIDC, sign-in pages, /api/v1"]
      N["internal :3002<br/>metrics, probes"]
    end
    A[Apps] -->|"/token (refresh), /userinfo,<br/>machine API"| I
    G -->|back-channel logout| A
    M[Prometheus] -->|scrape /metrics| N
    P --> D[(Postgres)]
  end
```

Apps validate access tokens themselves against Guardian's public keys (`/jwks.json`), so they only call
Guardian to sign users in, to refresh, and optionally for userinfo or the machine API.

### Sign-in (single sign-on)

```mermaid
sequenceDiagram
  participant B as Browser
  participant A as App
  participant G as Guardian
  B->>A: open protected page
  A-->>B: redirect to /authorize (PKCE)
  B->>G: GET /authorize
  alt no session cookie
    G-->>B: sign-in page
    B->>G: POST /login (password, or a passkey)
    opt two-factor (account has it, or must)
      G-->>B: code or security key page
      B->>G: POST /mfa
    end
    G-->>B: session cookie, redirect back
  end
  opt temporary password set by an admin
    G-->>B: choose a new password first
  end
  Note over G: access rule: is the account in a group linked to the app?
  G-->>B: redirect to app with code
  B->>A: callback with code
  A->>G: POST /token (code, verifier, secret)
  G-->>A: ID token + access token (JWTs) + refresh token
  Note over B,G: 2nd app: session cookie exists, no password prompt
```

### A group change reaching an app

```mermaid
sequenceDiagram
  participant Ad as Admin
  participant G as Guardian
  participant D as Postgres
  participant A as App
  A->>A: verify access token locally on every request
  Ad->>G: DELETE /api/v1/groups/{group}/members/{account}
  G->>D: DELETE, COMMIT
  G-->>A: back-channel logout (if the app is linked to the group)
  Note over A: an app without back-channel logout keeps the old token until it expires
  A->>G: POST /token (refresh)
  G->>D: session, account, access rule, groups (live)
  G-->>A: new tokens without the group, or invalid_grant
```

### Signing out

```mermaid
sequenceDiagram
  participant B as Browser
  participant A as App
  participant G as Guardian
  participant O as Other apps
  B->>A: Sign out
  A-->>B: redirect to /logout (id_token_hint, post_logout_redirect_uri)
  B->>G: GET /logout
  G-->>B: "Sign out?" page
  B->>G: POST /logout
  Note over G: session ended, its refresh tokens stop working at once
  G-)O: back-channel logout token to every app the session used (that has a URI)
  G-->>B: redirect to post_logout_redirect_uri
  O->>G: POST /token (refresh) without back-channel logout
  G-->>O: invalid_grant: the app treats it as signed out
```

### Two-factor for one sign-in (`acr_values`)

```mermaid
sequenceDiagram
  participant B as Browser
  participant A as App
  participant G as Guardian
  B->>A: delete something important
  A-->>B: redirect to /authorize with acr_values=mfa (and max_age=0 for a fresh password)
  B->>G: GET /authorize
  alt the session passed two-factor
    G-->>B: redirect with code
  else it did not
    G-->>B: code or security key page (or set two-factor up)
    B->>G: POST /mfa
    G-->>B: redirect with code
  end
  A->>G: POST /token
  G-->>A: ID token with acr "mfa"
  Note over A: the app checks acr itself before going ahead
```

### Machine API

```mermaid
sequenceDiagram
  participant A as App backend
  participant G as Guardian
  A->>G: POST /token (client_credentials, client id and secret)
  G-->>A: access token for Guardian itself (audience = issuer)
  A->>G: GET /api/v1/apps/self/groups (Bearer token)
  G-->>A: the app's linked groups
  A->>G: GET /api/v1/apps/self/groups/{key}/members
  G-->>A: their members (only accounts in the app's groups)
  Note over A,G: read-only, turned on per app by a Guardian admin
```

### Data model (main tables)

```mermaid
erDiagram
  ACCOUNT ||--o{ GROUP_MEMBER : "is in"
  USER_GROUP ||--o{ GROUP_MEMBER : has
  USER_GROUP |o--o{ USER_GROUP : "owns (owner group)"
  APP ||--o{ APP_GROUP : "is told about"
  USER_GROUP ||--o{ APP_GROUP : "linked to"
  APP |o--o{ USER_GROUP : "binds (single-app)"
  ACCOUNT ||--o{ SESSION : "signs in"
  SESSION ||--o{ REFRESH_TOKEN : "ends with"
  APP ||--o{ REFRESH_TOKEN : holds
  SESSION ||--o{ SESSION_APP : "used by"
  APP ||--o{ APP_USER : "was used by"
```

## Kubernetes notes

The Helm chart (`charts/guardian`, `docs/INSTALL.md`) creates these. The shape matters more than the details:

- The ingress or Gateway points only at port 3001. Port 3002 is exposed by a separate ClusterIP Service.
- NetworkPolicies (on by default) let anything reach 3001, or only `networkPolicy.publicFrom` when it is set
  (apps inside the cluster call it too); only this namespace and `networkPolicy.metricsFrom` reach 3002; only
  Guardian's own pods (the backend, its migrations, backups) reach the bundled Postgres.
- Each backend pod first runs `guardian migrate` in an init container, as the migration role, under a lock
  so replicas take turns; the backend then runs as its own role, which can read and write rows but not
  change the schema.
- Every replica is the same; nothing is stored per pod or per cluster.
