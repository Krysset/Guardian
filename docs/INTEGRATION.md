# Integrating an app with Guardian

Guardian is a standard OpenID Connect provider. Use any OIDC library, ask for the `groups` scope, and map
groups to your own permissions. Your app checks access tokens by itself; it does not call Guardian on every
request.

A worked example: `backend/sampleapp` is a small app written from this page alone (Go, standard library and a
JWT library): sign-in with PKCE, groups to permissions, its own API checking access tokens, refresh,
back-channel logout, two-factor for one action, and sign-out. The local stack runs it
(`docs/LOCAL-SAMPLEAPP.md`) and the end-to-end tests drive it against Guardian.

## 1. Register the app (once, as a Guardian administrator)

```
POST /api/v1/apps                (administrator session, JSON; see docs/openapi.yaml)
{
  "name": "billing",
  "pretty_name": "Billing",
  "description": "Invoices",
  "redirect_uris": ["https://billing.example.com/auth/callback"],
  "post_logout_redirect_uris": ["https://billing.example.com/"],
  "backchannel_logout_uris": ["https://billing.example.com/auth/backchannel-logout"], // optional, recommended
  "access_token_ttl_seconds": 300,                                                    // optional, see below
  "scopes": ["openid", "profile", "email", "groups"],
  "access_rule": "groups",                                                            // or "anyone"
  "group_ids": ["<id of billing-users>", "<id of billing-approvers>"]
}
```

The answer contains `client_id` and, once, `client_secret`. Keep both in a Kubernetes Secret. For a scripted
setup, `guardian apps create --file app.json` registers the same body from the command line
(`docs/INSTALL.md`, "First sign-in").

- **`access_rule`:** with `groups` (the default) only members of a linked group can sign in to the app;
  Guardian refuses everyone else before your app sees them. With `anyone` every account can sign in.
- **`require_mfa`:** `true` makes signing in to your app need two-factor. Guardian asks for the code, or walks
  the user through setting up an authenticator app, before your app gets a code. The `amr` claim then holds
  `otp`. Change it with `PATCH /api/v1/apps/{id}`.
- **`group_ids`:** the groups your app is told about. Your app never sees any other group a user is in.
  Change both later with `PUT /api/v1/apps/{id}/access` (`{"access_rule", "group_ids"}`).
- Groups are managed under `/api/v1/groups`. A group's `key` (for example `billing-approvers`) never changes;
  that is the value your app receives.
- A group made only for your app can be a **single-app group**: create it with `"bound_app_id": "<app id>"`, or
  bind it later with `POST /api/v1/groups/{id}/bind`. It is then linked to your app and can never be linked to
  any other, so it can never grant access elsewhere.
- The secret can be rotated with `POST /api/v1/apps/{id}/secret`. Pass `{"grace_seconds": 3600}` to keep the
  old secret working for an hour while you roll out the new one.
- **`backchannel_logout_uris`:** up to 10 addresses, all told of every logout, for several servers that share
  one app. Only Guardian admins set them.

### Apps without a secret (native and browser apps)

An app that cannot keep a secret (a phone or desktop app, or a browser app without a server of its own)
registers with `"client_type": "public"`. It has no `client_secret`; it identifies itself with `client_id`
alone (`token_endpoint_auth_method: none`), and PKCE with `S256` is required.

- **Redirect URIs (RFC 8252):** a loopback IP address over http, `http://127.0.0.1/callback` or
  `http://[::1]/callback`, matches **on any port**, so a desktop app can listen on whichever port is free.
  `localhost` matches only exactly. A private-use scheme in reverse domain form, such as
  `com.example.app:/callback`, works for apps on a phone; a scheme without a dot (`app://callback`) is
  refused, since two apps could claim it. Claimed `https` links (universal links) work as usual. (Apps with a
  secret match loopback addresses exactly, port included.)
- **A click on every native sign-in:** any program on the device can listen on a loopback port, and any app
  can claim a scheme, so Guardian cannot tell which app gets the code (RFC 8252 §8.6). With a loopback or
  custom-scheme redirect, the sign-in page asks "Continue to <app>?" and shows where the sign-in continues,
  even when the user is signed in and the app skips consent. `prompt=none` answers `interaction_required`.
  A claimed `https` link is tied to the app's domain, so it is not asked: use one where the platform allows.
- **Refresh tokens:** `"refresh_mode": "rotating"` (the default) or `"none"`; see section 4.
- **Browser apps** call discovery, `/jwks.json`, `/token`, `/userinfo` and `/revoke` directly: Guardian answers
  them with CORS for any origin that is the origin of one of the app's redirect URIs (any origin for
  discovery and the JWKS). Cookies are never sent or allowed. Keep tokens in memory, not in `localStorage`.

## 2. Sign users in

Use your OIDC library with:

- discovery URL `https://<guardian>/.well-known/openid-configuration`;
- the authorization code flow with PKCE (required by default; a Guardian administrator can turn it off for an
  app with a secret whose library cannot send it; a sign-in without PKCE must then send a `nonce`, or it is
  refused);
- scopes `openid profile email groups`.

The token response holds:

| Token | What it is | Lifetime |
|---|---|---|
| `id_token` | Who the user is: `sub`, profile claims, `groups`, `sid`, `amr`, `acr`. For your login code. | `access_token_ttl_seconds` |
| `access_token` | A signed JWT (`typ: at+jwt`, RFC 9068) with `sub`, `aud`, `client_id`, `scope`, `sid`, `amr`, `acr` and `groups`. No profile data. Send it to your own APIs. | `access_token_ttl_seconds` |
| `refresh_token` | Gets new tokens. With a client secret it stays the same until the user's Guardian session ends; without one it is replaced at every refresh (section 4). | the session |

An app with a server keeps tokens on its server, never in the browser. Give the app a host of its own
(`billing.example.com`), never Guardian's host on another port or path: browsers share cookies between ports
of one host, so Guardian's session cookie would reach the app, and the two would count as the same site.

### When the user turns back

The redirect carries `error=access_denied` when the user chooses Deny on the consent page, Cancel on the
"Continue to <app>?" page, or "Back to <app>" on the no-access page (a signed-in user with no group that gives
them your app). Show your own page for it, such as "You need access to use this app", rather than an error.

### A fresh sign-in

`prompt=login`, or `max_age=N` when the session signed in more than N seconds ago, makes Guardian show the
sign-in form even though the user is signed in: they type their password again (and pass two-factor if the
app or the request asks for it). `prompt=none` with either answers `login_required`. The ID token carries
`auth_time`; **check it** against what you asked for rather than trusting that the form was shown.

### Silent renewal

`prompt=none` returns a code for whoever holds the Guardian session in that browser, or `login_required`.
Send your last ID token as `id_token_hint`: if the session now belongs to someone else (a shared browser
after switching accounts), the answer is `login_required` instead of that other person's code. Either way,
**compare `sub`** in the new ID token with the user you had.

Requests go to `/authorize` as a GET, or as a form POST (answered with a redirect to the same GET). Request
objects (`request`, `request_uri`) are refused, not ignored.

### Expecting someone, or a new account

- `login_hint=<username or email>`: the sign-in page fills it in. If someone else is signed in, Guardian asks
  whether to continue as them or sign out and sign in as the one expected; with `prompt=none` it answers
  `login_required` instead. Continuing as them drops the hint: check `sub` in what comes back (see
  "Identify users by `sub`" below) rather than assume it is the one you hinted.
- `prompt=create`: the sign-up page instead of the sign-in page, then back to your app signed in with the new
  account (after confirming the email address, when that is required). Someone signed in is asked first. It
  cannot be combined with `none`.

### The answer as a form POST

With `response_mode=form_post`, Guardian answers with a page that posts `code`, `state` and `iss` (or
`error`) to your redirect URI, instead of a redirect with them in the URL: the code stays out of the
browser's history, `Referer` headers and your access logs. Your callback must accept a POST. The post comes
from Guardian's origin, so a session cookie of yours with `SameSite=Lax` or `Strict` is not sent with it:
keep the sign-in state (`state`, the PKCE verifier) in a cookie with `SameSite=None; Secure`, or check it
after the callback redirects within your own site. The redirect URI must be an `https://` (or `http://`)
address: a native app's own scheme cannot receive a POST, so `form_post` is refused for it. Other response
modes are refused.

### Two-factor for one sign-in

To require two-factor for every sign-in, an administrator turns on **Require two-factor** for the app. To
require it only sometimes, for example before deleting something, send the user through a sign-in with
`acr_values=mfa`:

- If their Guardian session already passed two-factor (a code, a security key or a passkey), they come
  straight back. If not, Guardian asks for it first, or has them set it up.
- The tokens carry `acr`: `mfa` when the session passed two-factor, `password` when it did not. **Check
  `acr` in the ID token** rather than trusting that the redirect happened.
- Add `max_age=0` to also make them type their password again ("confirm it's you, right now"), then check
  that `auth_time` in the ID token is no older than when you sent them (allow a few seconds of clock skew).
  Without that check, an old two-factor session counts as "now". The sample app does both
  (`backend/sampleapp/flows.go`, deleting all notes).
- With `prompt=none`, a session without two-factor gets `interaction_required` back.

Other `acr_values` are accepted and ignored. The supported values are in discovery
(`acr_values_supported`).

## 3. Check access tokens yourself

Validate every access token locally: signature against Guardian's JWKS (`jwks_uri`; RS256, or the
algorithm your app is set to), `iss`, `aud` (your `client_id`), `exp`, and the header `typ` must be `at+jwt`. Every JWT library does this. Then read
`groups` and decide what the user may do.

**Post-quantum tokens.** An app can be set to ML-DSA-87 (CNSA 2.0), as RFC 9964 defines it for JOSE: the header
`alg` is `ML-DSA-87`, and the JWKS key has `"kty": "AKP"`, `"alg": "ML-DSA-87"` and `pub`, the public key
encoded as FIPS 204 does (base64url). The signature is ML-DSA over the JWS signing input, with an empty
context. Check that your library supports it before you switch (Go 1.27's `crypto/mldsa` verifies it in a few
lines). Tokens are about 6.7 KB: send the access token in the `Authorization` header (most servers allow 8 KB
per header), not in a cookie, which is limited to 4 KB.

### Asking Guardian whether a token is still good

A token you checked yourself stays valid until it expires, even if the user signed out, was disabled or
lost access meanwhile. When that matters (before something hard to undo, or for a long-lived token), an app
with a secret can ask: `POST /introspect` with `token=<access or refresh token>` and its client credentials
(RFC 7662). Guardian decides from live data, as at a refresh:

- `{"active": true, "token_type": "access_token", "sub", "client_id", "scope", "sid", "aud", "exp", "iat",
  "iss"}` while the sign-in lasts, the account is active, it may still use the app and the scopes still
  hold (`scope` is what holds now). A refresh token answers the same without `exp` and `aud`.
- `{"active": false}` otherwise, and for any token not issued to your app: you learn nothing about other
  apps' tokens.
- Your app's own `client_credentials` token is active while it has not expired and the app may still use
  the machine API.

It costs a call to Guardian, so do not do it on every request: that is what checking tokens yourself is
for. Apps without a secret cannot introspect; `/userinfo` with the access token answers the same question
for them.

Identify users by `sub`. Never by username or email: both can change, and a freed username can be taken by
someone else.

## 4. Refresh, and what a refresh means

Refresh before the access token expires: `grant_type=refresh_token` with your client credentials.

Every refresh is checked against live data: the user's session, the account, your app, the access rule,
"Require two-factor", the user's groups, and the scopes your app still has (and, unless it is first-party,
that the user still agrees to). So **group changes, logout, disabled accounts and changes to your app reach
it at its next refresh**, within `access_token_ttl_seconds`. Each refresh returns a new access token and a
new ID token with the current groups and profile; `scope` in the answer says which scopes it covers, which
can be fewer than at sign-in.

An authorization code works once. If it comes back after it was redeemed, someone else has it: Guardian
revokes the refresh token it gave (and, without a secret, the whole chain) and answers `400 invalid_grant`.

How to react to a failed refresh:

- **`400 invalid_grant`:** the user is signed out, disabled or no longer allowed into your app. End your
  session for them.
- **A network error or a 5xx:** Guardian is unreachable. Keep the user signed in and retry for about one
  more token lifetime, so a Guardian restart does not sign everyone out of every app.

**With a client secret,** the refresh token does not change. Several replicas of your app, or a retry after a
lost answer, can use it at the same time.

**Without one** (`refresh_mode: rotating`), every refresh answers with a new `refresh_token`, and the one you
sent is replaced:

- Save the new one before you use the new access token, in the platform's secure storage (the Keychain on
  iOS, for example).
- If the answer is lost, **retry at once with the old one**: for `REFRESH_REUSE_GRACE` (30 seconds by default)
  it gives back the same new token. Two refreshes at once, say an app and its widget, get the same one too.
- An old one used after that, however much later while the user's Guardian session lasts, means someone
  else has a copy: Guardian ends every token of that sign-in, yours
  included, and answers `400 invalid_grant`. Sign the user in again. They notice, which is the point.
- The chain never outlives the user's Guardian session, and logout, disabling and group changes end it at the
  next refresh as above.

`GET /userinfo` with an access token also checks live data, as a refresh does, and returns the current
claims and groups: lost access, "Require two-factor" switched on or withdrawn consent answer `401`, and a
scope taken from your app drops its claims. It is useful when you want to know "right now", but it is a
call to Guardian, so do not use it on every request.

## 5. Logout

- Users sign out at Guardian (`/logout`), or your app sends them to `end_session_endpoint` with
  `id_token_hint`.
- **Back-channel logout (recommended):** register `backchannel_logout_uris`. Guardian POSTs a signed
  `logout_token` (`typ: logout+jwt`) with the user's `sub` and `sid` when the session ends, when the account
  is deleted, and when the user leaves a group linked to your app. Verify it with your OIDC library and drop
  your session for that `sid`. This makes those changes immediate for your app instead of waiting for the
  next refresh.
- To end only your own refresh token, for example when the user signs out of your app alone, call
  `POST /revoke` (RFC 7009) with `token=<refresh token>` and your client credentials, or `client_id` alone
  for an app without a secret. A rotating token ends its whole chain.

## Reading groups and users without a signed-in user (machine API)

Sometimes an app needs to know about users who are not signed in right now, for example to show "who can
approve invoices". For that an app with a secret can use Guardian's read-only machine API.

1. An administrator turns it on: `PUT /api/v1/apps/{id}/access` with `"machine_api": true` (together with
   the app's `access_rule` and `group_ids`).
2. The app gets a token for itself: `POST /token` with `grant_type=client_credentials` and its client
   credentials. The token's audience is Guardian, it has no user, and it lives `access_token_ttl_seconds`.
   Get a new one when it expires; there is no refresh token.
3. The app calls, with `Authorization: Bearer <token>`:

| Endpoint | Returns |
|---|---|
| `GET /api/v1/apps/self` | The app's own name, client id, access rule and scopes. |
| `GET /api/v1/apps/self/groups` | The groups linked to the app, with `key`, `display_name`, `description` and `member_count`. |
| `GET /api/v1/apps/self/groups/{key}/members` | The active members of one linked group. |
| `GET /api/v1/apps/self/users/{sub}` | One account, by `sub`. |

Lists come as `{"items": [...]}`, and errors as `{"error": "<code>", "message": "<text>"}` (`invalid_token`
for a bad or expired token, `not_found` for anything the app may not see). `docs/openapi.yaml` describes
every field.

What an app can see:

- **Groups:** only those linked to it. Any other group answers 404.
- **Accounts:** members of its linked groups, and accounts that have signed in to it. Any other account
  answers 404, exactly like an account that does not exist.
- **Claims:** for everyone it lists, `sub`, `preferred_username`, `name` (the display name) and `groups`
  (only linked groups, if the app may use the `groups` scope): who the person is. The rest of what the app's
  scopes allow (email, the rest of the profile) only with the person's permission: a first-party app once
  they have signed in to it, any other app for the scopes they consented to. People who never did show the
  basics alone. If your app needs the email of members who have not signed in yet (to invite or notify
  them), a Guardian admin can give it **member details**; it then gets what its scopes allow for everyone
  it lists.
- **Disabled and unconfirmed accounts** are never listed.

Turning machine access off, or disabling the app, stops the app's existing tokens at once. A user's access
token is never accepted here.

## Choosing `access_token_ttl_seconds`

It is how stale your app's view of a user can get, if your app does not implement back-channel logout.

- Default: 300 seconds (5 minutes). Minimum: 15. Maximum: 86400.
- 60 seconds or more is recommended: clocks differ a little, and your JWT library adds its own leeway.
- An admin panel or anything sensitive: 60 seconds. Ordinary apps: the default.

## Apps that do not refresh

Some off-the-shelf apps read the ID token once at sign-in and then keep their own session. Group changes
reach such an app only when its own session ends or when it receives a back-channel logout. Check how the app
behaves when you connect it.

## Off-the-shelf apps

- **Email may be missing.** Email is optional in Guardian, and the `email` claim is left out when an account
  has none. Apps that insist on an email need a fallback, for example `<sub>@guardian.invalid`.
- **Usernames may clash** with an app's own built-in accounts (many apps have an `admin`). Rename the app's
  local account, or match users on `sub` where the app allows it.
- **Grafana** works with its generic OAuth provider. `docker-compose.yml` and `docs/LOCAL-GRAFANA.md` have a
  tested configuration: PKCE, roles from the `groups` claim, the email fallback above, and sign-out through
  Guardian. Grafana does not support back-channel logout.
- **SonarQube** (self-hosted) cannot sign in with OIDC since its 25.x versions. Put a proxy in front, as
  below. `docker-compose.yml` and `docs/LOCAL-SONARQUBE.md` have a configuration with oauth2-proxy and
  SonarQube's HTTP header sign-in.

## Apps without OIDC: a proxy in front

An app that can take its user from HTTP headers (SonarQube, many internal tools) can sit behind
[oauth2-proxy](https://oauth2-proxy.github.io/oauth2-proxy/), which is an ordinary confidential Guardian app:

- Register the proxy as the app, with its callback (`https://<app>/oauth2/callback`) as the redirect URI, and
  link the app's groups to it as usual. Use PKCE (`--code-challenge-method=S256`).
- The proxy refreshes through Guardian every `--cookie-refresh`. That refresh is when group changes arrive and
  when lost access is noticed (Guardian refuses the refresh and the proxy ends the session), so it is the
  app's staleness bound: set it at or below the app's `access_token_ttl_seconds`. The proxy does not take
  back-channel logout.
- The app must be reachable **only** through the proxy, and the proxy must set the user headers itself: the
  app trusts them without checking.
- The proxy's `/oauth2/sign_out?rd=<Guardian>/logout` signs out of both; the app's own "Log out" usually only
  ends the app's session, and the proxy signs the user straight back in.

## Errors and references

Every error from `/api/v1` has the same body:

```json
{"error": "invalid_request", "message": "Some of what was sent is not valid. Check it and try again.",
 "detail": "limit must be a whole number from 1 to 200", "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736"}
```

- **`error`** is the code to branch on. The list is `backend/internal/fault/catalogue.go`.
- **`message`** is for people, in plain words; show it as it is. One situation always has the same message.
- **`detail`**, when there is more to say, is for you: what exactly was wrong with the request.
- **`trace_id`** is the request's trace id, also in the `X-Trace-Id` header of every answer, errors or not.
  Guardian's log lines for the request carry it, so it is what to give a Guardian administrator about a
  `server_error`. The OIDC endpoints' errors (`/token`, `/revoke`, `/introspect`) carry it too, and a
  `server_error`'s `error_description` names it.

**Tracing across your app and Guardian.** Send a W3C `traceparent` header and Guardian records its trace id
beside its own: every request gets a trace id of Guardian's (the `trace_id` above, which is what to quote),
and its log lines also carry yours as `caller_trace_id`, so either finds them. Guardian keeps its own because
anyone can send a `traceparent`, and a chosen id must not mix someone's requests into another's trace. Back-channel logouts arrive with a
`traceparent` that continues the trace of the request that ended the session (a sign-out, a removal from a
group): log it, and both sides of a logout can be found together. The sample app does both
(`backend/sampleapp`).

**A broken sign-in link.** When `/authorize` cannot send the browser back to your app (an unknown
`client_id`, a `redirect_uri` that is not registered), Guardian shows its "The sign-in link is broken" page.
Its "Details for the app's developers" names the app and says what was wrong, without repeating the address
that was sent (a broken link could otherwise put any text on Guardian's page); the reference finds the
request, with that address, in Guardian's logs.

## What Guardian does not decide

Guardian knows who a user is and which of your app's groups they are in. Rules about individual records
("may this user open invoice 42?") belong in your app.
