# The sample app in the local stack

`docker compose up --build` also starts a small notes app at http://localhost:3007 that signs in through
Guardian. It is written from `docs/INTEGRATION.md` alone (`backend/sampleapp`, standard library and a JWT
library, nothing of Guardian's), so it shows what an app has to do, and it gives you an app to click through
while you work on Guardian. The end-to-end tests run the same code against Guardian
(`backend/e2e/sampleapp_test.go`).

Everything here is for local development only.

## How it is set up

- **Registered automatically.** `sampleapp-register` runs `guardian apps create` with
  `docker/sampleapp.json` at every start. The first start makes the app `sampleapp` and its two single-app
  groups, and writes the client id and secret into the `sampleapp-credentials` volume; later starts find
  the app and change nothing. `docker compose down -v` forgets both, and the next start registers again.
- **Shares the backend's network.** For the app, as for the browser, Guardian is http://localhost:3001, and
  Guardian reaches the app's back-channel logout at http://localhost:3007 (Guardian accepts plain http only on
  localhost). That is why port 3007 is published on the backend service. If you recreate only the backend
  (`docker compose up -d --build backend`), restart the sample app too.
- **Access tokens live 60 seconds**, so refreshes, and the group changes they bring, come quickly.

## Try it

1. Start the stack and sign in at http://localhost:3001 as `admin` (see the top of `docker-compose.yml`).
2. In the admin area, open **Groups**, then **Sample writers**, and add yourself. (Only members of the
   app's groups may sign in: try http://localhost:3007 before this step to see Guardian refuse.)
3. Open http://localhost:3007 and **Sign in with Guardian**. Allow the app on the consent page. The page
   shows your groups and what they let you do.

What to look at:

| Feature | How to see it |
|---|---|
| Groups to permissions | **Sample readers** may read notes; **Sample writers** may also write and delete them. Move yourself between the groups: the app's page follows within a minute (at its next refresh). |
| Back-channel logout | Sign out at Guardian (http://localhost:3001), or remove yourself from the app's groups: the app's session ends at once. `docker compose logs sampleapp` shows `back-channel logout`. |
| Two-factor for one action | **Delete every note** sends you through Guardian with `acr_values=mfa`. A session that already passed two-factor comes straight back; the app checks `acr` in the ID token, and asks again after five minutes. |
| Its own API | `GET` and `POST /api/notes` with `Authorization: Bearer <access token>`. The app checks the token against Guardian's JWKS itself; its pages read the notes with the session's access token through the same check. The end-to-end tests call the API with good and bad tokens. |
| Sign-out | **Sign out** ends the app's session and the Guardian session (`end_session_endpoint` with `id_token_hint`), then comes back to the app. |

The notes are kept in memory: restarting the app empties them. What is hard to do by hand (Guardian being
unreachable during a refresh, forged and replayed tokens) is in the end-to-end tests.

## Configuration

`backend/cmd/sampleapp` reads `GUARDIAN_URL`, `APP_URL`, `LISTEN`, `CLIENT_ID` and `CLIENT_SECRET` (or
`CREDENTIALS_FILE`), `READER_GROUP` and `WRITER_GROUP`; the comment at the top of its `main.go` has the
defaults. Redirect URIs must match exactly, so running a second copy elsewhere (say `go run ./cmd/sampleapp`
on port 3009) needs its own registration: copy `docker/sampleapp.json`, change the name, the port and the
group keys, and register it with `guardian apps create`.
