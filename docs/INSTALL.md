# Installing Guardian in Kubernetes

The Helm chart is in `charts/guardian`. It works with plain Helm and with Argo CD. It installs the backend, the
management UI, a bundled or external Postgres, and an HTTPRoute or Ingress; optionally email, autoscaling,
NetworkPolicies, a ServiceMonitor and scheduled backups.

Until 1.0 all data is test data: a new release may need a fresh database (see "Upgrades" below).

## 1. Get the image

**From a release.** Each release tag (`vX.Y.Z`) publishes the backend and frontend images for amd64 and
arm64, and the chart:

```
ghcr.io/krysset/guardian-backend:X.Y.Z
ghcr.io/krysset/guardian-frontend:X.Y.Z
helm install guardian oci://ghcr.io/krysset/charts/guardian --version X.Y.Z ...
```

GitHub makes new packages private. Make both packages public once (the package's settings on GitHub), or
create a pull secret in the namespace and list it in `imagePullSecrets`.

**Your own build.** Build both images and push them to your registry:

```
docker build --build-arg VERSION=0.5.0 -t registry.example.com/guardian-backend:0.5.0 backend
docker build -t registry.example.com/guardian-frontend:0.5.0 frontend
docker push registry.example.com/guardian-backend:0.5.0
docker push registry.example.com/guardian-frontend:0.5.0
```

To try both images together before there is a cluster, `docker compose --profile ui up --build` serves them at
http://localhost:3008 behind a gateway that routes like the chart.

`guardian version` prints the version the image was built with, and `/metrics` shows it as
`guardian_build_info{version}`. If the registry needs credentials, create a pull secret in the namespace and list
it in `imagePullSecrets`.

### Making a release

Push a tag: `git tag v0.5.0 && git push origin v0.5.0`. The `release` workflow runs every check, publishes the
image and the chart with that version (the chart's `version` and `appVersion` are set from the tag), and
creates a GitHub release with generated notes. A tag with a suffix (`v0.5.0-rc.1`) is a prerelease and does not
move the image's `latest` tag.

## 2. Create the Secret

The chart creates no secrets. Create one Secret before installing (fill it from your password manager; the names
below are the chart's defaults). Each key is set with the thing that uses it (the "Set by" column) and read from
`secrets.existingSecret`, unless `database.passwordSecret` or `config.mail.passwordSecret` names another Secret,
for example one your database operator keeps. The chart does not check the keys: a missing one stops the pod that needs it,
with "couldn't find key" in `kubectl describe pod`.

| Key | Set by | What it is |
|---|---|---|
| `key-encryption-keys` | `secrets.keys.keyEncryptionKeys` | The encryption keyring: `k1:` followed by 32 random bytes in base64 (`openssl rand -base64 32`). Encrypts Guardian's signing keys and authenticator-app secrets in the database. **If a key is lost, what it encrypted is lost**: keep the keyring with your backups. See "Keys" for rotating it. |
| `admin-initial-password` | `secrets.keys.adminInitialPassword` | The first password of the built-in `admin` account. It must be changed at the first sign-in. |
| `db-password` | `database.passwordKey` | The password of Guardian's database role (`guardian`). With the bundled Postgres it is set on the first start; changing it later is a manual step (`ALTER ROLE`, then update the Secret). |
| `db-migration-password` | `database.migrationPasswordKey` | The password of the role that runs migrations (`guardian_migrate`); with the bundled Postgres it is made on the first start. Not needed with an external database whose one role does both. |
| `postgres-password` | `database.bundled.superuserPasswordKey` | Bundled Postgres: the password of Postgres' own superuser, `postgres`. It can only connect from inside the Postgres pod (`kubectl -n auth exec guardian-postgres-0 -- psql -U postgres`), never over the network. |
| `smtp-password` | `config.mail.passwordKey` | Only with email and an SMTP user (`config.mail.username`): the SMTP password. |

```
kubectl create namespace auth
kubectl -n auth create secret generic guardian \
  --from-literal=key-encryption-keys="k1:$(openssl rand -base64 32)" \
  --from-literal=admin-initial-password='<a long password>' \
  --from-literal=db-password="$(openssl rand -base64 30)" \
  --from-literal=db-migration-password="$(openssl rand -base64 30)" \
  --from-literal=postgres-password="$(openssl rand -base64 30)"
```

Guardian uses two database roles, neither a superuser. `guardian_migrate` owns the database and its tables and
runs the migrations, in an init container of each backend pod before Guardian starts; it then grants
`guardian`, Guardian's own role, what it needs: reading and writing rows, emptying tables (a restore does) and
using sequences. So even a database bug in Guardian could not create, change or drop a table, nor reach the
database server. With the bundled Postgres both roles are made when the database is first created; changing
names or passwords later is a manual step (`ALTER ROLE`).

With an external Postgres, the password can live in its own Secret: set `database.passwordSecret` and
`database.passwordKey`.

## 3. Choose the values

A staging setup with the bundled Postgres behind a Gateway API HTTPRoute:

```yaml
issuerURL: https://auth.example.com      # the OIDC issuer: never change it once apps are connected
secrets:
  existingSecret: guardian
httpRoute:
  enabled: true
  parentRefs:
    - name: main-gateway                 # your existing Gateway; the chart never creates one
      namespace: gateway-system
      sectionName: https
proxies:
  hops: 1                                # one proxy (the gateway) appends to X-Forwarded-For
  trusted: ["192.168.1.10"]              # the gateway's own address (never the whole pod network)
config:
  mail:                                  # leave out to run without email
    host: smtp.example.com
    username: guardian                   # the password is the Secret's smtp-password (config.mail.passwordKey)
    from: no-reply@example.com           # only the address: emails go out in the name of theme.title
backend:
  image:
    repository: ghcr.io/krysset/guardian-backend   # the tag defaults to the chart's version
frontend:
  image:
    repository: ghcr.io/krysset/guardian-frontend
```

`values.yaml` follows the same order and shows every setting with Guardian's own default; the chart refuses a
value it does not know, so a misspelt or moved setting fails the install instead of being ignored.

- `issuerURL` must be `https://`: Guardian refuses to start with an `http://` issuer unless the host is this machine (`localhost`), or `config.extraEnv.ALLOW_INSECURE_ISSUER` is `"true"` for a test network. It also turns on secure cookies.
- Security keys and passkeys belong to the issuer's host name: moving Guardian to another host name means
  everyone adds their keys again (the authenticator app and recovery codes keep working).
- `proxies.hops` must match the number of proxies in front of Guardian, or rate limits see the proxy's
  address instead of the user's.
- `proxies.trusted` lists the addresses (single IPs or CIDR ranges) your proxies connect from. Guardian
  believes `X-Forwarded-For` only from them; from anywhere else it uses the connecting address. Left empty,
  any pod that can reach Guardian could claim any address and dodge the rate limits, and Guardian logs a
  warning at startup.
- `config.loginLimits` adjusts the sign-in limits: `window` (default `15m`, at most `24h`; the limits look back
  one window from now, not per fixed period), `perAccountAndIP` (failures for one
  account from one address, default 5) and `perIP` (failures from one address in total, default 50). Raise
  `perIP` if many people share one address, such as an office behind NAT. Accounts are never locked.
- `config.auditRetention` is how long audit entries are kept (default `4392h`, about 6 months; at least `24h`).
  Older entries are deleted every hour, and so are single-app groups whose app was deleted longer ago than this.
  The deletion log is never pruned: restores need it to keep erased accounts erased.
- The routes send exactly `/`, and `/account`, `/admin` and `/_app` with everything under them, to the
  management UI, and everything else to the backend. With `frontend.enabled: false` the backend's simple Home
  is served at `/` instead.
- For a standard Ingress instead, set `ingress.enabled: true` and `ingress.className` (for example `traefik`).
- `config.mail` turns email on (confirmation and reset links, security notices). Without it, sign-up has no
  email field and only administrators reset passwords. `config.accounts.requireEmail: true` makes an address
  mandatory. The SMTP password is read from `config.mail.passwordSecret` (default: `secrets.existingSecret`)
  under `config.mail.passwordKey`.
- `config.accounts.requireTwoFactorForRoles` (default `true`): administrators, group owners and app admins must use two-factor.
  They set it up at their first sign-in, and their rights work only in a session that passed it. `false`
  lets those without a second factor use their rights with a password alone, for example on a small
  installation where every administrator is trusted to choose; anyone who has a second factor is still
  asked for it at every sign-in. Guardian does not warn about it: the metric
  `guardian_admins_without_second_factor` shows how many administrators go without.
- `backend.migrate.resources`: the init container that applies pending migrations before the backend starts in
  each pod (replicas take turns under a lock; with nothing to apply it takes a moment).
- `backend.autoscaling.enabled` scales the backend on CPU. Keep `maxReplicas` times `database.maxConnsPerPod`
  below Postgres' `max_connections`.
- `database.timeouts` bound each statement of a request (`statement`, 15s), each wait for a lock (`lock`, 5s)
  and a transaction left idle (`idleInTransaction`, 1m), so a held lock or a slow query fails that request
  instead of holding the pod's few connections until every request waits. `0s` is no limit. Migrations,
  backups, restores and the other `guardian` commands only bound lock waits (30s).
- `backend.spreadAcrossNodes` and `frontend.spreadAcrossNodes` (default `ScheduleAnyway`) ask Kubernetes to put
  the replicas on different nodes, so one node going down does not take them all; `DoNotSchedule` requires
  it (a replica then waits for a free node), `""` turns it off, and `topologySpreadConstraints` replaces it
  with your own.
- `config.extraEnv` sets what Guardian reads that the chart has no value for (such as
  `ALLOW_INSECURE_ISSUER`). A variable the chart sets itself is refused: set its value instead.
- `networkPolicy` (on by default) lets anything reach the public port and the UI, only this namespace and
  `networkPolicy.metricsFrom` reach `/metrics`, and only Guardian's own pods reach the bundled Postgres.
- `serviceMonitor.enabled` adds a Prometheus Operator ServiceMonitor; set `serviceMonitor.labels` to what your
  Prometheus selects.
- `backup.local` and `backup.s3` schedule backups, to a volume and to S3-compatible stores (see "Scheduled
  backups" below).
- The bundled Postgres speaks TLS 1.3 only, and accepts connections from outside its pod only over TLS;
  Guardian checks its certificate and host name (`verify-full`), and the two agree on a post-quantum key
  exchange (Postgres 18 or newer; see `docs/CRYPTOGRAPHY.md`). `database.bundled.tls.mode`:
  - `generate` (default): the chart makes a certificate authority and server certificate (ten years) in the
    Secret `<release>-postgres-tls` and keeps them across upgrades. Any `helm upgrade` in their last year
    renews both and restarts Postgres and Guardian with them. Nothing to look after. It needs the chart
    installed with `helm install` or `helm upgrade`: tools that render with `helm template` (Argo CD, some
    Flux setups) cannot read the existing Secret and would make new certificates on every sync; use
    `secret` there.
  - `secret`: your own Secret (`tls.secretName`), with `ca.crt`, `tls.crt` and `tls.key` for the host names
    `<release>-postgres` and `<release>-postgres.<namespace>.svc`; for example one cert-manager keeps from a
    CA issuer. Postgres reads the certificate when it starts: restart it after a renewal, or use a reloader.
  - `disabled`: no TLS, as before 1.0.
- For an external Postgres, set `database.mode: external` and `database.external.host` (and `port`); the
  database and role names are `database.name`, `database.user` and `database.migrationUser`, as for the bundled
  one. Make the two roles first, as the bundled Postgres does (in `psql` as an
  administrator of that server; the passwords are the Secret's `db-migration-password` and `db-password`):

  ```sql
  CREATE ROLE guardian_migrate LOGIN PASSWORD '…';
  CREATE ROLE guardian LOGIN PASSWORD '…';
  CREATE DATABASE guardian OWNER guardian_migrate;
  REVOKE ALL ON DATABASE guardian FROM PUBLIC;
  GRANT CONNECT, TEMPORARY ON DATABASE guardian TO guardian_migrate, guardian;
  ```

  The migrations grant `guardian` its rights themselves. One role for both (`migrationUser` the same as
  `user`) works too, but then Guardian's role can change its own schema. `sslMode` is `verify-full` by default: Guardian checks the server's certificate and host name.
  Set `database.external.caSecret` to a Secret holding the certificate authority that signed it (key
  `caKey`, default `ca.crt`; for CloudNativePG, the cluster's `<cluster>-ca` Secret); without it the image's
  system authorities are used, which fits managed databases with public certificates. `require` encrypts
  without checking who answers; use it only if you accept that.
- `values.yaml` describes every value; `values.schema.json` refuses an install that lacks the required ones.

## 4. Install

With Helm:

```
helm install guardian charts/guardian -n auth -f staging-values.yaml
```

With Argo CD, an Application that points at this repository:

```yaml
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: guardian
  namespace: argocd
spec:
  project: default
  source:
    repoURL: https://github.com/<you>/guardian.git
    targetRevision: dev
    path: charts/guardian
    helm:
      valuesObject:
        issuerURL: https://auth.example.com
        image: { repository: registry.example.com/guardian-backend, tag: "0.2.0" }
        secrets: { existingSecret: guardian }
        httpRoute:
          enabled: true
          parentRefs: [{ name: main-gateway, namespace: gateway-system, sectionName: https }]
  destination:
    server: https://kubernetes.default.svc
    namespace: auth
  syncPolicy:
    automated: { prune: true, selfHeal: true }
```

Each backend pod waits for the database and applies the migrations before Guardian starts (several replicas
take turns under a lock), so no ordering between Postgres and the backend is needed.

## 5. First sign-in

Open the issuer URL and sign in as `admin` with `admin-initial-password`. Guardian asks for a new password
straight away. Then register apps in the admin area, through `/api/v1` (`docs/INTEGRATION.md`), or from a
file, for setups you script:

```
kubectl -n auth exec -i deploy/guardian -- /guardian apps create --file - < billing.json   # dry run: checks it
kubectl -n auth exec -i deploy/guardian -- /guardian apps create --file - \
  --execute --reason "billing goes live" < billing.json
```

`--file -` reads the file from stdin (the image has no shell or `tar`, so `kubectl cp` cannot put it there). The file is the body of `POST /api/v1/apps`, with the same defaults and checks, plus optional `"groups"`:
single-app groups to make for the app (`[{"key", "display_name", "description"}]`). The command prints the
client id and, once, the secret; `--credentials-file PATH` writes both there instead (`CLIENT_ID=...` and
`CLIENT_SECRET=...` lines, mode 0600). `--if-missing` succeeds without changes when an app of that name
exists, so a setup can run it at every start (the local stack does, for its sample app). It is audited as
`app.created` with `"via": "cli"` and the reason.

Check the installation:

- `https://auth.example.com/.well-known/openid-configuration` answers with the issuer URL;
- `kubectl -n auth get pods` shows the backend pods ready (2 by default) and, if bundled, `guardian-postgres-0`;
- metrics are on the `guardian-internal` Service, port 3002, `/metrics`, inside the cluster only (what they
  are, and alerts to start from: `docs/METRICS.md`).

On a rollout each old pod first stops being ready while it keeps serving for 5 seconds, then finishes the
requests it has (up to 15 seconds) and sends the emails still queued (up to 10 seconds), within the 45-second
grace period. `/readyz` also fails while the database is unreachable, so traffic goes to pods that can answer;
`/healthz` does not, so pods are not restarted for it.

## 6. Securing the installation

Guardian decides who gets into your apps, so whatever controls it controls them too:

- **Who can read Secrets or exec into pods in its namespace** has everything: the keyring (every signing key
  and authenticator secret), the database password, and every `guardian` command (keys, two-factor resets,
  restores). Give namespace access only to the people who administer Guardian, and count Argo CD's service
  account among them.
- **Only HTTPS may reach it.** The HTTPRoute example attaches to the Gateway's `https` listener; with an
  Ingress, redirect HTTP to HTTPS in the controller (Traefik's `web` entrypoint serves plain HTTP otherwise).
  Browsers remember HTTPS for Guardian (HSTS) only after a first HTTPS visit.
- **NetworkPolicies work only with a network plugin that enforces them.** Without one, the bundled Postgres
  (password and TLS, but reachable) and the internal port 3002 are open to the whole cluster.
- **`proxies.trusted`** names only your gateway's or ingress controller's own addresses, never the whole pod
  network. If you cannot narrow it, set `networkPolicy.publicFrom` so only the gateway's namespace (and the
  app namespaces that call Guardian directly) reach the public port.
- **The backup volume** holds the encrypted backups and the deletion logs (account ids, signed but not
  encrypted). Restrict who can
  mount it and where its copies go, and keep the age private key and the keyring apart from it.
- **An external database** gets two roles, neither a superuser: one that owns the schema and migrates, and
  Guardian's own, which only uses rows (see "Choose the values"). Guardian logs a warning at startup when its
  role is a superuser.
- **Post-quantum TLS.** Guardian's own connections offer post-quantum key exchange (`config.postQuantumTLS`,
  docs/CRYPTOGRAPHY.md); your gateway or ingress decides it for the connections to Guardian.
- **`admin-initial-password`** is used only while the `admin` account has no password of its own, so changing
  it later does nothing. Keep the key in the Secret: the pod does not start without it.

## Look

The chart's `theme` values change how Guardian looks, without new images. Everything left empty keeps the
built-in look. Guardian reads the settings and files at startup: after changing them, restart it
(`kubectl -n auth rollout restart deployment/guardian`).

```yaml
theme:
  title: Hyrule                          # instead of "Guardian": pages, emails, authenticator apps
  colors:                                # any of the ten; the rest of the palette is worked out from them
    accent: "#e0a84f"
    surface: "#1a1410"
  background:
    color: "#2a2018"                     # behind the image while it loads, or alone
    image: /theme/background.jpg
  logo: /theme/logo.svg
  favicon: /theme/favicon.png
  volume:                                # where the files come from, mounted read-only at /theme
    configMap: { name: guardian-theme }  # kubectl -n auth create configmap guardian-theme --from-file=...
```

- **`title`** (up to 60 characters) names the pages (tabs, headings such as "New to Hyrule?"), the management
  UI's top bar, the emails (sender name, wording and footer), the entry in authenticator apps and the name
  security keys and passkeys show. "Powered by Guardian" in the footer and the role "Guardian administrator"
  stay. `config.mail.from` is then only the address.
- **`colors`**: `text`, `muted`, `accent`, `link`, `surface`, `line`, `highlight` (unsaved changes, waiting
  badges), `danger`, `warning`, `success`, as `#rrggbb`. Every other colour (hover and button text, tints,
  cards, fields, field outlines, badge backgrounds, the dialog backdrop) is worked out from these; `link`
  follows the accent unless set, and the text on accent buttons is dark or light, whichever reads better.
  The colours are for the dark look, the only one so far. Emails stay light, since mail apps show them on
  white: they take the same colours, darkened where needed to read well on white.
- **`background`**: an `image` (JPEG or PNG) is made 640, 1280, 1920 and 2560 pixels wide, as far as it
  reaches (nothing is enlarged), and each page picks the smallest that covers the window at its pixel
  density. Any size is accepted; a small one looks soft on large screens. A `color` alone replaces the
  picture. The sign-in panel and the management UI's cards blur whatever is behind them.
- **`logo`**: an SVG, or a PNG with transparency at least 512 pixels on its longest side (kept at 512). It is
  cut out of the sign-in panel, so only its shape counts, as with the built-in logo.
- **`favicon`**: an SVG, or a square PNG at least 512×512, from which Guardian makes the browser's icon and
  the 180-pixel icon iOS shows. The management UI's top bar shows it too.
- **`volume`**: any volume source holding the files: a ConfigMap (up to 1 MiB in all, enough for a
  compressed background), a Secret, or a PersistentVolumeClaim. The paths above are under `/theme`.
- A setting Guardian cannot use stops it at startup with a message that says which and why, like any other
  setting: a file that is missing or not a usable image, a colour that is not `#rrggbb`. SVG files are
  served so that no script in them can run.

With Docker Compose, put the settings in `.env` (`THEME_TITLE`, `THEME_COLORS=accent=#e0a84f,surface=#1a1410`,
`THEME_BACKGROUND_IMAGE=/theme/background.jpg`, …) and the files in `theme.local/`; both stay out of git.

## Backup and restore

Backups are taken on a schedule onto a volume, or by hand with `kubectl exec`, landing on your machine. They are encrypted with
[age](https://age-encryption.org): the cluster only ever sees the public key, and the private key stays offline
(in Bitwarden). Generate the key pair once, on your machine, with age 1.3 or newer:

```
age-keygen -pq -o guardian-backup-key.txt  # the private key: store it offline, then delete this file
age-keygen -y guardian-backup-key.txt      # prints the public key, age1pq1...
```

`-pq` makes a post-quantum key (ML-KEM-768 with X25519): a backup copied today stays secret even against a
future quantum computer, which matters more for backups than for anything else Guardian keeps
(docs/CRYPTOGRAPHY.md). Its public key is long (about 2,000 characters); a classic `age1...` key still works.
All the keys a backup is encrypted to must be of the same kind: age refuses to mix post-quantum and classic
keys, since the classic one would undo the protection.

### Scheduled backups

Backups are scheduled per destination, each its own CronJob with its own schedule and retention: a local
backup on a volume, for a quick restore, and any number of S3-compatible stores off the cluster (your own
Garage, AWS with a cold storage class, Backblaze B2...). All are encrypted to the same age public keys in
`backup.recipients` and signed with the keyring. Each backup is `guardian-<time>.gbk` with its deletion log
`deletions-<time>.log` beside it.

```yaml
backup:
  recipients: [age1pq1...]               # the public key from age-keygen -y
  local:
    enabled: true                        # CronJob guardian-backup
    schedule: "0 2 * * *"
    keep: 14
  s3:
    - name: garage                       # CronJob guardian-backup-garage
      schedule: "30 2 * * *"
      endpoint: https://garage.example:3900
      region: garage                     # Garage's s3_region
      bucket: guardian-backups
      prefix: guardian/
      pathStyle: true
      keep: 30
      credentialsSecret: garage-backup
    - name: aws-cold                     # CronJob guardian-backup-aws-cold
      schedule: "0 4 * * 0"              # weekly
      endpoint: https://s3.eu-north-1.amazonaws.com
      region: eu-north-1
      bucket: example-guardian-archive
      prefix: guardian/
      storageClass: DEEP_ARCHIVE
      keep: 0
      credentialsSecret: aws-backup
```

- **Local:** onto a volume (`backup.local.persistence`, kept when the release is uninstalled); the newest
  `keep` stay. The chart makes the claim once, as a Helm hook, so `helm --wait` does not wait for storage that
  binds only when the first backup runs; with Argo CD, which renders with `helm template`, give it
  `persistence.existingClaim` instead. The volume is in the cluster, so it does not survive losing the cluster.
- **S3:** the backup is written to the pod's temporary space, uploaded with its SHA-256 signed and its MD5
  checked by the store, and its size checked after; only then is it recorded as taken, and only then are those
  beyond `keep` removed. The credentials come from the Secret `credentialsSecret`, with the keys
  `access-key-id` and `secret-access-key`:
  `kubectl -n auth create secret generic garage-backup --from-literal=access-key-id=... --from-literal=secret-access-key=...`.
  - Give the key only what it needs on its bucket and prefix: put, get, list, and delete (none with `keep: 0`).
  - **Garage:** `pathStyle: true`, `region` = its `s3_region` (often `garage`). A certificate from a private
    CA: put the CA in a Secret as `ca.crt` and name it in `caSecret`.
  - **AWS:** the regional endpoint, `pathStyle: false`. `storageClass` `GLACIER_IR` restores at once;
    `GLACIER` and `DEEP_ARCHIVE` cost least but must be restored in AWS (hours) before a download, and charge
    for deleting objects within 90 or 180 days, so use `keep: 0` with a lifecycle rule that expires them.
  - **Backblaze B2, Cloudflare R2, Hetzner:** their S3 endpoint and region; `pathStyle: true` is safe for all.
  - The backups are encrypted and signed, so the store can neither read nor alter them unnoticed. It can delete
    them: turn on the bucket's versioning or object lock where it offers it (then `keep: 0`, and let the
    bucket's rules expire them).
- **Pause a store:** `enabled: false` on its entry suspends its CronJob: nothing is uploaded or removed, and
  its settings and job history stay. Its `GuardianBackupOld` alert fires once its last backup gets old, a
  reminder that it is paused. `kubectl create job --from` still takes one by hand.
- **Take one now:** `kubectl -n auth create job backup-now --from=cronjob/guardian-backup-garage` (or
  `guardian-backup` for the local one).
- **Watch them:** `guardian_backup_last_success_timestamp_seconds{destination="local"|"s3:garage"|...}` tells
  when each destination last got one (METRICS.md has an alert for each that falls behind its schedule).
- **In a store:** `guardian backup list --s3` lists them; `guardian backup download --s3 [latest|NAME|deletions]
  --out FILE` fetches one, or the newest deletion log, to your machine; both read the `BACKUP_S3_*` variables
  (`NAME`, `ENDPOINT`, `REGION`, `BUCKET`, `PREFIX`, `PATH_STYLE`, `ACCESS_KEY_ID`, `SECRET_ACCESS_KEY`).

### Taking a backup

```
kubectl -n auth exec deploy/guardian -- /guardian backup --recipient age1...      # dry run: shows the row counts
kubectl -n auth exec deploy/guardian -- /guardian backup --execute --reason "before the 0.3 upgrade" \
  --recipient age1... > guardian-$(date +%F).gbk
```

- The file holds accounts, groups, apps, consents, two-factor, signing keys (still encrypted with
  the keyring), the deletion log and the audit log (`--without-audit` leaves it out). Sessions and tokens are left out: everyone signs in again
  after a restore.
- It starts with a manifest in the clear (times, counts, no personal data). Check a file at any time, without
  the private key: `guardian backup verify guardian-2026-11-19.gbk`.
- **It is signed with the keyring** (HMAC-SHA-384, keyed from the keyring key the manifest names in
  `signed_with`), over the manifest and every row. The age public key may sit next to the backups; with it
  alone, anyone could make a file that decrypts, but not one that restores. The signature is inside the
  encrypted rows, so `backup decrypt` keeps it; `backup verify` runs without the keyring and leaves it to
  the restore, whose dry run checks it.
- Every backup is recorded in the audit log, and `guardian_backup_last_success_timestamp_seconds` on the
  metrics port tells when the last one was taken: alert when it gets old.
- **The backup is useless without the keyring keys it names.** The manifest lists them (id and fingerprint).
  Keep the keyring with the age private key, and keep an old key as long as backups need it.
- **Keep the deletion log next to your backups.** A backup still holds accounts erased after it was taken. Export
  the log (ids of erased accounts only, no personal data; signed with the keyring like the backups) whenever
  you take a backup, and before you restore:
  `kubectl -n auth exec deploy/guardian -- /guardian deletions export > deletions-$(date +%F).log`.

`guardian backup verify` and `guardian backup decrypt` need no database and no configuration, so they run on
your machine with the image (`docker run --rm -i <image> backup verify - < file.gbk`) or with a local build
(`go build ./cmd/guardian` in `backend`).

### Restoring

A restore only goes into a **new installation**: no apps, no groups of its own, no account but the built-in
admin, and nobody signed in. It refuses anything else, so it can never overwrite a Guardian in use. It also
needs the same release (until 1.0) and the keyring keys the backup names (the manifest lists them).

1. Install Guardian as above, into an empty database, with a keyring holding the backup's keys and the same issuer URL.
   Do not sign in.
2. Decrypt the backup on your machine, so the private key never enters the cluster:
   `guardian backup decrypt --identity-file guardian-backup-key.txt --out plain.gbk guardian-2026-11-19.gbk`.
   The decrypted file holds personal data in the clear: delete it when you are done.
3. Rehearse, then restore:
   ```
   kubectl -n auth exec -i deploy/guardian -- /guardian restore - < plain.gbk
   kubectl -n auth exec -i deploy/guardian -- /guardian restore --execute --reason "lost the database" \
     --confirm auth.example.com - < plain.gbk
   ```
   The dry run does the whole restore in a transaction and rolls it back, so a dry run that succeeds means the
   real one will. `--confirm` is the issuer's host, typed back. A backup whose signature does not match this
   installation's keyring is refused (`--allow-unsigned` restores it anyway, for a keyring key lost since;
   the audit entry records that the signature was not checked).
   With the newest deletion log, send it first on the same stream and add `--apply-deletions -` (the image
   has no way to copy a file in): accounts erased after the backup was taken are erased again, in the same
   transaction, so erased people stay erased. The dry run lists them by username. The log must carry this
   keyring's signature (`--allow-unsigned` covers it too), and a restore that would leave no administrator
   is refused. A backup or log whose signed time is older than the time in its file name is refused: a
   renamed old file cannot pass for the newest.
   ```
   cat deletions.log plain.gbk | kubectl -n auth exec -i deploy/guardian -- /guardian restore --execute \
     --reason "lost the database" --confirm auth.example.com --apply-deletions - -
   ```
   From an S3 store, download the backup and the newest deletion log to your machine first
   (`guardian backup download --s3 latest --out guardian.gbk` and `... deletions --out deletions.log`), then
   as above. Where the age private key may be (your machine, with the database reachable), `guardian restore
   --from-s3 latest --apply-deletions s3 --identity-file key.txt` does it in one step.
4. `kubectl -n auth rollout restart deploy/guardian`, so every replica loads the restored signing keys.

### After a restore

A restore brings back the state of the backup, including what was changed for security reasons since:

- Accounts and administrators removed since the backup are back: remove them again.
- Passwords changed since are back to their old values: ask the people affected to change them again, and set
  a new one for anyone whose password leaked.
- App secrets rotated since are the old ones again: rotate them (`POST /api/v1/apps/{app}/secret`) and update
  the apps.
- Apps keep working: the signing keys are the same, so tokens still verify. Everyone signs in again.
- The audit log records the restore (`backup.restored`), and refused attempts (`backup.restore_failed`).

### Restore drill

Only a real restore proves a backup works. Now and then, restore the latest backup into a throwaway
installation, such as `docker compose` on your machine:

```
docker compose down -v && docker compose up -d --build
docker compose exec -T backend /guardian restore --execute --reason drill --confirm localhost:3001 - < plain.gbk
docker compose restart backend
```

The compose installation has another keyring and issuer, so put the backed-up installation's keyring in a
`.env` file next to `docker-compose.yml` (`KEY_ENCRYPTION_KEYS=k1:...`; `.env` is ignored by git, never
write the keyring into `docker-compose.yml`), and add `--allow-other-issuer`. Then sign in with a real
account. Afterwards, remove the keyring from `.env` and run `docker compose down -v`: the drill holds real
personal data.

## Upgrades

- Until 1.0 the database schema is still edited in place. A release that changes it refuses to start on an
  older database, with a message that says so, and a backup only restores into the release that took it. So
  until 1.0 such an upgrade means starting from an empty database.
- **The bundled Postgres is 18 since 2026-12-09** (it was 16), for post-quantum key exchange with Guardian.
  Postgres 18 cannot open the data files of 16. An installation made with 16 either keeps it
  (`database.bundled.image.tag: "16"`; the chart then leaves out `ssl_groups`, which 16 does not know, and
  `config.postQuantumTLS: require` is refused), or moves: take a backup, uninstall, delete the disk claim
  `data-guardian-postgres-0`, install the same Guardian release with Postgres 18 and restore into it (see
  "Restoring"; until 1.0 a backup restores only into the release that took it), then upgrade Guardian.
- Never remove a keyring key that values are still encrypted with: Guardian refuses to start with such a
  keyring (and a running Guardian keeps its previous one). Rotate it as described under "Keys".

## Keys

### Signing keys

Guardian has one signing key per algorithm: RS256 (RSA-2048) and ES256 (P-256). Each app's tokens are signed
with the algorithm chosen for it (RS256 unless changed; see INTEGRATION.md), and both keys are always
published. Each key rotates by itself every 90 days (`SIGNING_KEY_LIFETIME`). A new key is published an hour
before it signs, and the old one stays published until every token it signed has expired. Apps that fetch
Guardian's keys (`/jwks.json`, cached for 15 minutes) never see an unknown key.

```
kubectl -n auth exec deploy/guardian -- /guardian keys list              # stages, and the keyring
kubectl -n auth exec deploy/guardian -- /guardian keys rotate --execute --reason "yearly check"
```

`keys rotate` rotates both algorithms' keys; `--alg RS256` or `--alg ES256` rotates one.

**If a signing key leaked**, withdraw it at once (add `--alg` if you know which one leaked):

```
kubectl -n auth exec deploy/guardian -- /guardian keys rotate --now --revoke-current \
  --execute --reason "key leaked" --confirm auth.example.com
```

A new key signs at once and the leaked one is no longer published; every replica follows within a minute.
The limit: apps cache Guardian's keys, so they accept tokens signed with the withdrawn key until their cache
expires (up to 15 minutes, or longer if an app caches longer). Restart or refresh the apps. Everyone signed in
to an app keeps working once the app has the new key; tokens it holds are refreshed with the new key.

### The encryption keyring

The keyring (`key-encryption-keys` in the Secret) encrypts the signing keys and the authenticator-app
secrets. The first key encrypts; every key decrypts. Guardian rereads the mounted Secret every minute, so
rotating needs no restart, only a minute or two between steps for Kubernetes to update the file:

1. **Add** the new key at the end: `k1:<old>,k2:<new>`. It decrypts only, so every replica learns it first.
2. **Promote** it: `k2:<new>,k1:<old>`. New values are encrypted with `k2`. Once every running replica
   has read the new file (each reports its first key every minute), Guardian re-encrypts the stored values
   in the background; until then it waits, so a replica still on `k1` cannot move them back.
   `guardian keys reencrypt --execute --reason ...` does it at once, and refuses while a replica is behind.
3. **Remove** the old key once `guardian_keyring_values{key_id="k1"}` (or `guardian keys list`) shows no
   values under it: `k2:<new>`. Keep the old key with any backups taken before step 2.

Guardian refuses a keyring that lacks a key still in use, or that has a different key under a used id
(it must open the values stored under that id), at start and on reload.

**If a keyring key leaked**, rotate the keyring as above, then rotate the signing keys (`keys rotate --now
--revoke-current`), and remove every authenticator app, whose secrets the leaked key protected:

```
kubectl -n auth exec deploy/guardian -- /guardian mfa reset-totp --all \
  --execute --reason "keyring key leaked" --confirm auth.example.com
```

Everyone with an address is emailed the reason; administrators and group owners set two-factor up again at
their next sign-in (unless `config.accounts.requireTwoFactorForRoles` is `false`).

## Recovering a locked-out administrator

When the only administrator can no longer sign in (lost password, lost two-factor and recovery codes, or the
account was disabled), there is no break-glass command: an operator makes another account an administrator
in the database, and that administrator then repairs the old account in the admin area.

1. Sign up a new account on the sign-in page, or pick an existing account someone can sign in to.
2. Run this in the database, with that account's username in place of `NEW-ADMIN` (both places). With the
   bundled Postgres: `kubectl -n auth exec -it guardian-postgres-0 -- psql -U guardian guardian`.

<!-- runbook:admin-recovery (run as-is by backend/internal/store/runbook_db_test.go) -->
```sql
BEGIN;
-- Make NEW-ADMIN a member of guardian-admins, for good. Only an active account that is not deleted.
INSERT INTO group_member (group_id, account_id)
SELECT g.id, a.id FROM user_group g JOIN account a ON lower(a.username) = lower('NEW-ADMIN')
WHERE g.key = 'guardian-admins' AND a.status = 'active' AND a.deleted_at IS NULL
ON CONFLICT (group_id, account_id) DO UPDATE SET expires_at = NULL;
-- Record it in the audit log.
INSERT INTO audit_log (event_type, metadata)
SELECT 'account.admin_recovered', jsonb_build_object('target', a.id::text, 'username', a.username, 'by', 'runbook')
FROM account a WHERE lower(a.username) = lower('NEW-ADMIN') AND a.status = 'active' AND a.deleted_at IS NULL;
-- Check: the new administrator is listed.
SELECT a.username FROM group_member m JOIN user_group g ON g.id = m.group_id JOIN account a ON a.id = m.account_id
WHERE g.key = 'guardian-admins';
COMMIT;
```

3. Sign in with that account. Administrators must use two-factor, so Guardian asks to set it up first
   (unless `config.accounts.requireTwoFactorForRoles` is `false`).
4. In the admin area, repair the old account: reset its two-factor, set a temporary password, or enable it.
   Then remove the extra account from administrators if it is not wanted there.

## Uninstalling

`helm uninstall` (or deleting the Argo CD Application) leaves the bundled Postgres' disk claim in place, so the
data survives a reinstall. Delete the claim (`data-guardian-postgres-0`) to wipe it.
