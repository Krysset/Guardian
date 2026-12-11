# Guardian

Guardian is an OIDC sign-in service: accounts, groups that decide who may use which app, two-factor and
passkeys, a management UI, and an API. This chart installs it on Kubernetes. The full walk-through, with
backups, keys and upgrades, is [docs/INSTALL.md](../../docs/INSTALL.md).

## What it installs

- **The backend** (`backend.*`): the sign-in pages, the API and OIDC, with an init container that applies
  database migrations, as their own role, before Guardian starts.
- **The management UI** (`frontend.*`, on by default): Home, the account area and the admin area.
- **Postgres** (`database.mode: bundled`, the default): one instance with TLS, for development and small setups.
  Or use your own (`database.mode: external`), such as CloudNativePG.
- **A route**: an HTTPRoute for an existing Gateway (`httpRoute`) or an Ingress (`ingress`).
- **Optional:** scheduled backups to a volume and S3-compatible stores (`backup`), a Prometheus ServiceMonitor
  (`serviceMonitor`). NetworkPolicies are on by default (`networkPolicy`).

## Before you install

1. Create the Secret (below), in the namespace you install into.
2. Have a Gateway or an ingress controller, and Guardian's host name pointing at it.

## The Secret

The chart generates no passwords. One Secret holds them all, under these keys by default. Each is set with
the thing that uses it, and `database.passwordSecret` or `config.mail.passwordSecret` can point at another
Secret (for example one your database operator keeps).

| Key | Set by | Needed |
|---|---|---|
| `key-encryption-keys` | `secrets.keys.keyEncryptionKeys` | Always: the keyring, `k1:` and 32 random bytes in base64 |
| `admin-initial-password` | `secrets.keys.adminInitialPassword` | Always: the built-in admin's first password |
| `db-password` | `database.passwordKey` | Always: Guardian's database role |
| `db-migration-password` | `database.migrationPasswordKey` | Always, unless an external database uses one role for both |
| `postgres-password` | `database.bundled.superuserPasswordKey` | With the bundled Postgres: its superuser |
| `smtp-password` | `config.mail.passwordKey` | With email and an SMTP user |

```sh
kubectl -n auth create secret generic guardian \
  --from-literal=key-encryption-keys="k1:$(openssl rand -base64 32)" \
  --from-literal=admin-initial-password='<a long password>' \
  --from-literal=db-password="$(openssl rand -base64 30)" \
  --from-literal=db-migration-password="$(openssl rand -base64 30)" \
  --from-literal=postgres-password="$(openssl rand -base64 30)"
```

Keep the keyring with your backups: what it encrypts is lost without it.

## The values you must set

```yaml
issuerURL: https://auth.example.com        # the OIDC issuer: never change it once apps are connected
secrets:
  existingSecret: guardian
httpRoute:                                 # or ingress
  enabled: true
  parentRefs: [{ name: main-gateway, namespace: gateway-system, sectionName: https }]
backend:
  image: { repository: ghcr.io/krysset/guardian-backend }
frontend:
  image: { repository: ghcr.io/krysset/guardian-frontend }
```

Then `helm install guardian <chart> -n auth -f values.yaml`, open the issuer URL and sign in as `admin`.

## The values

[values.yaml](values.yaml) describes every value, in the order of an install, with Guardian's own defaults:

| Section | What it holds |
|---|---|
| `issuerURL`, `secrets` | What you must set |
| `httpRoute`, `ingress`, `proxies` | How Guardian is reached, and which proxies' X-Forwarded-For to believe |
| `database` | Bundled or external Postgres, the database and role names, their passwords |
| `config` | What Guardian does: sessions, accounts, sign-in limits, tokens, audit retention, email, logs |
| `theme` | The title, colours, background, logo and favicon ([Look](../../docs/INSTALL.md#look)) |
| `backup` | Scheduled, encrypted backups |
| `imagePullSecrets`, `backend`, `frontend` | The pods: images, replicas, resources, scheduling |
| `networkPolicy`, `serviceMonitor` | In the cluster |

[values.schema.json](values.schema.json) checks them: a value the chart does not know, or one of the wrong kind,
stops the install with a message instead of being ignored.

## Argo CD

Everything works the same with Argo CD, which renders the chart without access to the cluster. Two choices
depend on that: give the bundled Postgres its TLS certificate as a Secret (`database.bundled.tls.mode: secret`)
rather than `generate`, and name an existing claim for local backups (`backup.local.persistence.existingClaim`).
