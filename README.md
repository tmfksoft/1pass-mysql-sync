# 1pass-mysql-sync

Syncs MySQL/MariaDB user accounts from 1Password. Designed to run as an hourly
Kubernetes `CronJob`: each run connects to 1Password, reads matching items
from a vault, and reconciles MySQL users against them, then exits.

## Behaviour

- Never deletes users. Users present in MySQL but not in 1Password are left alone.
- New entries: creates a database matching the username, creates the user, and
  grants full privileges on that database.
- Existing entries: only updates the user's password.
- Refuses to touch `root` or the admin account used for the connection itself
  (`MYSQL_USERNAME`) unless `MYSQL_ALLOW_PROTECTED_USER_SYNC=true` is set.
- Optionally mirrors every synced user into a Kubernetes Secret named
  `mysql-<username>` — see [Kubernetes secret sync](#kubernetes-secret-sync).

## 1Password item format

Create a 1Password Service Account scoped to read the vault containing your
MySQL credentials. Each item to sync should be tagged `mysql-sync` (configurable
via `OP_TAG`) and have these fields:

| Field label | Required | Notes |
| --- | --- | --- |
| `username` | No | Falls back to the item title if absent |
| `password` | Yes | The password to set/sync |
| `database` | No | Falls back to `username` |
| `namespace` | No | Kubernetes namespace for this user's Secret (only used when secret sync is enabled); falls back to `K8S_DEFAULT_NAMESPACE` |

Usernames and database names must match `^[A-Za-z0-9_]+$` (MySQL identifier
safety) — usernames up to 32 chars, database names up to 64 chars. Items that
don't match are logged and skipped, not fatal to the whole run.

## Environment variables

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `OP_SERVICE_ACCOUNT_TOKEN` | Yes | | 1Password service account token |
| `OP_VAULT` | Yes | | Vault name or ID to read items from |
| `OP_TAG` | No | `mysql-sync` | Only items with this tag are synced |
| `MYSQL_HOST` | Yes | | MySQL/MariaDB host |
| `MYSQL_PORT` | No | `3306` | MySQL/MariaDB port |
| `MYSQL_USERNAME` | Yes | | Admin user with privileges to create users/databases and grant privileges |
| `MYSQL_PASSWORD` | Yes | | Admin user's password |
| `MYSQL_SSL` | No | `false` | `true` to require TLS |
| `MYSQL_USER_HOST` | No | `%` | Host mask granted to synced users |
| `MYSQL_ALLOW_PROTECTED_USER_SYNC` | No | `false` | `true` to allow syncing `root` or the `MYSQL_USERNAME` admin account |
| `K8S_SYNC_SECRETS` | No | `false` | `true` to also create/update a Kubernetes Secret per synced user |
| `K8S_DEFAULT_NAMESPACE` | No | `default` | Namespace for a user's Secret when its item has no `namespace` field |
| `SECRET_*` | No | | Any var with this prefix is copied (prefix stripped) into every generated Secret — see below |

## Kubernetes secret sync

Set `K8S_SYNC_SECRETS=true` to have every synced user also get a Kubernetes
`Secret` named `mysql-<username>` (lowercased, underscores become hyphens to
satisfy Kubernetes naming rules), containing:

- `MYSQL_USERNAME`, `MYSQL_PASSWORD`, `MYSQL_DATABASE` — from the sync itself
- Any `SECRET_*` environment variable on this service, prefix stripped — e.g.
  `SECRET_MYSQL_HOST=mariadb.databases.svc.cluster.local` adds `MYSQL_HOST` to
  the Secret. This lets the Secret point consuming apps at a different
  host/port than the one this job itself connects through.

The Secret goes to the namespace named in the 1Password item's `namespace`
field, or `K8S_DEFAULT_NAMESPACE` if unset. Existing Secrets are only ever
updated (`get` + `update`), never deleted, consistent with the user-sync
behaviour above.

Connectivity uses the standard kubeconfig resolution (`KubeConfig#loadFromDefault`):
in-cluster service account credentials when run as the `CronJob`, or your local
kubeconfig when run with `npm run dev`. The `ServiceAccount` needs `get`,
`create`, and `update` on `secrets` — see the `ClusterRole`/`ClusterRoleBinding`
in [k8s/cronjob.yaml](k8s/cronjob.yaml), which grants that cluster-wide since
items can target any namespace via `namespace`. If every user's secret always
lands in the CronJob's own namespace, narrow it to a `Role`/`RoleBinding`
scoped to that namespace instead.

## Local development

```bash
npm install
cp .env.example .env   # fill in values
npm run dev
```

## Build & run with Docker

```bash
docker build -t 1pass-mysql-sync .
docker run --rm --env-file .env 1pass-mysql-sync
```

## CI

[.github/workflows/docker-publish.yml](.github/workflows/docker-publish.yml) builds the image on
every push/PR to `main` and pushes it to `ghcr.io/<owner>/<repo>` on pushes to `main` (tagged
`latest`) and on `v*.*.*` tags (tagged with the matching semver). PRs only build, to validate the
Dockerfile, without pushing. GHCR packages are private by default — either make the package public
or add an `imagePullSecrets` entry to the `CronJob`/its `ServiceAccount` if kept private.

## Kubernetes

See [k8s/cronjob.yaml](k8s/cronjob.yaml) for an example `CronJob` + `Secret`.
Runs hourly at minute 0; adjust `spec.schedule` as needed.
