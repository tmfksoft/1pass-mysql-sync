# 1pass-mysql-sync

Syncs MySQL/MariaDB user accounts from 1Password. Designed to run as an hourly
Kubernetes `CronJob`: each run connects to 1Password, reads matching items
from a vault, and reconciles MySQL users against them, then exits. Written in
Go and shipped as a single static binary.

## Behaviour

- Never deletes users. Users present in MySQL but not in 1Password are left alone.
- Every entry, new or existing, is brought to the same state: the database
  exists (`CREATE DATABASE IF NOT EXISTS`), the user exists with the password
  from 1Password, and the user has `ALL PRIVILEGES` on that database. So if
  someone revokes a synced user's grants or drops its database, the next run
  puts them back. Grants the user has on other databases are left alone.
- Each entry is synced on its own. If one fails (e.g. a SQL error), it is
  logged and the rest still sync; the run then exits non-zero so the Job shows
  as failed. A failed Kubernetes Secret write also makes the run exit non-zero.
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
| `MYSQL_SSL` | No | `false` | `true` to require TLS, verified against the system CA certificates |
| `MYSQL_SSL_CA` | No | | Path to a PEM CA bundle to verify the server against instead of the system CAs (e.g. the AWS RDS bundle). Setting it turns TLS on |
| `MYSQL_USER_HOST` | No | `%` | Host mask granted to synced users |
| `MYSQL_ALLOW_PROTECTED_USER_SYNC` | No | `false` | `true` to allow syncing `root` or the `MYSQL_USERNAME` admin account |
| `K8S_SYNC_SECRETS` | No | `false` | `true` to also create/update a Kubernetes Secret per synced user |
| `K8S_DEFAULT_NAMESPACE` | No | `default` | Namespace for a user's Secret when its item has no `namespace` field |
| `SECRET_*` | No | | Any var with this prefix is copied (prefix stripped) into every generated Secret — see below |

## MySQL and MariaDB

Both are supported with the same configuration; there is no server-type
switch, because the sync only uses statements that behave the same on both
(`CREATE DATABASE IF NOT EXISTS`, `CREATE USER`, `ALTER USER ... IDENTIFIED BY`,
`GRANT`, and a lookup in `mysql.user`). The server version is logged at the
start of each run. The integration test has been run against MySQL 8.4 and
9.7, and MariaDB 10.6 and 11.8. Older servers without `ALTER USER`
(MySQL < 5.7.6, MariaDB < 10.2) aren't supported.

MySQL 8+'s default `caching_sha2_password` authentication works with or
without TLS.

### Admin account privileges

`MYSQL_USERNAME` needs: `CREATE USER`, `SELECT` on `mysql.user`, `CREATE` (for
new databases), and the ability to grant `ALL PRIVILEGES` on the synced
databases, which means holding all of those privileges itself `WITH GRANT
OPTION`. It doesn't need `RELOAD`: the sync doesn't run `FLUSH PRIVILEGES`,
since account statements take effect immediately. For example:

```sql
GRANT ALL PRIVILEGES ON *.* TO 'syncadmin'@'%' WITH GRANT OPTION;
REVOKE RELOAD ON *.* FROM 'syncadmin'@'%';
```

On AWS RDS the master user already has what's needed.

### TLS and AWS RDS

`MYSQL_SSL=true` verifies the server certificate against the CA certificates
in the image. The RDS certificate authority isn't among them, so for RDS
download the bundle and point `MYSQL_SSL_CA` at it:

```bash
curl -sSLO https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem
kubectl create configmap rds-ca-bundle --from-file=global-bundle.pem
```

Then mount the ConfigMap and set `MYSQL_SSL_CA=/etc/mysql-ca/global-bundle.pem`.
A commented-out example is in [k8s/cronjob.yaml](k8s/cronjob.yaml). Connect
using the RDS endpoint hostname, which is what the certificate is issued for.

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

Connectivity uses the standard kubeconfig resolution: `$KUBECONFIG` or
`~/.kube/config` when present (e.g. running locally), otherwise the in-cluster
service account credentials when run as the `CronJob`. The `ServiceAccount` needs `get`,
`create`, and `update` on `secrets` — see the `ClusterRole`/`ClusterRoleBinding`
in [k8s/cronjob.yaml](k8s/cronjob.yaml), which grants that cluster-wide since
items can target any namespace via `namespace`. If every user's secret always
lands in the CronJob's own namespace, narrow it to a `Role`/`RoleBinding`
scoped to that namespace instead.

## Local development

Requires Go 1.27+.

```bash
cp .env.example .env   # fill in values; loaded automatically if present
go run .
go test ./...          # unit tests
```

The integration test runs against a real server and is skipped unless
`TEST_MYSQL_HOST` is set. It creates and drops users and databases named
`it_*`, so use a throwaway server:

```bash
docker run -d --name it-db -e MARIADB_ROOT_PASSWORD=pw -p 3307:3306 mariadb:11
TEST_MYSQL_HOST=127.0.0.1 TEST_MYSQL_PORT=3307 TEST_MYSQL_USERNAME=root \
  TEST_MYSQL_PASSWORD=pw go test -run Integration -v .
```

Set `TEST_MYSQL_SSL_CA` as well to check TLS with a custom CA.

## Build & run with Docker

```bash
docker build -t 1pass-mysql-sync .
docker run --rm --env-file .env 1pass-mysql-sync
```

## CI

The image build runs the unit tests. [.github/workflows/docker-publish.yml](.github/workflows/docker-publish.yml) builds the image on
every push/PR to `main` and pushes it to `ghcr.io/<owner>/<repo>` on pushes to `main` (tagged
`latest`) and on `v*.*.*` tags (tagged with the matching semver). PRs only build, to validate the
Dockerfile, without pushing. GHCR packages are private by default — either make the package public
or add an `imagePullSecrets` entry to the `CronJob`/its `ServiceAccount` if kept private.

## Kubernetes

See [k8s/cronjob.yaml](k8s/cronjob.yaml) for an example `CronJob` + `Secret`.
Runs hourly at minute 0; adjust `spec.schedule` as needed.
