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
- Refuses to touch `root`, the account it logs in as (`MYSQL_USERNAME`), or
  anything listed in `MYSQL_PROTECTED_USERS`, unless
  `MYSQL_ALLOW_PROTECTED_USER_SYNC=true` is set. System accounts (`rdsadmin`,
  `mariadb.sys`, `mysql.sys`, `mysql.session`, `mysql.infoschema`) are never
  touched, even with that set.
- Refuses any item whose database is a system database (`mysql`, `sys`,
  `performance_schema`, `information_schema`) or is listed in
  `MYSQL_PROTECTED_DATABASES`, and fails the run so it gets noticed. See
  [Protected accounts and databases](#protected-accounts-and-databases).
- Every run sets every synced user's password with `ALTER USER`, whether or
  not it changed.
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
| `MYSQL_PROTECTED_USERS` | No | | Comma-separated usernames never to change, in addition to `root` and `MYSQL_USERNAME`. Put your RDS master user here |
| `MYSQL_PROTECTED_DATABASES` | No | | Comma-separated database names no item may target, in addition to `mysql`, `sys`, `performance_schema` and `information_schema`. No override |
| `MYSQL_ALLOW_PROTECTED_USER_SYNC` | No | `false` | `true` to allow syncing `root`, `MYSQL_USERNAME` and `MYSQL_PROTECTED_USERS` (system accounts are still skipped) |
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

**Password history:** because every run re-sets every password, a MySQL server
with password-reuse rules (`password_history` / `password_reuse_interval`,
globally or on the user) will reject the unchanged password and that entry
will fail every run. MariaDB's equivalent (the `password_reuse_check` plugin)
would do the same if installed. Don't apply reuse rules to synced accounts.

### Sync account privileges

Give the sync its own login (e.g. `provisioner`) rather than using the RDS
master user or `root`. It needs:

- `CREATE USER`, to create users and change their passwords;
- `SELECT` on `mysql.user`, to check whether a user exists;
- `CREATE`, to create databases;
- every privilege that `ALL PRIVILEGES` covers at database level, `WITH GRANT
  OPTION`, so it can grant `ALL PRIVILEGES` on a synced database.

It doesn't need `RELOAD` (the sync doesn't run `FLUSH PRIVILEGES`; account
changes take effect immediately) or `SUPER`.

Avoid `GRANT ALL PRIVILEGES ON *.*`: it doesn't work on RDS, because the RDS
master user doesn't hold `SUPER` and similar privileges to pass on, and it
gives the sync more than it needs. Use an explicit list instead, run as the
RDS master user or `root`:

```sql
CREATE USER 'provisioner'@'%' IDENTIFIED BY '...';

-- MySQL 8.x / 9.x
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, REFERENCES, INDEX, ALTER,
      CREATE TEMPORARY TABLES, LOCK TABLES, EXECUTE, CREATE VIEW, SHOW VIEW,
      CREATE ROUTINE, ALTER ROUTINE, EVENT, TRIGGER, CREATE USER
  ON *.* TO 'provisioner'@'%' WITH GRANT OPTION;

-- MariaDB: the same list plus DELETE HISTORY (10.3.4+), and also
-- SHOW CREATE ROUTINE on 11.3+
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, REFERENCES, INDEX, ALTER,
      CREATE TEMPORARY TABLES, LOCK TABLES, EXECUTE, CREATE VIEW, SHOW VIEW,
      CREATE ROUTINE, ALTER ROUTINE, EVENT, TRIGGER, CREATE USER,
      DELETE HISTORY, SHOW CREATE ROUTINE
  ON *.* TO 'provisioner'@'%' WITH GRANT OPTION;
```

These exact lists were tested with the integration test on MySQL 8.4 and 9.7
and MariaDB 10.6 and 11.8 (on 10.6, leave out `SHOW CREATE ROUTINE`). If the
GRANT step fails with "Access denied" on a newer server version, it has added
a database-level privilege to `ALL PRIVILEGES`; add that to the list.

The global `SELECT`/`INSERT`/... are needed so the sync can grant them on
databases it creates, which means the sync login can read and change all
data. Keep its password in the Kubernetes Secret only.

### Who can write to the vault

Anyone who can add or edit a tagged item in the vault can create database
users, set their passwords and choose which database they get full rights
on, with the sync login's privileges behind it. Limit write access to that
vault to people you'd trust with the sync login itself. The 1Password service
account used by the sync only needs read access.

### Protected accounts and databases

`CREATE USER` lets the sync change the password of *any* account, including
your admins. Without protection, a 1Password item that happens to be titled
`dbadmin` (or has `username: dbadmin`) would reset the RDS master password on
the next run. So the sync skips, with a warning:

- `root` and the account it logs in as (`MYSQL_USERNAME`);
- everything in `MYSQL_PROTECTED_USERS` (comma-separated). **Add your RDS
  master user and any other admin accounts here**, e.g.
  `MYSQL_PROTECTED_USERS=dbadmin`;
- system accounts, always, even with `MYSQL_ALLOW_PROTECTED_USER_SYNC=true`:
  `rdsadmin` (AWS's own RDS management account), `mariadb.sys`, `mysql.sys`,
  `mysql.session` and `mysql.infoschema`.

Names are matched case-insensitively. `MYSQL_PROTECTED_USERS` adds to the
built-in list rather than replacing it.

The same applies to databases. The sync login holds its privileges on `*.*`,
so an item with `database: mysql` would otherwise get `ALL PRIVILEGES` on the
`mysql` system database, which stores every account and its privileges, and
that user could make itself an admin. So an item is refused, with an error,
and the run fails, if its database is:

- a system database: `mysql`, `sys`, `performance_schema` or
  `information_schema`; or
- listed in `MYSQL_PROTECTED_DATABASES` (comma-separated), e.g. shared
  databases no synced user should ever own.

There's no override for these. Names are matched case-insensitively.

**On AWS RDS**, also protect `innodb` and `tmp`, which show up as databases on
some RDS engines: `MYSQL_PROTECTED_DATABASES=innodb,tmp` (plus any shared
databases of your own). They're left out of the built-in list because on
other servers they're ordinary names someone might use.

In `GRANT`, `_` and `%` in a database name are wildcards, so
`GRANT ALL ON mysq_.*` would also cover `mysql`. The sync escapes them, so
each user gets rights on exactly the database named in its item. On MySQL
with `partial_revokes=ON`, which treats them literally anyway, it detects
that and doesn't escape. The setting is checked once at the start of each run
and logged (`grantWildcards`) along with the server version.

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

## Upgrading from the TypeScript version

Existing configuration works as-is: same environment variables, defaults,
manifest, Secret and RBAC. Anyone on `:latest` gets the new version on the
next run. Things that behave differently:

- **Grants are now applied to existing users, not only new ones.** Each run
  creates the item's database if it's missing and grants `ALL PRIVILEGES` on
  it, for every synced user. Before, the `database` field was only used when a
  user was first created. That's harmless for users this tool created, but
  check items for accounts that were created by hand and only have their
  password rotated through 1Password:
  - with no `database` field, the database defaults to the username, so the
    user gets a new empty database named after it, with full rights on it;
  - with a `database` field pointing at a shared database (e.g. a read-only
    `reporting` user with `database: sales`), the user gets **full rights on
    that database**.

  Remove the tag from such items, or fix their `database` field, before
  upgrading.
- **A failed entry or Secret now fails the Job.** The rest still sync, but the
  run exits non-zero. Before, failed Secret writes were only logged, and a SQL
  error on one entry stopped the run for every entry after it.
- **More accounts are protected.** `rdsadmin`, `mariadb.sys` and MySQL's
  `mysql.*` system accounts are always skipped, and `MYSQL_PROTECTED_USERS` is
  new. Add your RDS master user to it.
- **System databases are refused.** Items targeting `mysql`, `sys`,
  `performance_schema` or `information_schema` now fail instead of being
  granted. `MYSQL_PROTECTED_DATABASES` is new.
- **Grants are now exact.** Earlier versions (including the TypeScript one)
  granted on the database name unescaped, so `_` acted as a wildcard: a user
  synced with `database: my_app` also had rights on any database matching
  `my?app`. The new version adds an exact grant next to the old one but
  doesn't remove the old one, in case something relies on it. Instead, each
  run logs a warning for every synced user that still has one ("Old wildcard
  grant still present"), including the `REVOKE` statement to run, until
  it's revoked. That only covers users still in 1Password, so also check
  whether any old grant covers a system database, by running this as an admin:

  ```sql
  SELECT User, Host, Db FROM mysql.db
  WHERE 'mysql' LIKE Db OR 'sys' LIKE Db
     OR 'performance_schema' LIKE Db OR 'information_schema' LIKE Db;
  ```

  On MySQL, rows for `mysql.session` and `mysql.sys` are normal. Any other row
  should be revoked (``REVOKE ALL PRIVILEGES ON `<Db>`.* FROM '<User>'@'<Host>'``).
- **`FLUSH PRIVILEGES` is gone**, so `RELOAD` can be revoked from the sync
  login.
- **Memory:** the 1Password Go SDK runs its core as WebAssembly and uses about
  190MB at startup. Give the container a limit of 512Mi (as in
  [k8s/cronjob.yaml](k8s/cronjob.yaml)) and adjust after checking real usage.
- **Image:** now distroless, running as user 65532, with the binary at
  `/1pass-mysql-sync`. Only matters if you override `command:` or rely on the
  old Node image.
- **Logs:** same JSON shape, but some messages are reworded (e.g. "Found 10
  entries to sync" is now "Found entries to sync" with a `count` field). Check
  any alerts that match on message text.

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

The example sets a 256Mi memory request and a 512Mi limit. The 1Password SDK's
WebAssembly core uses about 190MB at startup, before any items are read, and
more with large vaults. After the first run, check actual usage (`kubectl top
pod` while it runs, or your metrics) and adjust.
