package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/go-sql-driver/mysql"
)

var identifierPattern = regexp.MustCompile(`^[A-Za-z0-9_]+$`)

func validateIdentifier(name, kind string, maxLength int) error {
	if !identifierPattern.MatchString(name) {
		return fmt.Errorf("invalid %s %q: only letters, numbers and underscores are allowed", kind, name)
	}
	if len(name) > maxLength {
		return fmt.Errorf("invalid %s %q: exceeds max length of %d", kind, name, maxLength)
	}
	return nil
}

// systemAccounts belong to the server or the cloud provider and are never
// synced, even with MYSQL_ALLOW_PROTECTED_USER_SYNC=true: changing them breaks
// the server (MariaDB/MySQL internals) or its management (rdsadmin on AWS RDS).
var systemAccounts = []string{
	"rdsadmin",
	"mariadb.sys",
	"mysql.sys",
	"mysql.session",
	"mysql.infoschema",
}

// systemDatabases hold the server's own data (mysql holds every account and
// its privileges), so granting a synced user rights on them would make it an
// admin. They are never synced; MYSQL_PROTECTED_DATABASES adds to this list.
var systemDatabases = []string{
	"mysql",
	"sys",
	"performance_schema",
	"information_schema",
}

// isProtectedDatabase compares case-insensitively, since servers with
// lower_case_table_names set treat MYSQL and mysql as the same database.
func isProtectedDatabase(name string, cfg MySQLConfig) bool {
	matches := func(db string) bool { return strings.EqualFold(db, name) }
	return slices.ContainsFunc(systemDatabases, matches) || slices.ContainsFunc(cfg.ProtectedDatabases, matches)
}

// grantWildcardsActive reports whether GRANT treats "_" and "%" in database
// names as wildcards. They are on MariaDB and on MySQL by default; MySQL with
// partial_revokes=ON (8.0.16+) treats them literally instead. MariaDB has no
// partial_revokes variable, so a failed lookup means wildcards are active.
func grantWildcardsActive(ctx context.Context, db *sql.DB) bool {
	var partialRevokes int
	if err := db.QueryRowContext(ctx, "SELECT @@GLOBAL.partial_revokes").Scan(&partialRevokes); err != nil {
		return true
	}
	return partialRevokes == 0
}

// grantDatabase quotes a database name for the ON clause of GRANT. When GRANT
// treats "_" and "%" as wildcards they are escaped: unescaped,
// GRANT ... ON `mysq_`.* would also cover the mysql system database. When it
// doesn't (partial_revokes=ON), escaping would make the backslash part of the
// name, so the name is used as-is.
func grantDatabase(name string, wildcards bool) string {
	if wildcards {
		name = strings.NewReplacer("_", `\_`, "%", `\%`).Replace(name)
	}
	return quoteIdentifier(name)
}

// protection says why username must not be synced: "system" for a system
// account, "protected" for root, the sync login itself or a name listed in
// MYSQL_PROTECTED_USERS (unless the override is set), or "" if it may be.
// Names are compared case-insensitively to err on the side of caution.
func protection(username string, cfg MySQLConfig) string {
	matches := func(name string) bool { return strings.EqualFold(name, username) }
	if slices.ContainsFunc(systemAccounts, matches) {
		return "system"
	}
	if cfg.AllowProtectedUserSync {
		return ""
	}
	if matches("root") || matches(cfg.Username) || slices.ContainsFunc(cfg.ProtectedUsers, matches) {
		return "protected"
	}
	return ""
}

// buildTLSConfig returns nil when TLS is disabled. With SSLCA set, only the
// CAs in that PEM bundle are trusted (needed for AWS RDS, whose CA is not in
// the system trust store); otherwise the system roots are used.
func buildTLSConfig(cfg MySQLConfig) (*tls.Config, error) {
	if !cfg.SSL {
		return nil, nil
	}
	tlsConfig := &tls.Config{ServerName: cfg.Host}
	if cfg.SSLCA != "" {
		pem, err := os.ReadFile(cfg.SSLCA)
		if err != nil {
			return nil, fmt.Errorf("reading MYSQL_SSL_CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("MYSQL_SSL_CA %q contains no PEM certificates", cfg.SSLCA)
		}
		tlsConfig.RootCAs = pool
	}
	return tlsConfig, nil
}

// openMySQL connects to MySQL or MariaDB. Placeholders are interpolated
// client-side (as mysql2's query() did) because CREATE USER/GRANT do not accept
// server-side prepared-statement parameters for account names.
func openMySQL(ctx context.Context, cfg MySQLConfig) (*sql.DB, error) {
	tlsConfig, err := buildTLSConfig(cfg)
	if err != nil {
		return nil, err
	}

	c := mysql.NewConfig()
	c.Net = "tcp"
	c.Addr = net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	c.User = cfg.Username
	c.Passwd = cfg.Password
	c.TLS = tlsConfig
	c.InterpolateParams = true
	c.MultiStatements = false

	connector, err := mysql.NewConnector(c)
	if err != nil {
		return nil, err
	}
	db := sql.OpenDB(connector)
	db.SetMaxOpenConns(1)
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("connecting to MySQL at %s: %w", c.Addr, err)
	}
	return db, nil
}

// serverInfo is looked up once per run; neither value changes mid-run.
type serverInfo struct {
	Version string // e.g. "8.4.3" or "11.4.2-MariaDB", for logging
	// GrantWildcards is true when GRANT treats "_" and "%" in database names
	// as wildcards; see grantWildcardsActive.
	GrantWildcards bool
}

func detectServer(ctx context.Context, db *sql.DB) serverInfo {
	info := serverInfo{Version: "unknown", GrantWildcards: grantWildcardsActive(ctx, db)}
	var v string
	if err := db.QueryRowContext(ctx, "SELECT VERSION()").Scan(&v); err == nil {
		info.Version = v
	}
	return info
}

type syncedUser struct {
	userEntry
	Status string // "created" or "updated"
}

type syncResult struct {
	Synced  []syncedUser
	Skipped []string
	Failed  []string
}

func quoteIdentifier(name string) string {
	return "`" + strings.ReplaceAll(name, "`", "``") + "`"
}

func userExists(ctx context.Context, db *sql.DB, username, host string) (bool, error) {
	var one int
	err := db.QueryRowContext(ctx,
		"SELECT 1 FROM mysql.user WHERE User = ? AND Host = ? LIMIT 1", username, host).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// syncUser makes the database, user, password and grant match the entry. It
// is safe to repeat: grants dropped by hand are restored on the next run, and
// a run that failed halfway (e.g. user created, GRANT failed) is finished off.
// No FLUSH PRIVILEGES is needed: account-management statements take effect
// immediately on both MySQL and MariaDB.
func syncUser(ctx context.Context, db *sql.DB, server serverInfo, e userEntry, host string) (status string, err error) {
	exists, err := userExists(ctx, db, e.Username, host)
	if err != nil {
		return "", fmt.Errorf("checking whether user exists: %w", err)
	}
	if _, err := db.ExecContext(ctx, "CREATE DATABASE IF NOT EXISTS "+quoteIdentifier(e.Database)); err != nil {
		return "", fmt.Errorf("creating database: %w", err)
	}

	if !exists {
		slog.Info("Creating new MySQL user", "username", e.Username, "database", e.Database, "host", host)
		if _, err := db.ExecContext(ctx, "CREATE USER ?@? IDENTIFIED BY ?", e.Username, host, e.Password); err != nil {
			return "", fmt.Errorf("creating user: %w", err)
		}
		status = "created"
	} else {
		slog.Info("Updating password and grants for existing MySQL user", "username", e.Username, "database", e.Database, "host", host)
		if _, err := db.ExecContext(ctx, "ALTER USER ?@? IDENTIFIED BY ?", e.Username, host, e.Password); err != nil {
			return "", fmt.Errorf("updating password: %w", err)
		}
		status = "updated"
	}

	if _, err := db.ExecContext(ctx, "GRANT ALL PRIVILEGES ON "+grantDatabase(e.Database, server.GrantWildcards)+".* TO ?@?", e.Username, host); err != nil {
		return "", fmt.Errorf("granting privileges: %w", err)
	}

	warnIfWideGrant(ctx, db, server, e, host)
	return status, nil
}

// warnIfWideGrant logs a warning, every run until it's revoked, when the user
// still has an unescaped grant left by an earlier version of this tool, which
// also covers databases with similar names (my_app matches myXapp). The sync
// never revokes it itself, in case someone relies on it.
func warnIfWideGrant(ctx context.Context, db *sql.DB, server serverInfo, e userEntry, host string) {
	if !server.GrantWildcards || !strings.ContainsAny(e.Database, "_%") {
		return // the unescaped name is the exact grant here
	}
	wide, err := hasWideGrant(ctx, db, e.Username, host, e.Database)
	if err != nil {
		slog.Warn("Could not check for an old wildcard grant",
			"username", e.Username, "database", e.Database, "error", err.Error())
		return
	}
	if wide {
		slog.Warn("Old wildcard grant still present: it also covers databases with similar names, revoke it",
			"username", e.Username, "database", e.Database,
			"revoke", fmt.Sprintf("REVOKE ALL PRIVILEGES ON `%s`.* FROM '%s'@'%s';", e.Database, e.Username, host))
	}
}

// hasWideGrant reports whether username@host has a database-level grant
// stored under the unescaped database name, i.e. a wildcard pattern.
func hasWideGrant(ctx context.Context, db *sql.DB, username, host, database string) (bool, error) {
	var one int
	err := db.QueryRowContext(ctx,
		"SELECT 1 FROM mysql.db WHERE User = ? AND Host = ? AND Db = ? LIMIT 1", username, host, database).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// syncOne is syncUser, replaceable in tests to force a failure.
var syncOne = syncUser

// syncUsers syncs each entry independently: one entry failing is logged and
// recorded in Failed, and the remaining entries are still processed.
func syncUsers(ctx context.Context, db *sql.DB, server serverInfo, entries []userEntry, cfg MySQLConfig) syncResult {
	var result syncResult
	host := cfg.DefaultUserHost

	for _, e := range entries {
		// Checked before identifier validation so system accounts such as
		// mariadb.sys are reported as protected, not as invalid names.
		switch protection(e.Username, cfg) {
		case "system":
			slog.Warn("Skipping system account (never synced)",
				"itemId", e.ItemID, "itemTitle", e.ItemTitle, "username", e.Username)
			result.Skipped = append(result.Skipped, e.Username)
			continue
		case "protected":
			slog.Warn("Skipping protected username (see MYSQL_PROTECTED_USERS; set MYSQL_ALLOW_PROTECTED_USER_SYNC=true to override)",
				"itemId", e.ItemID, "itemTitle", e.ItemTitle, "username", e.Username)
			result.Skipped = append(result.Skipped, e.Username)
			continue
		}

		if err := errors.Join(
			validateIdentifier(e.Username, "username", 32),
			validateIdentifier(e.Database, "database", 64),
		); err != nil {
			slog.Error("Skipping entry with invalid identifier",
				"itemId", e.ItemID, "itemTitle", e.ItemTitle, "error", err.Error())
			result.Skipped = append(result.Skipped, e.Username)
			continue
		}

		if isProtectedDatabase(e.Database, cfg) {
			// A mistake or an attempt to gain admin rights: fail the run so it's noticed.
			slog.Error("Refusing entry that targets a protected database (see MYSQL_PROTECTED_DATABASES)",
				"itemId", e.ItemID, "itemTitle", e.ItemTitle, "username", e.Username, "database", e.Database)
			result.Failed = append(result.Failed, e.Username)
			continue
		}

		status, err := syncOne(ctx, db, server, e, host)
		if err != nil {
			slog.Error("Failed to sync MySQL user",
				"itemId", e.ItemID, "itemTitle", e.ItemTitle, "username", e.Username, "error", err.Error())
			result.Failed = append(result.Failed, e.Username)
			if ctx.Err() != nil {
				break
			}
			continue
		}
		result.Synced = append(result.Synced, syncedUser{userEntry: e, Status: status})
	}
	return result
}
