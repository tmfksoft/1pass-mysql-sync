package main

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/go-sql-driver/mysql"
)

// TestIntegrationSync runs against a real MySQL or MariaDB server. It is
// skipped unless TEST_MYSQL_HOST is set, e.g.:
//
//	docker run -d --name it-db -e MARIADB_ROOT_PASSWORD=pw -p 3307:3306 mariadb:11
//	TEST_MYSQL_HOST=127.0.0.1 TEST_MYSQL_PORT=3307 TEST_MYSQL_USERNAME=root TEST_MYSQL_PASSWORD=pw go test -run Integration -v
//
// Set TEST_MYSQL_SSL_CA to a CA bundle path to also check the connection is TLS.
func TestIntegrationSync(t *testing.T) {
	host := os.Getenv("TEST_MYSQL_HOST")
	if host == "" {
		t.Skip("TEST_MYSQL_HOST not set")
	}
	port, _ := strconv.Atoi(os.Getenv("TEST_MYSQL_PORT"))
	if port == 0 {
		port = 3306
	}
	cfg := MySQLConfig{
		Host:            host,
		Port:            port,
		Username:        os.Getenv("TEST_MYSQL_USERNAME"),
		Password:        os.Getenv("TEST_MYSQL_PASSWORD"),
		DefaultUserHost: "%",
		SSLCA:           os.Getenv("TEST_MYSQL_SSL_CA"),
	}
	cfg.SSL = cfg.SSLCA != ""
	ctx := context.Background()
	db, err := openMySQL(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	server := detectServer(ctx, db)
	t.Logf("server version: %s, GRANT wildcards active: %v", server.Version, server.GrantWildcards)
	if cfg.SSL {
		var cipher, name string
		db.QueryRowContext(ctx, "SHOW SESSION STATUS LIKE 'Ssl_cipher'").Scan(&name, &cipher)
		if cipher == "" {
			t.Fatal("TEST_MYSQL_SSL_CA set but the connection is not encrypted")
		}
		t.Logf("TLS cipher: %s", cipher)
	}

	cleanup := func() {
		for _, u := range []string{"it_alpha", "it_beta", "it_broken", "it_wild", "it_sysdb"} {
			db.ExecContext(ctx, "DROP USER IF EXISTS ?@'%'", u)
		}
		for _, d := range []string{"it_alpha", "it_beta", "mysq_"} {
			db.ExecContext(ctx, "DROP DATABASE IF EXISTS "+quoteIdentifier(d))
		}
	}
	cleanup()
	t.Cleanup(cleanup)

	entries := []userEntry{
		{ItemTitle: "alpha", Username: "it_alpha", Password: "Alpha-pass-1!", Database: "it_alpha"},
		// Forced SQL-stage failure (below): must not stop the entries after it.
		{ItemTitle: "broken", Username: "it_broken", Password: "Broken-pass-1!", Database: "it_broken"},
		{ItemTitle: "beta", Username: "it_beta", Password: "Beta-pass-'quote\\1!", Database: "it_beta"},
		// "_" is a GRANT wildcard: unescaped, ALL ON `mysq_`.* would cover `mysql`.
		{ItemTitle: "wild", Username: "it_wild", Password: "Wild-pass-1!", Database: "mysq_"},
		// System database: refused before any SQL runs.
		{ItemTitle: "sysdb", Username: "it_sysdb", Password: "Sysdb-pass-1!", Database: "mysql"},
	}
	orig := syncOne
	syncOne = func(ctx context.Context, db *sql.DB, server serverInfo, e userEntry, host string) (string, error) {
		if e.Username == "it_broken" {
			return "", errors.New("forced failure")
		}
		return orig(ctx, db, server, e, host)
	}
	t.Cleanup(func() { syncOne = orig })
	defer assertNoSystemAccess(t, cfg, "it_wild", "Wild-pass-1!")

	res := syncUsers(ctx, db, server, entries, cfg)
	if len(res.Synced) != 3 || res.Synced[0].Status != "created" || res.Synced[1].Status != "created" {
		t.Fatalf("first run: synced=%+v failed=%v", res.Synced, res.Failed)
	}
	if strings.Join(res.Failed, ",") != "it_broken,it_sysdb" {
		t.Fatalf("first run: failed=%v, want [it_broken it_sysdb]", res.Failed)
	}
	var sysdbUsers int
	db.QueryRowContext(ctx, "SELECT COUNT(*) FROM mysql.user WHERE User = 'it_sysdb'").Scan(&sysdbUsers)
	if sysdbUsers != 0 {
		t.Fatal("it_sysdb was created despite targeting the mysql database")
	}
	assertLogin(t, cfg, "it_alpha", "Alpha-pass-1!", "it_alpha")
	assertLogin(t, cfg, "it_beta", "Beta-pass-'quote\\1!", "it_beta")

	// Someone revokes alpha's grants and drops beta's database; 1Password
	// rotates alpha's password. The next run should put everything back.
	if _, err := db.ExecContext(ctx, "REVOKE ALL PRIVILEGES ON "+grantDatabase("it_alpha", server.GrantWildcards)+".* FROM 'it_alpha'@'%'"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, "DROP DATABASE `it_beta`"); err != nil {
		t.Fatal(err)
	}
	entries[0].Password = "Alpha-pass-2!"

	res = syncUsers(ctx, db, server, entries, cfg)
	if len(res.Synced) != 3 || res.Synced[0].Status != "updated" || res.Synced[1].Status != "updated" {
		t.Fatalf("second run: synced=%+v failed=%v", res.Synced, res.Failed)
	}
	assertLogin(t, cfg, "it_alpha", "Alpha-pass-2!", "it_alpha")
	assertLogin(t, cfg, "it_beta", "Beta-pass-'quote\\1!", "it_beta")

	// Old wildcard grants (as left by earlier versions) are detected; the
	// sync's own exact grant is not mistaken for one.
	if server.GrantWildcards {
		if wide, err := hasWideGrant(ctx, db, "it_alpha", "%", "it_alpha"); err != nil || wide {
			t.Fatalf("exact grant reported as wide: %v, %v", wide, err)
		}
		if _, err := db.ExecContext(ctx, "GRANT ALL PRIVILEGES ON `it_alpha`.* TO 'it_alpha'@'%'"); err != nil {
			t.Fatal(err)
		}
		if wide, err := hasWideGrant(ctx, db, "it_alpha", "%", "it_alpha"); err != nil || !wide {
			t.Fatalf("old wildcard grant not detected: %v, %v", wide, err)
		}
		syncUsers(ctx, db, server, entries[:1], cfg) // logs the warning
	}
}

// assertLogin connects as the synced user and checks it can create a table in
// its database, i.e. the password and the grant both work.
func assertLogin(t *testing.T, admin MySQLConfig, user, password, database string) {
	t.Helper()
	c := mysql.NewConfig()
	c.Net = "tcp"
	c.Addr = net.JoinHostPort(admin.Host, strconv.Itoa(admin.Port))
	c.User, c.Passwd, c.DBName = user, password, database
	tlsConfig, err := buildTLSConfig(admin)
	if err != nil {
		t.Fatal(err)
	}
	c.TLS = tlsConfig
	connector, err := mysql.NewConnector(c)
	if err != nil {
		t.Fatal(err)
	}
	db := sql.OpenDB(connector)
	defer db.Close()
	if _, err := db.Exec("CREATE TABLE IF NOT EXISTS t (id INT)"); err != nil && !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("%s cannot use %s: %v", user, database, err)
	}
}

// assertNoSystemAccess checks a synced user cannot read the account table.
func assertNoSystemAccess(t *testing.T, admin MySQLConfig, user, password string) {
	t.Helper()
	c := mysql.NewConfig()
	c.Net = "tcp"
	c.Addr = net.JoinHostPort(admin.Host, strconv.Itoa(admin.Port))
	c.User, c.Passwd = user, password
	c.TLS, _ = buildTLSConfig(admin)
	connector, err := mysql.NewConnector(c)
	if err != nil {
		t.Fatal(err)
	}
	db := sql.OpenDB(connector)
	defer db.Close()
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM mysql.user").Scan(&n); err == nil {
		t.Errorf("%s can read mysql.user (%d rows): GRANT wildcard not escaped", user, n)
	} else {
		t.Logf("%s denied on mysql.user as expected: %v", user, err)
	}
}
