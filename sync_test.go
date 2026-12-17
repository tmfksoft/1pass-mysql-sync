package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	onepassword "github.com/1password/onepassword-sdk-go"
)

func envFrom(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func baseEnv() map[string]string {
	return map[string]string{
		"OP_SERVICE_ACCOUNT_TOKEN": "tok",
		"OP_VAULT":                 "vault",
		"MYSQL_HOST":               "db.example.com",
		"MYSQL_USERNAME":           "admin",
		"MYSQL_PASSWORD":           "pw",
	}
}

func TestLoadConfigDefaults(t *testing.T) {
	cfg, err := loadConfig(envFrom(baseEnv()))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MySQL.Port != 3306 || cfg.MySQL.SSL || cfg.MySQL.DefaultUserHost != "%" ||
		cfg.OnePassword.Tag != "mysql-sync" || cfg.K8s.DefaultNamespace != "default" || cfg.K8s.SyncSecrets {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
}

func TestLoadConfigMissingListsAll(t *testing.T) {
	_, err := loadConfig(envFrom(map[string]string{"OP_VAULT": "v"}))
	if err == nil {
		t.Fatal("expected error")
	}
	for _, name := range []string{"OP_SERVICE_ACCOUNT_TOKEN", "MYSQL_HOST", "MYSQL_USERNAME", "MYSQL_PASSWORD"} {
		if !strings.Contains(err.Error(), name) {
			t.Errorf("error %q does not mention %s", err, name)
		}
	}
}

func TestLoadConfigSSL(t *testing.T) {
	env := baseEnv()
	env["MYSQL_SSL"] = "TRUE"
	if cfg, _ := loadConfig(envFrom(env)); !cfg.MySQL.SSL {
		t.Error("MYSQL_SSL=TRUE should enable TLS")
	}

	env = baseEnv()
	env["MYSQL_SSL_CA"] = "/etc/rds/global-bundle.pem"
	cfg, _ := loadConfig(envFrom(env))
	if !cfg.MySQL.SSL || cfg.MySQL.SSLCA != "/etc/rds/global-bundle.pem" {
		t.Errorf("MYSQL_SSL_CA should enable TLS with that CA: %+v", cfg.MySQL)
	}
}

func TestLoadConfigBadPort(t *testing.T) {
	env := baseEnv()
	env["MYSQL_PORT"] = "abc"
	if _, err := loadConfig(envFrom(env)); err == nil {
		t.Fatal("expected error for bad port")
	}
}

func TestBuildTLSConfig(t *testing.T) {
	if c, err := buildTLSConfig(MySQLConfig{}); c != nil || err != nil {
		t.Fatalf("TLS off: got %v, %v", c, err)
	}

	c, err := buildTLSConfig(MySQLConfig{SSL: true, Host: "db.example.com"})
	if err != nil || c.RootCAs != nil || c.ServerName != "db.example.com" {
		t.Fatalf("system roots: got %+v, %v", c, err)
	}

	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.pem")
	os.WriteFile(bad, []byte("not a cert"), 0o600)
	if _, err := buildTLSConfig(MySQLConfig{SSL: true, SSLCA: bad}); err == nil {
		t.Error("expected error for a file with no certificates")
	}
	if _, err := buildTLSConfig(MySQLConfig{SSL: true, SSLCA: filepath.Join(dir, "missing.pem")}); err == nil {
		t.Error("expected error for missing CA file")
	}

	good := filepath.Join(dir, "ca.pem")
	os.WriteFile(good, selfSignedPEM(t), 0o600)
	c, err = buildTLSConfig(MySQLConfig{SSL: true, SSLCA: good, Host: "h"})
	if err != nil || c.RootCAs == nil {
		t.Fatalf("custom CA: got %+v, %v", c, err)
	}
}

func TestValidateIdentifier(t *testing.T) {
	for _, ok := range []string{"app", "App_1", strings.Repeat("a", 32)} {
		if err := validateIdentifier(ok, "username", 32); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "a-b", "a b", "a`b", "a'b", strings.Repeat("a", 33)} {
		if err := validateIdentifier(bad, "username", 32); err == nil {
			t.Errorf("%q should be invalid", bad)
		}
	}
}

func TestProtection(t *testing.T) {
	cfg := MySQLConfig{Username: "provisioner", ProtectedUsers: []string{"dbadmin", "ops"}}
	cases := map[string]string{
		"ROOT":        "protected",
		"Provisioner": "protected",
		"dbadmin":     "protected",
		"OPS":         "protected",
		"rdsadmin":    "system",
		"RDSADMIN":    "system",
		"mariadb.sys": "system",
		"mysql.sys":   "system",
		"app":         "",
	}
	for name, want := range cases {
		if got := protection(name, cfg); got != want {
			t.Errorf("protection(%q) = %q, want %q", name, got, want)
		}
	}

	cfg.AllowProtectedUserSync = true
	if got := protection("dbadmin", cfg); got != "" {
		t.Errorf("override should allow dbadmin, got %q", got)
	}
	if got := protection("rdsadmin", cfg); got != "system" {
		t.Errorf("override must not allow rdsadmin, got %q", got)
	}
}

func TestLoadConfigProtectedUsers(t *testing.T) {
	env := baseEnv()
	env["MYSQL_PROTECTED_USERS"] = " dbadmin, ops  backup,,"
	cfg, err := loadConfig(envFrom(env))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(cfg.MySQL.ProtectedUsers, "|") != "dbadmin|ops|backup" {
		t.Fatalf("got %q", cfg.MySQL.ProtectedUsers)
	}
}

func TestEntryFromItem(t *testing.T) {
	item := onepassword.Item{ID: "id1", Title: "TitleUser", Fields: []onepassword.ItemField{
		{Title: "Password", Value: "  s3cret "},
		{Title: "DB", Value: "appdb"},
		{Title: "namespace", Value: "apps"},
	}}
	e, ok := entryFromItem(item)
	if !ok || e.Username != "TitleUser" || e.Password != "s3cret" || e.Database != "appdb" || e.Namespace != "apps" {
		t.Fatalf("got %+v, %v", e, ok)
	}

	item = onepassword.Item{Title: "x", Fields: []onepassword.ItemField{{Title: "username", Value: "u"}, {Title: "credential", Value: "p"}}}
	e, ok = entryFromItem(item)
	if !ok || e.Username != "u" || e.Database != "u" || e.Password != "p" {
		t.Fatalf("got %+v, %v", e, ok)
	}

	if _, ok := entryFromItem(onepassword.Item{Title: "nopw"}); ok {
		t.Fatal("item without password should be rejected")
	}
}

func TestSecretNameFor(t *testing.T) {
	if got := secretNameFor("My_App"); got != "mysql-my-app" {
		t.Fatalf("got %q", got)
	}
}

func TestLoadStaticSecretData(t *testing.T) {
	got := loadStaticSecretData([]string{"SECRET_MYSQL_HOST=db=1", "SECRET_EMPTY=", "SECRET_=x", "OTHER=1"})
	if len(got) != 1 || got["MYSQL_HOST"] != "db=1" {
		t.Fatalf("got %v", got)
	}
}

func selfSignedPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestIsProtectedDatabase(t *testing.T) {
	cfg := MySQLConfig{ProtectedDatabases: []string{"billing"}}
	for _, db := range []string{"mysql", "MySQL", "sys", "performance_schema", "information_schema", "Billing"} {
		if !isProtectedDatabase(db, cfg) {
			t.Errorf("%q should be protected", db)
		}
	}
	for _, db := range []string{"app", "mysq_", "mysql_app", "sys_app"} {
		if isProtectedDatabase(db, cfg) {
			t.Errorf("%q should not be protected", db)
		}
	}
}

func TestGrantDatabase(t *testing.T) {
	cases := map[string]string{
		"app":    "`app`",
		"mysq_":  "`mysq\\_`",
		"my_app": "`my\\_app`",
	}
	for in, want := range cases {
		if got := grantDatabase(in, true); got != want {
			t.Errorf("grantDatabase(%q, true) = %s, want %s", in, got, want)
		}
	}
	if got := grantDatabase("my_app", false); got != "`my_app`" {
		t.Errorf("grantDatabase with partial_revokes = %s, want `my_app`", got)
	}
}

func TestSyncUsersRejectsProtectedDatabase(t *testing.T) {
	called := false
	orig := syncOne
	syncOne = func(context.Context, *sql.DB, serverInfo, userEntry, string) (string, error) {
		called = true
		return "created", nil
	}
	t.Cleanup(func() { syncOne = orig })

	res := syncUsers(context.Background(), nil, serverInfo{GrantWildcards: true}, []userEntry{
		{Username: "evil", Database: "mysql"},
		{Username: "evil2", Database: "SYS"},
	}, MySQLConfig{Username: "provisioner", DefaultUserHost: "%"})
	if called || len(res.Synced) != 0 || strings.Join(res.Failed, ",") != "evil,evil2" {
		t.Fatalf("called=%v synced=%v failed=%v", called, res.Synced, res.Failed)
	}
}
