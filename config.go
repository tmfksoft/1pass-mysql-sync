package main

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

type Config struct {
	OnePassword OnePasswordConfig
	MySQL       MySQLConfig
	K8s         K8sConfig
}

type OnePasswordConfig struct {
	ServiceAccountToken string
	Vault               string
	Tag                 string
}

type MySQLConfig struct {
	Host     string
	Port     int
	Username string
	Password string
	// SSL is true when MYSQL_SSL=true or MYSQL_SSL_CA is set.
	SSL bool
	// SSLCA is the path to a PEM bundle of CA certificates to trust instead of
	// the system roots, e.g. the AWS RDS global-bundle.pem.
	SSLCA           string
	DefaultUserHost string
	// ProtectedUsers are extra usernames (from MYSQL_PROTECTED_USERS) that are
	// never synced unless AllowProtectedUserSync is set, on top of root and
	// Username. See systemAccounts for those that are never synced at all.
	ProtectedUsers []string
	// ProtectedDatabases are extra database names (from
	// MYSQL_PROTECTED_DATABASES) that are never synced, on top of
	// systemDatabases. There is no override.
	ProtectedDatabases     []string
	AllowProtectedUserSync bool
}

type K8sConfig struct {
	SyncSecrets      bool
	DefaultNamespace string
}

// loadConfig reads configuration through getenv (os.Getenv in production),
// reporting every missing required variable at once.
func loadConfig(getenv func(string) string) (Config, error) {
	var missing []string
	required := func(name string) string {
		v := getenv(name)
		if strings.TrimSpace(v) == "" {
			missing = append(missing, name)
		}
		return v
	}
	optional := func(name, fallback string) string {
		v := getenv(name)
		if strings.TrimSpace(v) == "" {
			return fallback
		}
		return v
	}
	flag := func(name string) bool {
		return strings.EqualFold(strings.TrimSpace(optional(name, "false")), "true")
	}

	cfg := Config{
		OnePassword: OnePasswordConfig{
			ServiceAccountToken: required("OP_SERVICE_ACCOUNT_TOKEN"),
			Vault:               required("OP_VAULT"),
			Tag:                 optional("OP_TAG", "mysql-sync"),
		},
		MySQL: MySQLConfig{
			Host:                   required("MYSQL_HOST"),
			Username:               required("MYSQL_USERNAME"),
			Password:               required("MYSQL_PASSWORD"),
			SSLCA:                  strings.TrimSpace(getenv("MYSQL_SSL_CA")),
			DefaultUserHost:        optional("MYSQL_USER_HOST", "%"),
			ProtectedUsers:         splitList(getenv("MYSQL_PROTECTED_USERS")),
			ProtectedDatabases:     splitList(getenv("MYSQL_PROTECTED_DATABASES")),
			AllowProtectedUserSync: flag("MYSQL_ALLOW_PROTECTED_USER_SYNC"),
		},
		K8s: K8sConfig{
			SyncSecrets:      flag("K8S_SYNC_SECRETS"),
			DefaultNamespace: optional("K8S_DEFAULT_NAMESPACE", "default"),
		},
	}
	cfg.MySQL.SSL = flag("MYSQL_SSL") || cfg.MySQL.SSLCA != ""

	if len(missing) > 0 {
		return Config{}, fmt.Errorf("missing required environment variables: %s", strings.Join(missing, ", "))
	}

	port, err := strconv.Atoi(strings.TrimSpace(optional("MYSQL_PORT", "3306")))
	if err != nil || port < 1 || port > 65535 {
		return Config{}, errors.New("MYSQL_PORT must be a number between 1 and 65535")
	}
	cfg.MySQL.Port = port

	return cfg, nil
}

// splitList splits a comma- or whitespace-separated list, dropping blanks.
func splitList(v string) []string {
	return strings.FieldsFunc(v, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n'
	})
}
