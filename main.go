// Command 1pass-mysql-sync syncs MySQL/MariaDB user accounts from 1Password.
// It is intended to run hourly as a Kubernetes CronJob: each run reads tagged
// items from a vault, reconciles database users against them, then exits.
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/joho/godotenv"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	os.Exit(run())
}

// run returns the process exit code: 1 if the run could not start or if any
// item, user or secret failed, otherwise 0.
func run() int {
	slog.SetDefault(newLogger(os.Stdout, os.Stderr))
	_ = godotenv.Load() // optional .env for local development

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cfg, err := loadConfig(os.Getenv)
	if err != nil {
		slog.Error("Sync failed", "error", err.Error())
		return 1
	}

	slog.Info("Fetching MySQL user entries from 1Password", "vault", cfg.OnePassword.Vault, "tag", cfg.OnePassword.Tag)
	entries, fetchFailed, err := fetchEntries(ctx, cfg.OnePassword)
	if err != nil {
		slog.Error("Sync failed", "error", err.Error())
		return 1
	}
	slog.Info("Found entries to sync", "count", len(entries))

	db, err := openMySQL(ctx, cfg.MySQL)
	if err != nil {
		slog.Error("Sync failed", "error", err.Error())
		return 1
	}
	defer db.Close()
	server := detectServer(ctx, db)
	slog.Info("Connected to database server", "version", server.Version, "tls", cfg.MySQL.SSL, "grantWildcards", server.GrantWildcards)

	result := syncUsers(ctx, db, server, entries, cfg.MySQL)
	result.Failed = append(fetchFailed, result.Failed...)

	synced := make([]string, len(result.Synced))
	for i, u := range result.Synced {
		synced[i] = u.Username
	}
	slog.Info("MySQL sync complete", "synced", synced, "skipped", result.Skipped, "failed", result.Failed)

	secretFailures := 0
	if cfg.K8s.SyncSecrets && len(result.Synced) > 0 {
		secretFailures = syncSecrets(ctx, cfg.K8s, result.Synced)
	}

	if len(result.Failed) > 0 || secretFailures > 0 {
		slog.Error("Sync finished with failures", "failedEntries", len(result.Failed), "failedSecrets", secretFailures)
		return 1
	}
	return 0
}

// syncSecrets mirrors each synced user into a Kubernetes Secret and returns
// how many could not be written.
func syncSecrets(ctx context.Context, cfg K8sConfig, users []syncedUser) int {
	client, err := newKubeClient()
	if err != nil {
		slog.Error("Failed to create Kubernetes client", "error", err.Error())
		return len(users)
	}
	staticData := loadStaticSecretData(os.Environ())

	failures := 0
	for _, user := range users {
		if err := syncKubernetesSecret(ctx, client, user, cfg.DefaultNamespace, staticData); err != nil {
			slog.Error("Failed to sync Kubernetes secret", "username", user.Username, "error", err.Error())
			failures++
		}
	}
	return failures
}
