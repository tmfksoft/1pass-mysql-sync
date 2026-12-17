package main

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	onepassword "github.com/1password/onepassword-sdk-go"
)

type userEntry struct {
	ItemID    string
	ItemTitle string
	Username  string
	Password  string
	Database  string
	Namespace string
}

// findField returns the trimmed value of the first field whose label matches
// any of labels (case-insensitive), or "" if none match or the value is blank.
func findField(fields []onepassword.ItemField, labels ...string) string {
	for _, f := range fields {
		for _, label := range labels {
			if strings.EqualFold(f.Title, label) {
				return strings.TrimSpace(f.Value)
			}
		}
	}
	return ""
}

// entryFromItem maps a 1Password item to a userEntry. ok is false when the item
// has no usable username or password.
func entryFromItem(item onepassword.Item) (entry userEntry, ok bool) {
	username := findField(item.Fields, "username")
	if username == "" {
		username = item.Title
	}
	password := findField(item.Fields, "password", "credential")
	database := findField(item.Fields, "database", "db")
	if database == "" {
		database = username
	}
	if username == "" || password == "" {
		return userEntry{}, false
	}
	return userEntry{
		ItemID:    item.ID,
		ItemTitle: item.Title,
		Username:  username,
		Password:  password,
		Database:  database,
		Namespace: findField(item.Fields, "namespace"),
	}, true
}

// fetchEntries reads every item carrying cfg.Tag from cfg.Vault. Items that
// cannot be read are logged and returned in failed (by title) rather than
// aborting the run; an error is returned only if the vault cannot be listed.
func fetchEntries(ctx context.Context, cfg OnePasswordConfig) (entries []userEntry, failed []string, err error) {
	client, err := onepassword.NewClient(ctx,
		onepassword.WithServiceAccountToken(cfg.ServiceAccountToken),
		onepassword.WithIntegrationInfo("1pass-mysql-sync", version),
	)
	if err != nil {
		return nil, nil, fmt.Errorf("creating 1Password client: %w", err)
	}

	vaults, err := client.Vaults().List(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("listing 1Password vaults: %w", err)
	}
	vaultID := ""
	for _, v := range vaults {
		if v.ID == cfg.Vault || v.Title == cfg.Vault {
			vaultID = v.ID
			break
		}
	}
	if vaultID == "" {
		return nil, nil, fmt.Errorf("could not find 1Password vault matching %q", cfg.Vault)
	}

	overviews, err := client.Items().List(ctx, vaultID)
	if err != nil {
		return nil, nil, fmt.Errorf("listing 1Password items: %w", err)
	}

	for _, overview := range overviews {
		if cfg.Tag != "" && !slices.Contains(overview.Tags, cfg.Tag) {
			continue
		}

		item, err := client.Items().Get(ctx, vaultID, overview.ID)
		if err != nil {
			slog.Error("Failed to read 1Password item",
				"itemId", overview.ID, "itemTitle", overview.Title, "error", err.Error())
			failed = append(failed, overview.Title)
			continue
		}

		entry, ok := entryFromItem(item)
		if !ok {
			slog.Warn("Skipping 1Password item missing username or password",
				"itemId", item.ID, "itemTitle", item.Title)
			continue
		}
		entries = append(entries, entry)
	}

	return entries, failed, nil
}
