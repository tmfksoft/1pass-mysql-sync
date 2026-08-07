import { createClient } from "@1password/sdk";
import type { ItemField } from "@1password/sdk";
import { logger } from "./logger";

export interface MysqlUserEntry {
  itemId: string;
  itemTitle: string;
  username: string;
  password: string;
  database: string;
  namespace?: string;
}

function findField(fields: ItemField[], ...labels: string[]): string | undefined {
  const wanted = labels.map((l) => l.toLowerCase());
  const match = fields.find((f) => f.title && wanted.includes(f.title.toLowerCase()));
  return match?.value?.trim() || undefined;
}

export async function fetchMysqlUserEntries(opts: {
  serviceAccountToken: string;
  vault: string;
  tag: string;
}): Promise<MysqlUserEntry[]> {
  const client = await createClient({
    auth: opts.serviceAccountToken,
    integrationName: "1pass-mysql-sync",
    integrationVersion: "1.0.0",
  });

  const vaults = await client.vaults.list();
  const vault = vaults.find((v) => v.id === opts.vault || v.title === opts.vault);
  if (!vault) {
    throw new Error(`Could not find 1Password vault matching "${opts.vault}"`);
  }
  const vaultId = vault.id;

  const itemOverviews = await client.items.list(vaultId);
  const entries: MysqlUserEntry[] = [];

  for (const overview of itemOverviews) {
    if (opts.tag && !(overview.tags ?? []).includes(opts.tag)) {
      continue;
    }

    const item = await client.items.get(vaultId, overview.id);
    const username = findField(item.fields, "username") ?? item.title;
    const password = findField(item.fields, "password", "credential");
    const database = findField(item.fields, "database", "db") ?? username;
    const namespace = findField(item.fields, "namespace");

    if (!username || !password) {
      logger.warn("Skipping 1Password item missing username or password", {
        itemId: item.id,
        itemTitle: item.title,
      });
      continue;
    }

    entries.push({
      itemId: item.id,
      itemTitle: item.title,
      username,
      password,
      database,
      namespace,
    });
  }

  return entries;
}
