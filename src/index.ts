import "dotenv/config";
import { loadConfig } from "./config";
import { fetchMysqlUserEntries } from "./onepassword";
import { syncMysqlUsers } from "./mysql";
import { loadStaticSecretData, syncKubernetesSecret } from "./k8s";
import { logger } from "./logger";

async function main(): Promise<void> {
  const config = loadConfig();

  logger.info("Fetching MySQL user entries from 1Password", {
    vault: config.onePassword.vault,
    tag: config.onePassword.tag,
  });

  const entries = await fetchMysqlUserEntries({
    serviceAccountToken: config.onePassword.serviceAccountToken,
    vault: config.onePassword.vault,
    tag: config.onePassword.tag,
  });

  logger.info(`Found ${entries.length} entries to sync`);

  const result = await syncMysqlUsers(
    entries,
    {
      host: config.mysql.host,
      port: config.mysql.port,
      username: config.mysql.username,
      password: config.mysql.password,
      ssl: config.mysql.ssl,
    },
    {
      defaultUserHost: config.mysql.defaultUserHost,
      allowProtectedUserSync: config.mysql.allowProtectedUserSync,
    },
  );

  logger.info("MySQL sync complete", {
    synced: result.synced.map((u) => u.username),
    skipped: result.skipped,
  });

  if (config.k8s.syncSecrets) {
    const staticData = loadStaticSecretData(process.env);

    for (const user of result.synced) {
      try {
        await syncKubernetesSecret(user, {
          defaultNamespace: config.k8s.defaultNamespace,
          staticData,
        });
      } catch (error) {
        logger.error("Failed to sync Kubernetes secret", {
          username: user.username,
          error: error instanceof Error ? error.message : String(error),
        });
      }
    }
  }
}

main().catch((error) => {
  logger.error("Sync failed", { error: error instanceof Error ? error.message : String(error) });
  process.exitCode = 1;
});
