import { KubeConfig, CoreV1Api, ApiException, V1Secret } from "@kubernetes/client-node";
import { logger } from "./logger";
import { SyncedUser } from "./mysql";

const IDENTIFIER_PATTERN = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/;

export interface K8sSecretSyncOptions {
  defaultNamespace: string;
  staticData: Record<string, string>;
}

let cachedApi: CoreV1Api | undefined;

function getApi(): CoreV1Api {
  if (!cachedApi) {
    const kubeConfig = new KubeConfig();
    kubeConfig.loadFromDefault();
    cachedApi = kubeConfig.makeApiClient(CoreV1Api);
  }
  return cachedApi;
}

export function loadStaticSecretData(env: NodeJS.ProcessEnv): Record<string, string> {
  const data: Record<string, string> = {};
  for (const [key, value] of Object.entries(env)) {
    if (key.startsWith("SECRET_") && value !== undefined && value !== "") {
      data[key.slice("SECRET_".length)] = value;
    }
  }
  return data;
}

export async function syncKubernetesSecret(
  user: SyncedUser,
  options: K8sSecretSyncOptions,
): Promise<void> {
  const namespace = user.namespace || options.defaultNamespace;
  // Kubernetes object names must be lowercase RFC 1123 labels; MySQL usernames may contain
  // uppercase letters and underscores, so sanitize rather than reject valid MySQL usernames.
  const secretName = `mysql-${user.username.toLowerCase().replace(/_/g, "-")}`;

  if (!IDENTIFIER_PATTERN.test(secretName) || secretName.length > 253) {
    logger.error("Skipping Kubernetes secret sync: invalid secret name", {
      username: user.username,
      secretName,
    });
    return;
  }
  if (!IDENTIFIER_PATTERN.test(namespace)) {
    logger.error("Skipping Kubernetes secret sync: invalid namespace", {
      username: user.username,
      namespace,
    });
    return;
  }

  const api = getApi();
  const secret: V1Secret = {
    metadata: {
      name: secretName,
      namespace,
      labels: {
        "app.kubernetes.io/managed-by": "1pass-mysql-sync",
      },
      annotations: {
        "1pass-mysql-sync/item-id": user.itemId,
        "1pass-mysql-sync/item-title": user.itemTitle,
      },
    },
    type: "Opaque",
    stringData: {
      ...options.staticData,
      MYSQL_USERNAME: user.username,
      MYSQL_PASSWORD: user.password,
      MYSQL_DATABASE: user.database,
    },
  };

  try {
    await api.readNamespacedSecret({ name: secretName, namespace });
    await api.replaceNamespacedSecret({ name: secretName, namespace, body: secret });
    logger.info("Updated Kubernetes secret", { secretName, namespace });
  } catch (error) {
    if (error instanceof ApiException && error.code === 404) {
      await api.createNamespacedSecret({ namespace, body: secret });
      logger.info("Created Kubernetes secret", { secretName, namespace });
      return;
    }
    throw error;
  }
}
