function required(name: string): string {
  const value = process.env[name];
  if (!value || value.trim() === "") {
    throw new Error(`Missing required environment variable: ${name}`);
  }
  return value;
}

function optional(name: string, fallback: string): string {
  const value = process.env[name];
  return value && value.trim() !== "" ? value : fallback;
}

export interface Config {
  onePassword: {
    serviceAccountToken: string;
    vault: string;
    tag: string;
  };
  mysql: {
    host: string;
    port: number;
    username: string;
    password: string;
    ssl: boolean;
    defaultUserHost: string;
    allowProtectedUserSync: boolean;
  };
  k8s: {
    syncSecrets: boolean;
    defaultNamespace: string;
  };
}

export function loadConfig(): Config {
  return {
    onePassword: {
      serviceAccountToken: required("OP_SERVICE_ACCOUNT_TOKEN"),
      vault: required("OP_VAULT"),
      tag: optional("OP_TAG", "mysql-sync"),
    },
    mysql: {
      host: required("MYSQL_HOST"),
      port: Number(optional("MYSQL_PORT", "3306")),
      username: required("MYSQL_USERNAME"),
      password: required("MYSQL_PASSWORD"),
      ssl: optional("MYSQL_SSL", "false").toLowerCase() === "true",
      defaultUserHost: optional("MYSQL_USER_HOST", "%"),
      allowProtectedUserSync: optional("MYSQL_ALLOW_PROTECTED_USER_SYNC", "false").toLowerCase() === "true",
    },
    k8s: {
      syncSecrets: optional("K8S_SYNC_SECRETS", "false").toLowerCase() === "true",
      defaultNamespace: optional("K8S_DEFAULT_NAMESPACE", "default"),
    },
  };
}
