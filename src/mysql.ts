import mysql, { Connection } from "mysql2/promise";
import { logger } from "./logger";
import { MysqlUserEntry } from "./onepassword";

const IDENTIFIER_PATTERN = /^[A-Za-z0-9_]+$/;

function assertValidIdentifier(name: string, kind: "username" | "database", maxLength: number): void {
  if (!IDENTIFIER_PATTERN.test(name)) {
    throw new Error(
      `Invalid ${kind} "${name}": only letters, numbers and underscores are allowed`,
    );
  }
  if (name.length > maxLength) {
    throw new Error(`Invalid ${kind} "${name}": exceeds max length of ${maxLength}`);
  }
}

export interface MysqlConnectionOptions {
  host: string;
  port: number;
  username: string;
  password: string;
  ssl: boolean;
}

export interface SyncOptions {
  defaultUserHost: string;
  allowProtectedUserSync: boolean;
}

const PROTECTED_USERNAMES = new Set(["root"]);

function isProtectedUsername(username: string, connectionOptions: MysqlConnectionOptions): boolean {
  const lower = username.toLowerCase();
  return PROTECTED_USERNAMES.has(lower) || lower === connectionOptions.username.toLowerCase();
}

export interface SyncedUser {
  username: string;
  password: string;
  database: string;
  namespace?: string;
  itemId: string;
  itemTitle: string;
  status: "created" | "updated";
}

export interface SyncResult {
  synced: SyncedUser[];
  skipped: string[];
}

async function userExists(connection: Connection, username: string, host: string): Promise<boolean> {
  const [rows] = await connection.query(
    "SELECT 1 FROM mysql.user WHERE User = ? AND Host = ? LIMIT 1",
    [username, host],
  );
  return Array.isArray(rows) && rows.length > 0;
}

export async function syncMysqlUsers(
  entries: MysqlUserEntry[],
  connectionOptions: MysqlConnectionOptions,
  syncOptions: SyncOptions,
): Promise<SyncResult> {
  const connection = await mysql.createConnection({
    host: connectionOptions.host,
    port: connectionOptions.port,
    user: connectionOptions.username,
    password: connectionOptions.password,
    ssl: connectionOptions.ssl ? {} : undefined,
    multipleStatements: false,
  });

  const result: SyncResult = { synced: [], skipped: [] };

  try {
    for (const entry of entries) {
      const host = syncOptions.defaultUserHost;

      try {
        assertValidIdentifier(entry.username, "username", 32);
        assertValidIdentifier(entry.database, "database", 64);
      } catch (error) {
        logger.error("Skipping entry with invalid identifier", {
          itemId: entry.itemId,
          itemTitle: entry.itemTitle,
          error: (error as Error).message,
        });
        result.skipped.push(entry.username);
        continue;
      }

      if (!syncOptions.allowProtectedUserSync && isProtectedUsername(entry.username, connectionOptions)) {
        logger.warn("Skipping protected username (set MYSQL_ALLOW_PROTECTED_USER_SYNC=true to override)", {
          itemId: entry.itemId,
          itemTitle: entry.itemTitle,
          username: entry.username,
        });
        result.skipped.push(entry.username);
        continue;
      }

      const dbIdentifier = connection.escapeId(entry.database);
      const exists = await userExists(connection, entry.username, host);

      if (!exists) {
        logger.info("Creating new MySQL user and database", {
          username: entry.username,
          database: entry.database,
          host,
        });

        await connection.query(`CREATE DATABASE IF NOT EXISTS ${dbIdentifier}`);
        await connection.query("CREATE USER ?@? IDENTIFIED BY ?", [
          entry.username,
          host,
          entry.password,
        ]);
        await connection.query(
          `GRANT ALL PRIVILEGES ON ${dbIdentifier}.* TO ?@?`,
          [entry.username, host],
        );
        await connection.query("FLUSH PRIVILEGES");

        result.synced.push({
          username: entry.username,
          password: entry.password,
          database: entry.database,
          namespace: entry.namespace,
          itemId: entry.itemId,
          itemTitle: entry.itemTitle,
          status: "created",
        });
      } else {
        logger.info("Updating password for existing MySQL user", {
          username: entry.username,
          host,
        });

        await connection.query("ALTER USER ?@? IDENTIFIED BY ?", [
          entry.username,
          host,
          entry.password,
        ]);

        result.synced.push({
          username: entry.username,
          password: entry.password,
          database: entry.database,
          namespace: entry.namespace,
          itemId: entry.itemId,
          itemTitle: entry.itemTitle,
          status: "updated",
        });
      }
    }
  } finally {
    await connection.end();
  }

  return result;
}
