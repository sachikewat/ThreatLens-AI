import { drizzle } from 'drizzle-orm/node-postgres';
import { Pool } from 'pg';
import * as schema from './schema.ts';

declare global {
  var _postgresPool: Pool | undefined;
}

function resolveSslConfig(databaseUrl: string): { rejectUnauthorized: boolean } | undefined {
  const lower = databaseUrl.toLowerCase();
  if (lower.includes('sslmode=disable')) {
    return undefined;
  }

  let hostname = '';
  try {
    hostname = new URL(databaseUrl).hostname.toLowerCase();
  } catch {
    hostname = '';
  }

  const isLocalOrInternalHost =
    hostname === 'localhost' ||
    hostname === '127.0.0.1' ||
    hostname === 'postgres' ||
    (hostname.length > 0 && !hostname.includes('.'));

  if (
    isLocalOrInternalHost &&
    !lower.includes('sslmode=require') &&
    !lower.includes('ssl=true')
  ) {
    return undefined;
  }

  const requiresSsl =
    lower.includes('sslmode=require') ||
    lower.includes('sslmode=no-verify') ||
    lower.includes('ssl=true') ||
    hostname.endsWith('.render.com') ||
    lower.includes('.render.com') ||
    lower.includes('neon.tech') ||
    lower.includes('supabase.');

  if (requiresSsl) {
    return { rejectUnauthorized: false };
  }

  return process.env.NODE_ENV === 'production' && !isLocalOrInternalHost
    ? { rejectUnauthorized: false }
    : undefined;
}

export const createPool = () => {
  if (!global._postgresPool) {
    const databaseUrl = process.env.DATABASE_URL?.trim();
    if (databaseUrl) {
      const ssl = resolveSslConfig(databaseUrl);
      global._postgresPool = new Pool({
        connectionString: databaseUrl,
        ...(ssl ? { ssl } : {}),
        max: 10,
        connectionTimeoutMillis: 15000,
      });
    } else {
      global._postgresPool = new Pool({
        host: process.env.SQL_HOST,
        user: process.env.SQL_USER,
        password: process.env.SQL_PASSWORD,
        database: process.env.SQL_DB_NAME,
        max: 10,
        connectionTimeoutMillis: 15000,
      });
    }

    global._postgresPool.on('error', (err) => {
      console.error('Unexpected error on idle SQL pool client:', err);
    });
  }
  return global._postgresPool;
};

const pool = createPool();

export const db = drizzle(pool, { schema });
