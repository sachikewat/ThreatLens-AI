import crypto from 'crypto';
import { eq } from 'drizzle-orm';
import { ensureDatabaseSchema } from '../db/bootstrapSchema.ts';
import { db } from '../db/index.ts';
import { authConfigs } from '../db/schema.ts';
import { getOrCreateUser, writeAuditLog } from '../db/users.ts';
import { AuthUser, ReviewerAccessStatus } from '../types/threatlens.ts';

export const REVIEWER_UID = 'reviewer-access-account';
export const DEFAULT_REVIEWER_EMAIL = 'reviewer@threatlens.ai';
const REVIEWER_CONFIG_KEY = 'reviewer_access';
const TOKEN_PREFIX = 'tl1.';
const TOKEN_TTL_MS = 12 * 60 * 60 * 1000;

declare global {
  var _threatlensSessionSecret: string | undefined;
}

export class ReviewerAuthError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

function getSigningSecret(): string {
  const envSecret = process.env.SESSION_SIGNING_KEY?.trim();
  if (envSecret) return envSecret;
  if (!global._threatlensSessionSecret) {
    global._threatlensSessionSecret = crypto.randomBytes(32).toString('hex');
  }
  return global._threatlensSessionSecret;
}

function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPasswordHash(password: string, storedHash: string): boolean {
  const parts = storedHash.split(':');
  if (parts.length !== 2) return false;
  const [salt, expectedHex] = parts;
  if (!salt || !expectedHex) return false;
  const expectedBuf = Buffer.from(expectedHex, 'hex');
  const actualBuf = crypto.scryptSync(password, salt, 64);
  if (expectedBuf.length !== actualBuf.length) return false;
  return crypto.timingSafeEqual(expectedBuf, actualBuf);
}

function verifyPlainSecret(input: string, expected: string): boolean {
  const a = crypto.createHash('sha256').update(input, 'utf8').digest();
  const b = crypto.createHash('sha256').update(expected, 'utf8').digest();
  return crypto.timingSafeEqual(a, b);
}

function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

function validateEmail(email: string): string {
  const normalized = normalizeEmail(email);
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalized) || normalized.length > 160) {
    throw new ReviewerAuthError('Please enter a valid reviewer email address.', 400);
  }
  return normalized;
}

function validatePassword(password: string): string {
  if (typeof password !== 'string' || password.length < 8 || password.length > 128) {
    throw new ReviewerAuthError(
      'Reviewer password must be between 8 and 128 characters.',
      400
    );
  }
  return password;
}

export function signReviewerToken(uid: string, email: string): string {
  const payload = {
    sub: uid,
    email,
    iat: Date.now(),
    exp: Date.now() + TOKEN_TTL_MS,
  };
  const payloadB64 = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto
    .createHmac('sha256', getSigningSecret())
    .update(payloadB64)
    .digest('base64url');
  return `${TOKEN_PREFIX}${payloadB64}.${sig}`;
}

export function verifyReviewerToken(
  token: string
): { uid: string; email: string } | null {
  if (!token.startsWith(TOKEN_PREFIX)) return null;
  const body = token.slice(TOKEN_PREFIX.length);
  const dotIdx = body.indexOf('.');
  if (dotIdx <= 0) return null;

  const payloadB64 = body.slice(0, dotIdx);
  const providedSig = body.slice(dotIdx + 1);
  if (!payloadB64 || !providedSig) return null;

  const expectedSig = crypto
    .createHmac('sha256', getSigningSecret())
    .update(payloadB64)
    .digest('base64url');

  const providedBuf = Buffer.from(providedSig, 'utf8');
  const expectedBuf = Buffer.from(expectedSig, 'utf8');
  if (
    providedBuf.length !== expectedBuf.length ||
    !crypto.timingSafeEqual(providedBuf, expectedBuf)
  ) {
    return null;
  }

  try {
    const parsed = JSON.parse(
      Buffer.from(payloadB64, 'base64url').toString('utf8')
    ) as { sub?: string; email?: string; exp?: number };
    if (
      parsed.sub !== REVIEWER_UID ||
      typeof parsed.email !== 'string' ||
      typeof parsed.exp !== 'number' ||
      parsed.exp <= Date.now()
    ) {
      return null;
    }
    return { uid: parsed.sub, email: parsed.email };
  } catch {
    return null;
  }
}

export async function getReviewerStatus(): Promise<ReviewerAccessStatus> {
  await ensureDatabaseSchema();
  const envEmail = process.env.REVIEWER_EMAIL?.trim() || DEFAULT_REVIEWER_EMAIL;
  const envPassword = process.env.REVIEWER_PASSWORD?.trim();
  if (envPassword) {
    return {
      configured: true,
      source: 'env',
      email: envEmail,
      enabled: true,
    };
  }

  const rows = await db
    .select()
    .from(authConfigs)
    .where(eq(authConfigs.configKey, REVIEWER_CONFIG_KEY));
  if (rows.length > 0) {
    return {
      configured: true,
      source: 'database',
      email: rows[0].email,
      enabled: rows[0].enabled,
    };
  }

  return {
    configured: false,
    source: 'unconfigured',
    email: envEmail,
    enabled: false,
  };
}

export async function setupInitialReviewerCredentials(
  emailInput: string,
  passwordInput: string
): Promise<{ token: string; user: AuthUser }> {
  await ensureDatabaseSchema();
  if (process.env.REVIEWER_PASSWORD?.trim()) {
    throw new ReviewerAuthError(
      'Reviewer credentials are already configured in server environment settings.',
      409
    );
  }

  const email = validateEmail(emailInput || DEFAULT_REVIEWER_EMAIL);
  const password = validatePassword(passwordInput);
  const passwordHash = hashPassword(password);

  const inserted = await db
    .insert(authConfigs)
    .values({
      configKey: REVIEWER_CONFIG_KEY,
      email,
      passwordHash,
      enabled: true,
      updatedBy: email,
      updatedAt: new Date(),
    })
    .onConflictDoNothing({ target: authConfigs.configKey })
    .returning();

  if (inserted.length === 0) {
    throw new ReviewerAuthError(
      'Reviewer credentials have already been claimed. Sign in with the reviewer password or ask an Admin to update it in Settings.',
      409
    );
  }

  const user = await getOrCreateUser(REVIEWER_UID, email, 'ThreatLens Reviewer');
  await writeAuditLog({
    actorEmail: email,
    actorRole: user.role,
    action: 'REVIEWER_CREDENTIALS_CLAIMED',
    resourceType: 'AuthConfig',
    resourceId: REVIEWER_CONFIG_KEY,
    details: `Initial reviewer credentials set for ${email} with ${user.role} access.`,
  });

  const token = signReviewerToken(user.uid, user.email);
  return { token, user };
}

export async function authenticateReviewer(
  emailInput: string,
  passwordInput: string
): Promise<{ token: string; user: AuthUser }> {
  await ensureDatabaseSchema();
  if (typeof emailInput !== 'string' || typeof passwordInput !== 'string') {
    throw new ReviewerAuthError('Email and password are required.', 400);
  }

  const email = normalizeEmail(emailInput);
  const password = passwordInput;
  if (!email || !password) {
    throw new ReviewerAuthError('Email and password are required.', 400);
  }

  const envPassword = process.env.REVIEWER_PASSWORD?.trim();
  const envEmail = normalizeEmail(
    process.env.REVIEWER_EMAIL?.trim() || DEFAULT_REVIEWER_EMAIL
  );

  let authenticatedEmail: string | null = null;

  if (envPassword) {
    if (email === envEmail && verifyPlainSecret(password, envPassword)) {
      authenticatedEmail = envEmail;
    } else {
      throw new ReviewerAuthError('Invalid reviewer email or password.', 401);
    }
  } else {
    const rows = await db
      .select()
      .from(authConfigs)
      .where(eq(authConfigs.configKey, REVIEWER_CONFIG_KEY));

    if (rows.length === 0) {
      throw new ReviewerAuthError(
        'Reviewer credentials have not been set up yet.',
        401
      );
    }

    const row = rows[0];
    if (!row.enabled) {
      throw new ReviewerAuthError(
        'Reviewer access is currently disabled by an administrator.',
        403
      );
    }

    if (
      email !== normalizeEmail(row.email) ||
      !verifyPasswordHash(password, row.passwordHash)
    ) {
      throw new ReviewerAuthError('Invalid reviewer email or password.', 401);
    }
    authenticatedEmail = row.email;
  }

  const user = await getOrCreateUser(
    REVIEWER_UID,
    authenticatedEmail,
    'ThreatLens Reviewer'
  );
  if (!user.isActive) {
    throw new ReviewerAuthError(
      'Your reviewer account has been disabled by an administrator.',
      403
    );
  }

  await writeAuditLog({
    actorEmail: user.email,
    actorRole: user.role,
    action: 'REVIEWER_SIGNED_IN',
    resourceType: 'Session',
    resourceId: user.uid,
    details: `Reviewer signed in with ${user.role} permissions.`,
  });

  const token = signReviewerToken(user.uid, user.email);
  return { token, user };
}

export async function updateReviewerConfigByAdmin(
  actorEmail: string,
  actorRole: string,
  input: { email?: string; password?: string; enabled?: boolean }
): Promise<ReviewerAccessStatus> {
  await ensureDatabaseSchema();
  const existingRows = await db
    .select()
    .from(authConfigs)
    .where(eq(authConfigs.configKey, REVIEWER_CONFIG_KEY));

  const nextEmail = input.email
    ? validateEmail(input.email)
    : existingRows[0]?.email ||
      normalizeEmail(process.env.REVIEWER_EMAIL?.trim() || DEFAULT_REVIEWER_EMAIL);

  const nextEnabled =
    typeof input.enabled === 'boolean'
      ? input.enabled
      : existingRows[0]?.enabled ?? true;

  if (existingRows.length === 0) {
    const password = validatePassword(input.password || '');
    await db.insert(authConfigs).values({
      configKey: REVIEWER_CONFIG_KEY,
      email: nextEmail,
      passwordHash: hashPassword(password),
      enabled: nextEnabled,
      updatedBy: actorEmail,
      updatedAt: new Date(),
    });
  } else {
    const patch: Partial<typeof authConfigs.$inferInsert> = {
      email: nextEmail,
      enabled: nextEnabled,
      updatedBy: actorEmail,
      updatedAt: new Date(),
    };
    if (input.password && input.password.length > 0) {
      patch.passwordHash = hashPassword(validatePassword(input.password));
    }
    await db
      .update(authConfigs)
      .set(patch)
      .where(eq(authConfigs.configKey, REVIEWER_CONFIG_KEY));
  }

  await writeAuditLog({
    actorEmail,
    actorRole,
    action: 'REVIEWER_CONFIG_UPDATED',
    resourceType: 'AuthConfig',
    resourceId: REVIEWER_CONFIG_KEY,
    details: `Updated reviewer access for ${nextEmail} (enabled=${nextEnabled}${input.password ? ', password rotated' : ''}).`,
  });

  return getReviewerStatus();
}
