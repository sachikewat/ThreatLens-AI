import { eq } from 'drizzle-orm';
import { ensureDatabaseSchema } from './bootstrapSchema.ts';
import { db } from '../db/index.ts';
import { auditLogs, roles, users } from '../db/schema.ts';
import { AuthUser, UserRole } from '../types/threatlens.ts';

export async function ensureBaseRoles() {
  try {
    await ensureDatabaseSchema();
    const existing = await db.select().from(roles);
    if (existing.length === 0) {
      await db
        .insert(roles)
        .values([
          {
            name: 'Admin',
            description: 'Full platform governance, MCP configuration, approval authority, and user management.',
            permissions: [
              'alerts:read',
              'alerts:write',
              'investigate:run',
              'approvals:decide',
              'mcp:configure',
              'users:manage',
              'reports:export',
            ],
          },
          {
            name: 'Analyst',
            description: 'SOC investigator authorized to triage alerts, run AI investigations, correlate logs, and propose/review containment.',
            permissions: [
              'alerts:read',
              'alerts:write',
              'investigate:run',
              'approvals:decide',
              'reports:export',
            ],
          },
        ])
        .onConflictDoNothing();
    }
    return await db.select().from(roles);
  } catch (error) {
    console.error('Failed to ensure base roles:', error);
    throw new Error('Database error ensuring roles.', { cause: error });
  }
}

export async function getOrCreateUser(
  uid: string,
  email: string,
  displayName?: string
): Promise<AuthUser> {
  try {
    const allRoles = await ensureBaseRoles();
    const adminRole = allRoles.find((r) => r.name === 'Admin') || allRoles[0];
    const analystRole = allRoles.find((r) => r.name === 'Analyst') || adminRole;

    const existingUsers = await db.select().from(users);
    const nonReviewerUsers = existingUsers.filter(
      (u) => u.uid !== 'reviewer-access-account'
    );
    const isInitialAdmin =
      uid !== 'reviewer-access-account' &&
      (nonReviewerUsers.length === 0 ||
        email.toLowerCase() === 'kewatsachijk@gmail.com');
    const targetRoleId = isInitialAdmin ? adminRole.id : analystRole.id;

    const existingUser = existingUsers.find((u) => u.uid === uid);

    let savedUser;
    if (existingUser) {
      const updated = await db
        .update(users)
        .set({
          email,
          displayName: displayName || existingUser.displayName,
          lastLoginAt: new Date(),
        })
        .where(eq(users.uid, uid))
        .returning();
      savedUser = updated[0];
    } else {
      const inserted = await db
        .insert(users)
        .values({
          uid,
          email,
          displayName: displayName || email.split('@')[0],
          roleId: targetRoleId,
          isActive: true,
          lastLoginAt: new Date(),
        })
        .onConflictDoUpdate({
          target: users.uid,
          set: {
            email,
            lastLoginAt: new Date(),
          },
        })
        .returning();
      savedUser = inserted[0];
    }

    const userRole = allRoles.find((r) => r.id === savedUser.roleId);
    const roleName: UserRole = userRole?.name === 'Admin' ? 'Admin' : 'Analyst';

    return {
      id: savedUser.id,
      uid: savedUser.uid,
      email: savedUser.email,
      displayName: savedUser.displayName,
      role: roleName,
      isActive: savedUser.isActive,
      lastLoginAt: savedUser.lastLoginAt ? savedUser.lastLoginAt.toISOString() : null,
    };
  } catch (error) {
    console.error('Database error in getOrCreateUser:', error);
    throw new Error('Failed to synchronize user profile.', { cause: error });
  }
}

export async function listUsersWithRoles(): Promise<AuthUser[]> {
  try {
    const rows = await db
      .select({
        id: users.id,
        uid: users.uid,
        email: users.email,
        displayName: users.displayName,
        isActive: users.isActive,
        lastLoginAt: users.lastLoginAt,
        roleName: roles.name,
      })
      .from(users)
      .innerJoin(roles, eq(users.roleId, roles.id));

    return rows.map((r) => ({
      id: r.id,
      uid: r.uid,
      email: r.email,
      displayName: r.displayName,
      role: r.roleName === 'Admin' ? 'Admin' : 'Analyst',
      isActive: r.isActive,
      lastLoginAt: r.lastLoginAt ? r.lastLoginAt.toISOString() : null,
    }));
  } catch (error) {
    console.error('Database error listing users:', error);
    throw new Error('Failed to load users.', { cause: error });
  }
}

export async function updateUserRoleOrStatus(
  targetUserId: number,
  updates: { role?: UserRole; isActive?: boolean }
): Promise<AuthUser | null> {
  try {
    const allRoles = await ensureBaseRoles();
    const patch: Partial<typeof users.$inferInsert> = {};

    if (updates.role) {
      const matched = allRoles.find((r) => r.name === updates.role);
      if (matched) patch.roleId = matched.id;
    }
    if (typeof updates.isActive === 'boolean') {
      patch.isActive = updates.isActive;
    }

    const updated = await db
      .update(users)
      .set(patch)
      .where(eq(users.id, targetUserId))
      .returning();

    if (updated.length === 0) return null;
    const row = updated[0];
    const roleObj = allRoles.find((r) => r.id === row.roleId);
    return {
      id: row.id,
      uid: row.uid,
      email: row.email,
      displayName: row.displayName,
      role: roleObj?.name === 'Admin' ? 'Admin' : 'Analyst',
      isActive: row.isActive,
      lastLoginAt: row.lastLoginAt ? row.lastLoginAt.toISOString() : null,
    };
  } catch (error) {
    console.error('Database error updating user:', error);
    throw new Error('Failed to update user.', { cause: error });
  }
}

export async function writeAuditLog(entry: {
  actorEmail: string;
  actorRole: string;
  action: string;
  resourceType: string;
  resourceId: string;
  details: string;
}) {
  try {
    await db.insert(auditLogs).values(entry);
  } catch (error) {
    console.error('Failed to write audit log:', error);
  }
}
