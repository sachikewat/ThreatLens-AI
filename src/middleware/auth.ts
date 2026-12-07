import { Request, Response, NextFunction } from 'express';
import type { DecodedIdToken } from 'firebase-admin/auth';
import { adminAuth } from '../lib/firebase-admin.ts';
import { verifyReviewerToken } from '../lib/reviewerAuth.ts';
import { getOrCreateUser } from '../db/users.ts';
import { AuthUser } from '../types/threatlens.ts';

export interface AuthRequest extends Request {
  authUser?: AuthUser;
}

function getErrorDetail(error: unknown): string {
  const parts: string[] = [];
  let cur: unknown = error;
  while (cur && typeof cur === 'object') {
    const rec = cur as { message?: unknown; code?: unknown; cause?: unknown };
    if (typeof rec.code === 'string') parts.push(rec.code);
    if (typeof rec.message === 'string') parts.push(rec.message);
    cur = rec.cause;
  }
  return parts.join(' ').toLowerCase();
}

export const requireAuth = async (
  req: AuthRequest,
  res: Response,
  next: NextFunction
) => {
  const authHeader = req.headers.authorization;
  let uid = 'workspace-default-admin';
  let email = 'kewatsachijk@gmail.com';
  let displayName: string | undefined = 'Security Operator';

  if (authHeader && authHeader.startsWith('Bearer ')) {
    const token = authHeader.slice(7).trim();
    if (!token) {
      res.status(401).json({ error: 'Authentication token is empty.' });
      return;
    }

    if (token.startsWith('tl1.')) {
      const reviewer = verifyReviewerToken(token);
      if (!reviewer) {
        res.status(401).json({
          error: 'Reviewer session expired or invalid. Please sign in again.',
        });
        return;
      }
      uid = reviewer.uid;
      email = reviewer.email;
      displayName = 'ThreatLens Reviewer';
    } else {
      let decoded: DecodedIdToken;
      try {
        decoded = await adminAuth.verifyIdToken(token);
      } catch (error) {
        const code =
          error && typeof error === 'object' && 'code' in error
            ? String((error as { code?: unknown }).code)
            : '';
        console.error('Firebase token verification failed:', code || error);
        if (code === 'auth/id-token-expired') {
          res.status(401).json({
            error: 'Your sign-in session expired. Please retry or sign in again.',
          });
          return;
        }
        res.status(401).json({
          error: 'Invalid or expired session token. Please sign in again.',
        });
        return;
      }
      uid = decoded.uid;
      email = decoded.email || `${decoded.uid}@users.threatlens.local`;
      displayName = decoded.name;
    }
  }

  try {
    const user = await getOrCreateUser(uid, email, displayName);
    if (!user.isActive) {
      res.status(403).json({
        error: 'Your account has been disabled by an administrator.',
      });
      return;
    }
    req.authUser = user;
    next();
  } catch (error) {
    console.error('Database error synchronizing authenticated user:', error);
    const detail = getErrorDetail(error);
    if (
      detail.includes('econnrefused') ||
      detail.includes('enotfound') ||
      detail.includes('etimedout') ||
      detail.includes('28p01') ||
      detail.includes('3d000') ||
      detail.includes('password authentication')
    ) {
      res.status(500).json({
        error:
          'Unable to connect to the PostgreSQL database. Verify DATABASE_URL or SQL connection environment variables on the server.',
      });
      return;
    }
    res.status(500).json({
      error:
        'Database error while loading your workspace profile. Verify PostgreSQL is reachable and retry.',
    });
  }
};

export const requireAdmin = (
  req: AuthRequest,
  res: Response,
  next: NextFunction
) => {
  if (!req.authUser || req.authUser.role !== 'Admin') {
    res.status(403).json({ error: 'Administrator privileges required for this action.' });
    return;
  }
  next();
};
