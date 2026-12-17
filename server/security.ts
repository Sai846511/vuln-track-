import crypto from 'crypto';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import type { NextFunction, Request, Response } from 'express';
import { loadDb, type UserDoc } from './db.ts';

const EPHEMERAL_SECRET = crypto.randomBytes(32).toString('hex');

function getJwtSecret(): string {
  return process.env.JWT_SECRET && process.env.JWT_SECRET.trim().length > 0
    ? process.env.JWT_SECRET
    : EPHEMERAL_SECRET;
}

export function hashPassword(password: string): string {
  return bcrypt.hashSync(password, 10);
}

export function verifyPassword(plain: string, hash: string): boolean {
  return bcrypt.compareSync(plain, hash);
}

export interface TokenPayload {
  sub: string;
  org_id: string | null;
  role: UserDoc['role'];
}

export function createAccessToken(payload: TokenPayload): string {
  const minutes = Number(process.env.ACCESS_TOKEN_EXPIRE_MINUTES || '120');
  return jwt.sign(payload, getJwtSecret(), {
    algorithm: 'HS256',
    expiresIn: `${minutes}m`,
  });
}

export function verifyAccessToken(token: string): TokenPayload {
  return jwt.verify(token, getJwtSecret(), { algorithms: ['HS256'] }) as TokenPayload;
}

export function parseCookies(cookieHeader: string | undefined): Record<string, string> {
  const cookies: Record<string, string> = {};
  if (!cookieHeader) return cookies;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx > -1) {
      const key = part.slice(0, idx).trim();
      const val = decodeURIComponent(part.slice(idx + 1).trim());
      cookies[key] = val;
    }
  }
  return cookies;
}

export function setSessionCookie(res: Response, req: Request, token: string): void {
  const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https';
  const parts = [
    `vulntrack_session=${encodeURIComponent(token)}`,
    'Path=/',
    'HttpOnly',
    'Max-Age=7200',
    isHttps ? 'SameSite=None' : 'SameSite=Lax',
  ];
  if (isHttps) {
    parts.push('Secure');
    parts.push('Partitioned');
  }
  res.setHeader('Set-Cookie', parts.join('; '));
}

export function clearSessionCookie(res: Response, req: Request): void {
  const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https';
  const parts = [
    'vulntrack_session=',
    'Path=/',
    'HttpOnly',
    'Max-Age=0',
    isHttps ? 'SameSite=None' : 'SameSite=Lax',
  ];
  if (isHttps) {
    parts.push('Secure');
    parts.push('Partitioned');
  }
  res.setHeader('Set-Cookie', parts.join('; '));
}

export interface AuthenticatedRequest extends Request {
  authUser?: Omit<UserDoc, 'password_hash'>;
}

export function sanitizeUser(user: UserDoc): Omit<UserDoc, 'password_hash'> {
  const { password_hash: _ignored, ...rest } = user;
  return rest;
}

export function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  const authHeader = req.headers.authorization;
  let token: string | null = null;
  let usedCookie = false;

  if (authHeader && authHeader.startsWith('Bearer ')) {
    token = authHeader.slice(7).trim();
  } else {
    const cookies = parseCookies(req.headers.cookie);
    if (cookies.vulntrack_session) {
      token = cookies.vulntrack_session;
      usedCookie = true;
    }
  }

  if (!token) {
    res.status(401).json({ detail: 'Authentication required.' });
    return;
  }

  // CSRF check when mutating solely via cookie auth
  if (usedCookie && ['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) {
    const origin = req.headers.origin;
    const host = (req.headers['x-forwarded-host'] as string) || req.headers.host;
    const hasCustomHeader = req.headers['x-requested-with'] === 'VulnTrackSPA';
    if (!hasCustomHeader && origin && host && !origin.includes(host.split(':')[0])) {
      res.status(403).json({ detail: 'Origin verification failed.' });
      return;
    }
  }

  try {
    const decoded = verifyAccessToken(token);
    const db = loadDb();
    const user = db.users.find((u) => u.id === decoded.sub && u.is_active);
    if (!user) {
      res.status(401).json({ detail: 'User account not found or inactive.' });
      return;
    }
    req.authUser = sanitizeUser(user);
    next();
  } catch {
    res.status(401).json({ detail: 'Invalid or expired authentication token.' });
  }
}

export function requireOrgUser(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  requireAuth(req, res, () => {
    if (!req.authUser?.organization_id) {
      res.status(403).json({ detail: 'Organization setup is required before accessing tenant resources.' });
      return;
    }
    next();
  });
}

export function requireRoles(allowedRoles: Array<UserDoc['role']>) {
  return (req: AuthenticatedRequest, res: Response, next: NextFunction): void => {
    requireOrgUser(req, res, () => {
      if (!req.authUser || !allowedRoles.includes(req.authUser.role)) {
        res.status(403).json({ detail: `Insufficient permissions. Required role: ${allowedRoles.join(', ')}.` });
        return;
      }
      next();
    });
  };
}
