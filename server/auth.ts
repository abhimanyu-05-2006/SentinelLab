import crypto from 'node:crypto';
import type { Request, Response, NextFunction } from 'express';
import type { Permission, UserAccount, UserRole } from './types.ts';

// Ephemeral fallback secret per process if SENTINELLAB_SESSION_SECRET is not set
const CONFIGURED_SESSION_SECRET =
  process.env.SENTINELLAB_SESSION_SECRET && process.env.SENTINELLAB_SESSION_SECRET.trim().length >= 16
    ? process.env.SENTINELLAB_SESSION_SECRET.trim()
    : null;

const SESSION_SECRET = CONFIGURED_SESSION_SECRET ?? crypto.randomBytes(32).toString('hex');

export function hasConfiguredSessionSecret(): boolean {
  return CONFIGURED_SESSION_SECRET !== null;
}

export const ROLE_PERMISSIONS: Record<UserRole, Permission[]> = {
  AI_ENGINEER: [
    'overview:view',
    'playground:run',
    'agents:manage',
    'experiments:run',
    'experiments:view_own',
    'corpus:view',
    'corpus:manage',
    'defenses:view',
    'analytics:view',
    'reports:export',
    'audit_logs:view_own',
    'external_agents:view',
    'external_agents:manage',
    'external_agents:test',
  ],
  SECURITY_REVIEWER: [
    'overview:view',
    'experiments:view_all',
    'corpus:view',
    'defenses:view',
    'approvals:view',
    'approvals:decide',
    'analytics:view',
    'reports:export',
    'audit_logs:view_all',
    'external_agents:view',
  ],
  AI_PRODUCT_MANAGER: [
    'overview:view',
    'experiments:view_all',
    'corpus:view',
    'defenses:view',
    'analytics:view',
    'reports:export',
    'external_agents:view',
  ],
  ADMINISTRATOR: [
    'overview:view',
    'playground:run',
    'agents:manage',
    'experiments:run',
    'experiments:view_own',
    'experiments:view_all',
    'corpus:view',
    'corpus:manage',
    'defenses:view',
    'defenses:configure',
    'approvals:view',
    'approvals:decide',
    'analytics:view',
    'reports:export',
    'audit_logs:view_all',
    'audit_logs:view_own',
    'team:manage',
    'settings:manage',
    'system_health:view',
    'external_agents:view',
    'external_agents:manage',
    'external_agents:test',
  ],
};

export function hasPermission(role: UserRole, permission: Permission): boolean {
  return ROLE_PERMISSIONS[role]?.includes(permission) ?? false;
}

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  const parts = storedHash.split(':');
  if (parts.length !== 2) return false;
  const [salt, expectedHex] = parts;
  const derived = crypto.scryptSync(password, salt, 64);
  const expectedBuf = Buffer.from(expectedHex, 'hex');
  if (derived.length !== expectedBuf.length) return false;
  return crypto.timingSafeEqual(derived, expectedBuf);
}

export function generateOpaqueToken(bytes = 32): string {
  return crypto.randomBytes(bytes).toString('hex');
}

export function hashToken(rawToken: string): string {
  return crypto.createHmac('sha256', SESSION_SECRET).update(rawToken).digest('hex');
}

export function createSignedSessionToken(userId: string, ttlMs: number): string {
  const now = Date.now();
  const payload = {
    uid: userId,
    jti: crypto.randomBytes(16).toString('hex'),
    iat: now,
    exp: now + ttlMs,
  };
  const payloadB64 = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sigB64 = crypto.createHmac('sha256', SESSION_SECRET).update(payloadB64).digest('base64url');
  return `sl1.${payloadB64}.${sigB64}`;
}

export type SignedTokenVerification =
  | { status: 'valid'; uid: string; exp: number }
  | { status: 'invalid_signature' | 'expired' | 'malformed' };

export function verifySignedSessionToken(rawToken: string): SignedTokenVerification {
  const parts = rawToken.split('.');
  if (parts.length !== 3 || parts[0] !== 'sl1') {
    return { status: 'malformed' };
  }
  const [, payloadB64, sigB64] = parts;
  if (!payloadB64 || !sigB64) {
    return { status: 'malformed' };
  }
  let providedSig: Buffer;
  try {
    providedSig = Buffer.from(sigB64, 'base64url');
  } catch {
    return { status: 'malformed' };
  }
  const expectedSig = crypto.createHmac('sha256', SESSION_SECRET).update(payloadB64).digest();
  if (
    providedSig.length !== expectedSig.length ||
    !crypto.timingSafeEqual(providedSig, expectedSig)
  ) {
    return { status: 'invalid_signature' };
  }
  try {
    const parsed = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8')) as {
      uid?: unknown;
      exp?: unknown;
    };
    if (typeof parsed.uid !== 'string' || typeof parsed.exp !== 'number') {
      return { status: 'malformed' };
    }
    if (parsed.exp <= Date.now()) {
      return { status: 'expired' };
    }
    return { status: 'valid', uid: parsed.uid, exp: parsed.exp };
  } catch {
    return { status: 'malformed' };
  }
}

export function parseCookies(cookieHeader: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!cookieHeader) return out;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = decodeURIComponent(part.slice(idx + 1).trim());
    if (key) out[key] = val;
  }
  return out;
}

// Sliding-window rate limiter for sensitive auth endpoints
const rateBuckets = new Map<string, number[]>();

export function checkRateLimit(key: string, maxRequests: number, windowMs: number): boolean {
  const now = Date.now();
  const timestamps = (rateBuckets.get(key) ?? []).filter((ts) => now - ts < windowMs);
  if (timestamps.length >= maxRequests) {
    rateBuckets.set(key, timestamps);
    return false;
  }
  timestamps.push(now);
  rateBuckets.set(key, timestamps);
  return true;
}

export function authRateLimiter(maxRequests = 15, windowMs = 60_000) {
  return (req: Request, res: Response, next: NextFunction) => {
    const ip = req.ip || req.socket.remoteAddress || 'unknown';
    const key = `${req.path}:${ip}`;
    if (!checkRateLimit(key, maxRequests, windowMs)) {
      res.status(429).json({
        error: 'Too many authentication attempts. Please wait a minute before retrying.',
      });
      return;
    }
    next();
  };
}

export interface AuthenticatedRequest extends Request {
  user?: UserAccount;
  sessionTokenHash?: string;
  authFailureReason?: 'missing_serverless_secret';
}

export function extractRawSessionToken(req: Request): { token: string | null; viaCookie: boolean } {
  const authHeader = req.headers.authorization;
  if (authHeader && authHeader.startsWith('Bearer ')) {
    const tok = authHeader.slice(7).trim();
    if (tok) return { token: tok, viaCookie: false };
  }
  const cookies = parseCookies(req.headers.cookie);
  if (cookies.sl_session) {
    return { token: cookies.sl_session, viaCookie: true };
  }
  return { token: null, viaCookie: false };
}

export function verifyCookieCsrf(req: Request): boolean {
  if (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS') return true;
  if (req.headers['x-requested-with'] === 'SentinelLab') return true;
  const origin = req.headers.origin;
  const host = (req.headers['x-forwarded-host'] || req.headers.host) as string | undefined;
  if (origin && host) {
    try {
      const originHost = new URL(origin).host;
      return originHost === host;
    } catch {
      return false;
    }
  }
  return false;
}
