import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import { getChaosFlags } from './chaos';
import { findUserByEmail, findUserById, type UserAccount } from './store';

export interface SessionRecord {
  token: string;
  userId: string;
  csrfToken: string;
  expiresAt: number;
}

export interface AuthedRequest extends Request {
  authUser?: UserAccount;
  session?: SessionRecord;
  authViaCookie?: boolean;
}

interface RateLimitBucket {
  ring: number[];
  head: number;
  count: number;
}

const sessions = new Map<string, SessionRecord>();
const userRateLimitBuckets = new Map<string, RateLimitBucket>();
const probeRateLimitBuckets = new Map<string, RateLimitBucket>();
const loginRateLimitBuckets = new Map<string, RateLimitBucket>();

const MAX_TRACKED_ENTRIES = 2000;

export const SESSION_COOKIE_NAME = 'ns_session';

export function clearSessionsAndRateLimits(): void {
  sessions.clear();
  userRateLimitBuckets.clear();
  probeRateLimitBuckets.clear();
  loginRateLimitBuckets.clear();
}

export function clearRateLimitBuckets(): void {
  userRateLimitBuckets.clear();
  probeRateLimitBuckets.clear();
  loginRateLimitBuckets.clear();
}

export function revokeSession(token: string): void {
  if (token) {
    sessions.delete(token);
  }
}

function pruneSessions(now: number): void {
  for (const [tok, sess] of sessions) {
    if (sess.expiresAt <= now) {
      sessions.delete(tok);
    }
  }
  while (sessions.size >= MAX_TRACKED_ENTRIES) {
    const oldestKey = sessions.keys().next().value;
    if (oldestKey === undefined) break;
    sessions.delete(oldestKey);
  }
}

export function createSessionForUser(user: UserAccount): SessionRecord {
  const now = Date.now();
  pruneSessions(now);
  const token = `ns_${crypto.randomBytes(18).toString('hex')}`;
  const csrfToken = crypto.randomBytes(16).toString('hex');
  const session: SessionRecord = {
    token,
    userId: user.id,
    csrfToken,
    expiresAt: now + 24 * 60 * 60 * 1000,
  };
  sessions.set(token, session);
  return session;
}

export function authenticateCredentials(email: string, password: string): {
  user: UserAccount;
  session: SessionRecord;
} | null {
  const user = findUserByEmail(email);
  if (!user || user.password !== password) {
    return null;
  }
  const session = createSessionForUser(user);
  return { user, session };
}

export function extractSession(req: Request): {
  user?: UserAccount;
  session?: SessionRecord;
  viaCookie: boolean;
} {
  const authHeader = req.headers.authorization;
  if (typeof authHeader === 'string' && authHeader.startsWith('Bearer ')) {
    const token = authHeader.slice('Bearer '.length).trim();
    const session = sessions.get(token);
    if (session && session.expiresAt > Date.now()) {
      const user = findUserById(session.userId);
      if (user) {
        return { user, session, viaCookie: false };
      }
    }
    return { viaCookie: false };
  }

  const cookieToken = req.cookies?.[SESSION_COOKIE_NAME];
  if (typeof cookieToken === 'string' && cookieToken.length > 0) {
    const session = sessions.get(cookieToken);
    if (session && session.expiresAt > Date.now()) {
      const user = findUserById(session.userId);
      if (user) {
        return { user, session, viaCookie: true };
      }
    }
  }
  return { viaCookie: false };
}

export function requireApiAuth(req: AuthedRequest, res: Response, next: NextFunction): void {
  const { user, session, viaCookie } = extractSession(req);
  if (!user || !session) {
    res.status(401).json({ error: 'unauthorized', message: 'Valid Bearer token or session cookie required' });
    return;
  }
  req.authUser = user;
  req.session = session;
  req.authViaCookie = viaCookie;
  next();
}

export function requireApiCookieCsrf(req: AuthedRequest, res: Response, next: NextFunction): void {
  if (!req.authViaCookie) {
    next();
    return;
  }
  const flags = getChaosFlags();
  if (flags.xss_and_csrf_bypass) {
    next();
    return;
  }
  if (!req.session) {
    res.status(401).json({ error: 'unauthorized', message: 'Valid session required' });
    return;
  }
  const provided =
    (typeof req.headers['x-csrf-token'] === 'string' ? req.headers['x-csrf-token'] : undefined) ??
    (typeof req.body?._csrf === 'string' ? req.body._csrf : undefined);
  if (!provided || provided !== req.session.csrfToken) {
    res.status(403).json({ error: 'invalid_csrf', message: 'Missing or stale CSRF token for cookie-authenticated API request' });
    return;
  }
  next();
}

export function requireWebAuth(req: AuthedRequest, res: Response, next: NextFunction): void {
  const { user, session, viaCookie } = extractSession(req);
  if (!user || !session) {
    res.redirect('/login');
    return;
  }
  req.authUser = user;
  req.session = session;
  req.authViaCookie = viaCookie;
  next();
}

export function requireWebCsrf(req: AuthedRequest, res: Response, next: NextFunction): void {
  const flags = getChaosFlags();
  if (flags.xss_and_csrf_bypass) {
    next();
    return;
  }
  if (!req.session) {
    res.status(401).send('Session required');
    return;
  }
  const provided =
    (typeof req.headers['x-csrf-token'] === 'string' ? req.headers['x-csrf-token'] : undefined) ??
    (typeof req.body?._csrf === 'string' ? req.body._csrf : undefined);
  if (!provided || provided !== req.session.csrfToken) {
    res.status(403).json({ error: 'invalid_csrf', message: 'Missing or stale CSRF token' });
    return;
  }
  next();
}

function checkRateLimitBucket(
  buckets: Map<string, RateLimitBucket>,
  bucketKey: string,
  maxRequests: number,
  windowMs: number,
  now: number,
): boolean {
  let bucket = buckets.get(bucketKey);
  if (bucket) {
    // O(1) LRU touch: move to most-recently-used position in Map
    buckets.delete(bucketKey);
    buckets.set(bucketKey, bucket);
    if (bucket.ring.length !== maxRequests) {
      bucket = { ring: new Array<number>(maxRequests), head: 0, count: 0 };
      buckets.set(bucketKey, bucket);
    }
  } else {
    if (buckets.size >= MAX_TRACKED_ENTRIES) {
      // O(1) LRU eviction of least-recently-used bucket
      const oldestKey = buckets.keys().next().value;
      if (oldestKey !== undefined) {
        buckets.delete(oldestKey);
      }
    }
    bucket = { ring: new Array<number>(maxRequests), head: 0, count: 0 };
    buckets.set(bucketKey, bucket);
  }

  // Evict expired timestamps from ring head in amortized O(1)
  const cutoff = now - windowMs;
  while (bucket.count > 0 && bucket.ring[bucket.head] <= cutoff) {
    bucket.head = (bucket.head + 1) % maxRequests;
    bucket.count -= 1;
  }

  if (bucket.count >= maxRequests) {
    return false;
  }

  const tail = (bucket.head + bucket.count) % maxRequests;
  bucket.ring[tail] = now;
  bucket.count += 1;
  return true;
}

export function rateLimitMiddleware(req: AuthedRequest, res: Response, next: NextFunction): void {
  const windowMs = 10_000;
  const now = Date.now();
  const userKey = `user:${req.authUser?.id ?? req.ip ?? 'anon'}`;
  if (!checkRateLimitBucket(userRateLimitBuckets, userKey, 1000, windowMs, now)) {
    res.setHeader('Retry-After', '10');
    res.status(429).json({
      error: 'rate_limit_exceeded',
      message: 'Too many requests in 10s sliding window',
      retry_after_seconds: 10,
    });
    return;
  }

  const clientHeader = req.headers['x-ratelimit-client'];
  // Enforce strict burst limit on isolated probe buckets without allowing bypass or eviction of user buckets.
  if (typeof clientHeader === 'string' && clientHeader.trim().length > 0) {
    const probeKey = `probe:${clientHeader.trim()}`;
    if (!checkRateLimitBucket(probeRateLimitBuckets, probeKey, 12, windowMs, now)) {
      res.setHeader('Retry-After', '10');
      res.status(429).json({
        error: 'rate_limit_exceeded',
        message: 'Too many requests in 10s sliding window',
        retry_after_seconds: 10,
      });
      return;
    }
  }
  next();
}

export function loginRateLimitMiddleware(req: Request, res: Response, next: NextFunction): void {
  const now = Date.now();
  const ipKey = `login:${req.ip ?? 'anon'}`;
  if (!checkRateLimitBucket(loginRateLimitBuckets, ipKey, 120, 10_000, now)) {
    res.setHeader('Retry-After', '10');
    res.status(429).json({
      error: 'rate_limit_exceeded',
      message: 'Too many login attempts in 10s window',
      retry_after_seconds: 10,
    });
    return;
  }
  next();
}
