import { type NextFunction, type RequestHandler, Router, type Response } from 'express';
import {
  authenticateCredentials,
  type AuthedRequest,
  clearRateLimitBuckets,
  loginRateLimitMiddleware,
  rateLimitMiddleware,
  requireApiAuth,
  requireApiCookieCsrf,
  SESSION_COOKIE_NAME,
} from '../auth';
import {
  activeChaosNames,
  getChaosFlags,
  maybeSlowQuery,
  resetChaosFlags,
  setChaosFlags,
  shouldTriggerIntermittent500,
} from '../chaos';
import {
  createOrder,
  createTransfer,
  deleteOrder,
  findUserById,
  formatOrderForApi,
  getOrderById,
  listOrdersForTenant,
  listTransfersForTenant,
  normalizeScheduledAt,
  type OrderStatus,
  seedStore,
  updateOrder,
} from '../store';

const VALID_CURRENCIES = new Set(['CAD', 'USD', 'EUR']);
const VALID_STATUSES = new Set<OrderStatus>(['PENDING', 'APPROVED', 'SETTLED', 'CANCELLED']);
const ORDER_ID_RE = /^[a-zA-Z0-9_-]{1,64}$/;

function asyncHandler(
  fn: (req: AuthedRequest, res: Response, next: NextFunction) => Promise<void> | void,
): RequestHandler {
  return (req, res, next) => {
    Promise.resolve(fn(req as AuthedRequest, res, next)).catch(next);
  };
}

function parseStrictStringInt(raw: unknown): number | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed || !/^-?\d+$/.test(trimmed)) return null;
  const parsed = Number(trimmed);
  return Number.isSafeInteger(parsed) ? parsed : null;
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function badRequest(res: Response, message: string): void {
  res.status(400).json({ error: 'validation_error', message });
}

export function buildApiRouter(): Router {
  const router = Router();

  router.get('/health', (_req, res) => {
    res.json({
      status: 'ok',
      service: 'northstar-demo-target',
      version: process.env.APP_VERSION || '1.0.0',
      chaos_active: activeChaosNames(),
    });
  });

  router.get('/chaos/flags', (_req, res) => {
    res.json(getChaosFlags());
  });

  router.put('/chaos/flags', (req, res) => {
    if (!isPlainObject(req.body)) {
      badRequest(res, 'Expected JSON object of chaos boolean flags');
      return;
    }
    res.json(setChaosFlags(req.body));
  });

  router.post('/chaos/reset', (_req, res) => {
    res.json(resetChaosFlags());
  });

  router.post('/reset-data', (_req, res) => {
    seedStore();
    clearRateLimitBuckets();
    res.json({ status: 'reset', chaos_active: activeChaosNames() });
  });

  router.post('/auth/login', loginRateLimitMiddleware, (req, res) => {
    if (!isPlainObject(req.body)) {
      badRequest(res, 'Expected JSON login payload');
      return;
    }
    const { email, password } = req.body;
    if (
      typeof email !== 'string' ||
      typeof password !== 'string' ||
      email.trim().length === 0 ||
      email.length > 120 ||
      password.length === 0 ||
      password.length > 128
    ) {
      badRequest(res, 'Valid email and password strings are required');
      return;
    }

    const auth = authenticateCredentials(email.trim(), password);
    if (!auth) {
      res.status(401).json({ error: 'invalid_credentials', message: 'Invalid email or password' });
      return;
    }

    res.cookie(SESSION_COOKIE_NAME, auth.session.token, {
      httpOnly: true,
      sameSite: 'lax',
      path: '/',
    });

    res.json({
      token: auth.session.token,
      csrf_token: auth.session.csrfToken,
      user: {
        id: auth.user.id,
        email: auth.user.email,
        name: auth.user.name,
        tenant_id: auth.user.tenantId,
        balance_cents: auth.user.balanceCents,
      },
    });
  });

  router.get('/orders', requireApiAuth, rateLimitMiddleware, asyncHandler(async (req: AuthedRequest, res) => {
    await maybeSlowQuery();
    if (shouldTriggerIntermittent500()) {
      res.status(500).json({ error: 'internal_error', message: 'Simulated transient database timeout on orders list' });
      return;
    }

    const rawLimit = req.query.limit;
    const rawOffset = req.query.offset;
    const rawStatus = req.query.status;
    const rawQ = req.query.q;

    let limit = 20;
    if (rawLimit !== undefined) {
      const parsed = parseStrictStringInt(rawLimit);
      if (parsed === null || parsed < 1 || parsed > 100) {
        badRequest(res, 'limit must be an integer between 1 and 100');
        return;
      }
      limit = parsed;
    }

    let offset = 0;
    if (rawOffset !== undefined) {
      const parsed = parseStrictStringInt(rawOffset);
      if (parsed === null || parsed < 0 || parsed > 1_000_000) {
        badRequest(res, 'offset must be an integer between 0 and 1000000');
        return;
      }
      offset = parsed;
    }

    let status: OrderStatus | undefined;
    if (rawStatus !== undefined) {
      if (typeof rawStatus !== 'string' || !VALID_STATUSES.has(rawStatus as OrderStatus)) {
        badRequest(res, 'status must be one of PENDING, APPROVED, SETTLED, CANCELLED');
        return;
      }
      status = rawStatus as OrderStatus;
    }

    let q: string | undefined;
    if (rawQ !== undefined) {
      if (typeof rawQ !== 'string' || rawQ.length > 100) {
        badRequest(res, 'q must be a string up to 100 characters');
        return;
      }
      q = rawQ;
    }

    const result = listOrdersForTenant(req.authUser!.tenantId, { limit, offset, status, q });
    res.json({
      items: result.items.map(formatOrderForApi),
      total: result.total,
      limit: result.limit,
      offset: result.offset,
    });
  }));

  router.post('/orders', requireApiAuth, requireApiCookieCsrf, rateLimitMiddleware, asyncHandler(async (req: AuthedRequest, res) => {
    await maybeSlowQuery();
    if (shouldTriggerIntermittent500()) {
      res.status(500).json({ error: 'internal_error', message: 'Simulated transient ledger write error on order create' });
      return;
    }

    if (!isPlainObject(req.body)) {
      badRequest(res, 'Expected JSON object');
      return;
    }

    const allowedKeys = new Set(['title', 'amount_cents', 'currency', 'notes', 'scheduled_at']);
    for (const k of Object.keys(req.body)) {
      if (!allowedKeys.has(k)) {
        badRequest(res, `Unexpected field: ${k}`);
        return;
      }
    }

    const { title, amount_cents, currency, notes, scheduled_at } = req.body;
    if (typeof title !== 'string' || title.trim().length === 0 || title.length > 200) {
      badRequest(res, 'title must be a non-empty string up to 200 characters');
      return;
    }
    if (
      typeof amount_cents !== 'number' ||
      !Number.isInteger(amount_cents) ||
      amount_cents < 1 ||
      amount_cents > 100_000_000
    ) {
      badRequest(res, 'amount_cents must be an integer between 1 and 100000000');
      return;
    }
    if (currency !== undefined && (typeof currency !== 'string' || !VALID_CURRENCIES.has(currency))) {
      badRequest(res, 'currency must be one of CAD, USD, EUR');
      return;
    }
    if (notes !== undefined && (typeof notes !== 'string' || notes.length > 2000)) {
      badRequest(res, 'notes must be a string up to 2000 characters');
      return;
    }
    if (scheduled_at !== undefined) {
      if (typeof scheduled_at !== 'string' || scheduled_at.length > 64) {
        badRequest(res, 'scheduled_at must be a valid ISO datetime string');
        return;
      }
      const norm = normalizeScheduledAt(scheduled_at);
      if (!norm.ok) {
        badRequest(res, norm.error);
        return;
      }
    }

    const created = createOrder(req.authUser!.tenantId, {
      title: title.trim(),
      amount_cents,
      currency: (currency as 'CAD' | 'USD' | 'EUR' | undefined) ?? 'CAD',
      notes: typeof notes === 'string' ? notes : '',
      scheduled_at: typeof scheduled_at === 'string' ? scheduled_at : undefined,
    });

    res.status(201).json(formatOrderForApi(created));
  }));

  router.get('/orders/:order_id', requireApiAuth, (req: AuthedRequest, res) => {
    const orderId = String(req.params.order_id ?? '');
    if (!ORDER_ID_RE.test(orderId)) {
      badRequest(res, 'Invalid order_id format');
      return;
    }

    const { order, forbidden } = getOrderById(orderId, req.authUser!.tenantId);
    if (forbidden) {
      res.status(403).json({ error: 'forbidden', message: 'Cross-tenant access denied' });
      return;
    }
    if (!order) {
      res.status(404).json({ error: 'not_found', message: 'Order not found' });
      return;
    }
    res.json(formatOrderForApi(order));
  });

  router.patch('/orders/:order_id', requireApiAuth, requireApiCookieCsrf, asyncHandler(async (req: AuthedRequest, res) => {
    const orderId = String(req.params.order_id ?? '');
    if (!ORDER_ID_RE.test(orderId)) {
      badRequest(res, 'Invalid order_id format');
      return;
    }
    if (!isPlainObject(req.body)) {
      badRequest(res, 'Expected JSON object');
      return;
    }

    const allowedKeys = new Set(['title', 'amount_cents', 'status', 'notes', 'version']);
    for (const k of Object.keys(req.body)) {
      if (!allowedKeys.has(k)) {
        badRequest(res, `Unexpected field: ${k}`);
        return;
      }
    }

    const { title, amount_cents, status, notes, version } = req.body;
    if (title !== undefined && (typeof title !== 'string' || title.trim().length === 0 || title.length > 200)) {
      badRequest(res, 'title must be a non-empty string up to 200 characters');
      return;
    }
    if (
      amount_cents !== undefined &&
      (typeof amount_cents !== 'number' || !Number.isInteger(amount_cents) || amount_cents < 1 || amount_cents > 100_000_000)
    ) {
      badRequest(res, 'amount_cents must be an integer between 1 and 100000000');
      return;
    }
    if (status !== undefined && (typeof status !== 'string' || !VALID_STATUSES.has(status as OrderStatus))) {
      badRequest(res, 'status must be one of PENDING, APPROVED, SETTLED, CANCELLED');
      return;
    }
    if (notes !== undefined && (typeof notes !== 'string' || notes.length > 2000)) {
      badRequest(res, 'notes must be a string up to 2000 characters');
      return;
    }
    if (version !== undefined && (typeof version !== 'number' || !Number.isSafeInteger(version) || version < 1 || version > 1_000_000)) {
      badRequest(res, 'version must be an integer between 1 and 1000000');
      return;
    }

    const result = await updateOrder(orderId, req.authUser!.tenantId, {
      title: typeof title === 'string' ? title.trim() : undefined,
      amount_cents: typeof amount_cents === 'number' ? amount_cents : undefined,
      status: status as OrderStatus | undefined,
      notes: typeof notes === 'string' ? notes : undefined,
      version: typeof version === 'number' ? version : undefined,
    });

    if (result.status === 'not_found') {
      res.status(404).json({ error: 'not_found', message: 'Order not found' });
      return;
    }
    if (result.status === 'forbidden') {
      res.status(403).json({ error: 'forbidden', message: 'Cross-tenant access denied' });
      return;
    }
    if (result.status === 'conflict') {
      res.status(409).json({ error: 'version_conflict', message: 'Optimistic lock version mismatch' });
      return;
    }
    res.json(formatOrderForApi(result.order));
  }));

  router.delete('/orders/:order_id', requireApiAuth, requireApiCookieCsrf, (req: AuthedRequest, res) => {
    const orderId = String(req.params.order_id ?? '');
    if (!ORDER_ID_RE.test(orderId)) {
      badRequest(res, 'Invalid order_id format');
      return;
    }
    const result = deleteOrder(orderId, req.authUser!.tenantId);
    if (result === 'not_found') {
      res.status(404).json({ error: 'not_found', message: 'Order not found' });
      return;
    }
    if (result === 'forbidden') {
      res.status(403).json({ error: 'forbidden', message: 'Cross-tenant access denied' });
      return;
    }
    res.status(204).send();
  });

  router.get('/transfers', requireApiAuth, (req: AuthedRequest, res) => {
    const user = findUserById(req.authUser!.id);
    res.json({
      items: listTransfersForTenant(req.authUser!.tenantId),
      balance_cents: user?.balanceCents ?? req.authUser!.balanceCents,
    });
  });

  router.post('/transfers', requireApiAuth, requireApiCookieCsrf, rateLimitMiddleware, asyncHandler(async (req: AuthedRequest, res) => {
    await maybeSlowQuery();
    if (shouldTriggerIntermittent500()) {
      res.status(500).json({ error: 'internal_error', message: 'Simulated transient payment gateway 500 error' });
      return;
    }

    if (!isPlainObject(req.body)) {
      badRequest(res, 'Expected JSON object');
      return;
    }
    const allowedKeys = new Set(['recipient', 'amount_cents', 'currency', 'memo']);
    for (const k of Object.keys(req.body)) {
      if (!allowedKeys.has(k)) {
        badRequest(res, `Unexpected field: ${k}`);
        return;
      }
    }

    const { recipient, amount_cents, currency, memo } = req.body;
    if (typeof recipient !== 'string' || recipient.trim().length === 0 || recipient.length > 120) {
      badRequest(res, 'recipient must be a non-empty string up to 120 characters');
      return;
    }
    if (
      typeof amount_cents !== 'number' ||
      !Number.isInteger(amount_cents) ||
      amount_cents < 1 ||
      amount_cents > 10_000_000
    ) {
      badRequest(res, 'amount_cents must be an integer between 1 and 10000000');
      return;
    }
    if (currency !== undefined && (typeof currency !== 'string' || !VALID_CURRENCIES.has(currency))) {
      badRequest(res, 'currency must be one of CAD, USD, EUR');
      return;
    }
    if (memo !== undefined && (typeof memo !== 'string' || memo.length > 500)) {
      badRequest(res, 'memo must be a string up to 500 characters');
      return;
    }

    const rawIdem = req.headers['idempotency-key'];
    let idempotencyKey: string | undefined;
    if (rawIdem !== undefined) {
      if (typeof rawIdem !== 'string') {
        badRequest(res, 'Idempotency-Key header must be a single string');
        return;
      }
      if (rawIdem.length > 128) {
        badRequest(res, 'Idempotency-Key header must be at most 128 characters');
        return;
      }
      const trimmedIdem = rawIdem.trim();
      if (trimmedIdem.length > 0) {
        idempotencyKey = trimmedIdem;
      }
    }

    const result = await createTransfer(req.authUser!.id, {
      recipient: recipient.trim(),
      amount_cents,
      currency: (currency as 'CAD' | 'USD' | 'EUR' | undefined) ?? 'CAD',
      memo: typeof memo === 'string' ? memo : '',
      idempotencyKey,
    });

    if (result.status === 'not_found') {
      res.status(401).json({ error: 'unauthorized', message: 'Account not found' });
      return;
    }
    if (result.status === 'insufficient_funds') {
      res.status(409).json({ error: 'insufficient_funds', message: 'Insufficient account balance' });
      return;
    }
    if (result.status === 'idempotency_conflict') {
      res.status(409).json({
        error: 'idempotency_conflict',
        message: 'Idempotency-Key reused with different transfer payload',
      });
      return;
    }

    res.status(result.replayed ? 200 : 201).json(result.transfer);
  }));

  return router;
}
