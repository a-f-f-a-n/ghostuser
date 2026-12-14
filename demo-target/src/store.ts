import { getChaosFlags } from './chaos';

export type OrderStatus = 'PENDING' | 'APPROVED' | 'SETTLED' | 'CANCELLED';

export interface UserAccount {
  id: string;
  email: string;
  password: string;
  name: string;
  tenantId: string;
  balanceCents: number;
}

export interface Order {
  id: string;
  tenant_id: string;
  title: string;
  amount_cents: number;
  currency: 'CAD' | 'USD' | 'EUR';
  status: OrderStatus;
  notes: string;
  scheduled_at: string;
  version: number;
  created_at: string;
  updated_at: string;
}

export interface Transfer {
  id: string;
  tenant_id: string;
  from_user_id: string;
  recipient: string;
  amount_cents: number;
  currency: 'CAD' | 'USD' | 'EUR';
  memo: string;
  idempotency_key: string | null;
  status: 'COMPLETED';
  balance_after_cents: number;
  created_at: string;
}

export type CreateTransferResult =
  | { status: 'ok'; transfer: Transfer; replayed: boolean }
  | { status: 'not_found' }
  | { status: 'insufficient_funds' }
  | { status: 'idempotency_conflict' };

interface IdempotencyEntry {
  transfer: Transfer;
  payloadKey: string;
}

const users = new Map<string, UserAccount>();
const usersByEmail = new Map<string, UserAccount>();
const orders = new Map<string, Order>();
const ordersByTenant = new Map<string, Order[]>();
const transfers = new Map<string, Transfer>();
const idempotencyCache = new Map<string, IdempotencyEntry>();
const inFlightIdempotency = new Map<string, { payloadKey: string; promise: Promise<CreateTransferResult> }>();

const MAX_IDEMPOTENCY_ENTRIES = 5000;
const MAX_STORED_ORDERS = 2000;
const MAX_STORED_TRANSFERS = 2000;
const SEEDED_ORDER_IDS = new Set(['ord-acme-1', 'ord-acme-2', 'ord-globex-1']);

let orderSeq = 100;
let transferSeq = 100;

function compareOrderId(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function upsertTenantOrderIndex(order: Order): void {
  let list = ordersByTenant.get(order.tenant_id);
  if (!list) {
    ordersByTenant.set(order.tenant_id, [order]);
    return;
  }
  let lo = 0;
  let hi = list.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (compareOrderId(list[mid].id, order.id) < 0) {
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }
  if (lo < list.length && list[lo].id === order.id) {
    list[lo] = order;
  } else {
    list.splice(lo, 0, order);
  }
}

function removeTenantOrderIndex(order: Order): void {
  const list = ordersByTenant.get(order.tenant_id);
  if (!list) return;
  let lo = 0;
  let hi = list.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const cmp = compareOrderId(list[mid].id, order.id);
    if (cmp === 0) {
      list.splice(mid, 1);
      return;
    }
    if (cmp < 0) {
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
}

function setOrder(order: Order): void {
  orders.set(order.id, order);
  upsertTenantOrderIndex(order);
}

function addUser(user: UserAccount): void {
  users.set(user.id, user);
  usersByEmail.set(user.email.toLowerCase(), user);
}

export function seedStore(): void {
  users.clear();
  usersByEmail.clear();
  orders.clear();
  ordersByTenant.clear();
  transfers.clear();
  idempotencyCache.clear();
  inFlightIdempotency.clear();
  orderSeq = 100;
  transferSeq = 100;

  addUser({
    id: 'user-alice',
    email: 'alice@acme.test',
    password: 'Password123!',
    name: 'Alice Tremblay',
    tenantId: 'acme',
    balanceCents: 250000,
  });

  addUser({
    id: 'user-bob',
    email: 'bob@globex.test',
    password: 'Password123!',
    name: 'Bob Mercer',
    tenantId: 'globex',
    balanceCents: 400000,
  });

  const now = '2026-12-01T10:00:00.000Z';
  setOrder({
    id: 'ord-acme-1',
    tenant_id: 'acme',
    title: 'Toronto Cloud Settlement',
    amount_cents: 12500,
    currency: 'CAD',
    status: 'APPROVED',
    notes: 'Q4 primary settlement batch',
    scheduled_at: '2026-12-10T15:00:00.000Z',
    version: 1,
    created_at: now,
    updated_at: now,
  });

  setOrder({
    id: 'ord-acme-2',
    tenant_id: 'acme',
    title: 'Montreal Vendor Invoice',
    amount_cents: 8400,
    currency: 'CAD',
    status: 'PENDING',
    notes: 'Requires standard dual-review',
    scheduled_at: '2026-12-12T18:30:00.000Z',
    version: 1,
    created_at: now,
    updated_at: now,
  });

  setOrder({
    id: 'ord-globex-1',
    tenant_id: 'globex',
    title: 'Globex Confidential Payroll Run',
    amount_cents: 95000,
    currency: 'USD',
    status: 'APPROVED',
    notes: 'Restricted tenant ledger entry',
    scheduled_at: '2026-12-15T14:00:00.000Z',
    version: 1,
    created_at: now,
    updated_at: now,
  });
}

seedStore();

export function findUserByEmail(email: string): UserAccount | undefined {
  return usersByEmail.get(email.toLowerCase());
}

export function findUserById(id: string): UserAccount | undefined {
  return users.get(id);
}

export function listOrdersForTenant(
  tenantId: string,
  opts: { limit?: number; offset?: number; status?: string; q?: string } = {},
): { items: Order[]; total: number; limit: number; offset: number } {
  const limit = opts.limit ?? 20;
  const offset = opts.offset ?? 0;
  const tenantOrders = ordersByTenant.get(tenantId) ?? [];
  if (!opts.status && !opts.q) {
    return {
      items: tenantOrders.slice(offset, offset + limit),
      total: tenantOrders.length,
      limit,
      offset,
    };
  }
  const qLower = opts.q ? opts.q.toLowerCase() : '';
  const filtered: Order[] = [];
  for (const o of tenantOrders) {
    if (opts.status && o.status !== opts.status) continue;
    if (qLower && !o.title.toLowerCase().includes(qLower) && !o.notes.toLowerCase().includes(qLower)) continue;
    filtered.push(o);
  }
  return { items: filtered.slice(offset, offset + limit), total: filtered.length, limit, offset };
}

export function getOrderById(id: string, tenantId: string): { order?: Order; forbidden: boolean } {
  const order = orders.get(id);
  if (!order) {
    return { forbidden: false };
  }
  const flags = getChaosFlags();
  if (!flags.idor_bypass && order.tenant_id !== tenantId) {
    return { forbidden: true };
  }
  return { order, forbidden: false };
}

export function normalizeScheduledAt(input?: string): { ok: true; iso: string } | { ok: false; error: string } {
  if (input === undefined) {
    return { ok: true, iso: new Date().toISOString() };
  }
  const trimmed = input.trim();
  if (trimmed.length === 0) {
    return { ok: false, error: 'scheduled_at must be a non-empty ISO-8601 timestamp' };
  }
  // Reject naive DST gap in America/Toronto (2026-03-08 02:00..02:59 has no offset & doesn't exist)
  if (/^2026-03-08T02:\d{2}(:\d{2})?$/.test(trimmed)) {
    return { ok: false, error: 'Invalid America/Toronto DST spring-forward local time (nonexistent hour 02:xx)' };
  }
  // If naive local datetime without offset (e.g. 2026-11-01T01:30:00), treat as EST (-05:00) for deterministic normalization
  const candidate = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2})?$/.test(trimmed)
    ? `${trimmed}-05:00`
    : trimmed;

  const parsed = new Date(candidate);
  if (Number.isNaN(parsed.getTime())) {
    return { ok: false, error: 'Invalid scheduled_at ISO-8601 timestamp' };
  }
  return { ok: true, iso: parsed.toISOString() };
}

export function createOrder(
  tenantId: string,
  input: {
    title: string;
    amount_cents: number;
    currency?: 'CAD' | 'USD' | 'EUR';
    notes?: string;
    scheduled_at?: string;
  },
): Order {
  orderSeq += 1;
  const now = new Date().toISOString();
  const norm = normalizeScheduledAt(input.scheduled_at);
  const order: Order = {
    id: `ord-${tenantId}-${orderSeq}`,
    tenant_id: tenantId,
    title: input.title,
    amount_cents: input.amount_cents,
    currency: input.currency ?? 'CAD',
    status: 'PENDING',
    notes: input.notes ?? '',
    scheduled_at: norm.ok ? norm.iso : now,
    version: 1,
    created_at: now,
    updated_at: now,
  };
  if (orders.size >= MAX_STORED_ORDERS) {
    for (const [k, evicted] of orders.entries()) {
      if (!SEEDED_ORDER_IDS.has(k)) {
        orders.delete(k);
        removeTenantOrderIndex(evicted);
        break;
      }
    }
  }
  setOrder(order);
  return order;
}

export async function updateOrder(
  id: string,
  tenantId: string,
  patch: {
    title?: string;
    amount_cents?: number;
    status?: OrderStatus;
    notes?: string;
    version?: number;
  },
): Promise<{ status: 'ok'; order: Order } | { status: 'not_found' } | { status: 'forbidden' } | { status: 'conflict' }> {
  const existing = orders.get(id);
  if (!existing) return { status: 'not_found' };

  const flags = getChaosFlags();
  if (!flags.idor_bypass && existing.tenant_id !== tenantId) {
    return { status: 'forbidden' };
  }

  if (flags.race_condition) {
    // Capture stale snapshot before async yield to reproduce lost updates
    const snapshot = { ...existing };
    await new Promise((r) => setTimeout(r, 60));
    const updated: Order = {
      ...snapshot,
      title: patch.title ?? snapshot.title,
      amount_cents: patch.amount_cents ?? snapshot.amount_cents,
      status: patch.status ?? snapshot.status,
      notes: patch.notes ?? snapshot.notes,
      version: snapshot.version + 1,
      updated_at: new Date().toISOString(),
    };
    setOrder(updated);
    return { status: 'ok', order: updated };
  }

  if (typeof patch.version === 'number' && patch.version !== existing.version) {
    return { status: 'conflict' };
  }

  const updated: Order = {
    ...existing,
    title: patch.title ?? existing.title,
    amount_cents: patch.amount_cents ?? existing.amount_cents,
    status: patch.status ?? existing.status,
    notes: patch.notes ?? existing.notes,
    version: existing.version + 1,
    updated_at: new Date().toISOString(),
  };
  setOrder(updated);
  return { status: 'ok', order: updated };
}

export function deleteOrder(id: string, tenantId: string): 'ok' | 'not_found' | 'forbidden' {
  const existing = orders.get(id);
  if (!existing) return 'not_found';
  const flags = getChaosFlags();
  if (!flags.idor_bypass && existing.tenant_id !== tenantId) {
    return 'forbidden';
  }
  orders.delete(id);
  removeTenantOrderIndex(existing);
  return 'ok';
}

export function listTransfersForTenant(tenantId: string): Transfer[] {
  const out: Transfer[] = [];
  for (const t of transfers.values()) {
    if (t.tenant_id === tenantId) {
      out.push(t);
    }
  }
  out.sort((a, b) => (b.id < a.id ? -1 : b.id > a.id ? 1 : 0));
  return out;
}

export async function createTransfer(
  userId: string,
  input: {
    recipient: string;
    amount_cents: number;
    currency?: 'CAD' | 'USD' | 'EUR';
    memo?: string;
    idempotencyKey?: string;
  },
): Promise<CreateTransferResult> {
  const user = users.get(userId);
  if (!user) return { status: 'not_found' };

  const flags = getChaosFlags();
  const idemKey = input.idempotencyKey?.trim() || '';
  const currency = input.currency ?? 'CAD';
  const payloadKey = `${input.recipient}|${input.amount_cents}|${currency}`;
  const cacheKey = idemKey ? `${user.tenantId}:${user.id}:${idemKey}` : '';

  if (cacheKey && !flags.idempotency_broken) {
    const cached = idempotencyCache.get(cacheKey);
    if (cached) {
      if (cached.payloadKey !== payloadKey) {
        return { status: 'idempotency_conflict' };
      }
      idempotencyCache.delete(cacheKey);
      idempotencyCache.set(cacheKey, cached);
      return { status: 'ok', transfer: cached.transfer, replayed: true };
    }
    const inFlight = inFlightIdempotency.get(cacheKey);
    if (inFlight) {
      if (inFlight.payloadKey !== payloadKey) {
        return { status: 'idempotency_conflict' };
      }
      const res = await inFlight.promise;
      if (res.status === 'ok') {
        return { status: 'ok', transfer: res.transfer, replayed: true };
      }
      return res;
    }
  }

  const executeTransfer = async (): Promise<CreateTransferResult> => {
    if (flags.race_condition) {
      // Deliberately read balance before async delay to expose double-spend race condition
      const observedBalance = user.balanceCents;
      if (observedBalance < input.amount_cents) {
        return { status: 'insufficient_funds' };
      }
      await new Promise((r) => setTimeout(r, 60));
      user.balanceCents = observedBalance - input.amount_cents;
    } else {
      if (user.balanceCents < input.amount_cents) {
        return { status: 'insufficient_funds' };
      }
      user.balanceCents -= input.amount_cents;
    }

    transferSeq += 1;
    const transfer: Transfer = {
      id: `tx-${user.tenantId}-${transferSeq}`,
      tenant_id: user.tenantId,
      from_user_id: user.id,
      recipient: input.recipient,
      amount_cents: input.amount_cents,
      currency,
      memo: input.memo ?? '',
      idempotency_key: idemKey || null,
      status: 'COMPLETED',
      balance_after_cents: user.balanceCents,
      created_at: new Date().toISOString(),
    };

    if (transfers.size >= MAX_STORED_TRANSFERS) {
      const oldestKey = transfers.keys().next().value;
      if (oldestKey !== undefined) {
        transfers.delete(oldestKey);
      }
    }
    transfers.set(transfer.id, transfer);

    if (cacheKey && !flags.idempotency_broken) {
      if (idempotencyCache.size >= MAX_IDEMPOTENCY_ENTRIES) {
        const oldestKey = idempotencyCache.keys().next().value;
        if (oldestKey !== undefined) {
          idempotencyCache.delete(oldestKey);
        }
      }
      idempotencyCache.set(cacheKey, { transfer, payloadKey });
    }
    return { status: 'ok', transfer, replayed: false };
  };

  if (cacheKey && !flags.idempotency_broken) {
    const promise = executeTransfer();
    inFlightIdempotency.set(cacheKey, { payloadKey, promise });
    try {
      return await promise;
    } finally {
      if (inFlightIdempotency.get(cacheKey)?.promise === promise) {
        inFlightIdempotency.delete(cacheKey);
      }
    }
  }

  return executeTransfer();
}

export function formatOrderForApi(order: Order): Record<string, unknown> {
  const flags = getChaosFlags();
  if (flags.schema_drift) {
    return {
      id: order.id,
      tenant_id: order.tenant_id,
      title: order.title,
      // Schema drift: string instead of integer, omitted currency, invalid enum status
      amount_cents: String(order.amount_cents),
      status: 'LEGACY_UNKNOWN',
      notes: order.notes,
      scheduled_at: order.scheduled_at,
      version: order.version,
      created_at: order.created_at,
      updated_at: order.updated_at,
    };
  }
  return { ...order };
}
