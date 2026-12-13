import crypto from 'node:crypto';
import { type NextFunction, type RequestHandler, type Response, Router } from 'express';
import {
  authenticateCredentials,
  type AuthedRequest,
  extractSession,
  requireWebAuth,
  requireWebCsrf,
  revokeSession,
  SESSION_COOKIE_NAME,
} from '../auth';
import { getChaosFlags, maybeSlowQuery } from '../chaos';
import {
  createOrder,
  createTransfer,
  getOrderById,
  listOrdersForTenant,
  listTransfersForTenant,
  normalizeScheduledAt,
  type UserAccount,
} from '../store';

function asyncHandler(
  fn: (req: AuthedRequest, res: Response, next: NextFunction) => Promise<void> | void,
): RequestHandler {
  return (req, res, next) => {
    Promise.resolve(fn(req as AuthedRequest, res, next)).catch(next);
  };
}

function parseFormAmountCents(raw: unknown): number {
  if (typeof raw === 'number') return raw;
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (!trimmed || !/^-?\d+$/.test(trimmed)) return NaN;
    return Number(trimmed);
  }
  return NaN;
}

export function escapeHtml(input: string): string {
  return input
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function formatMoney(cents: number): string {
  return `$${(cents / 100).toFixed(2)}`;
}

function renderLayout(opts: {
  title: string;
  body: string;
  user?: UserAccount;
  csrfToken?: string;
}): string {
  const flags = getChaosFlags();
  const chaosScript = flags.layout_shift_and_broken_assets
    ? `<script>
        console.error('NorthStar telemetry chunk failed to load');
        Promise.reject(new Error('Uncaught NorthStar analytics rejection'));
        setTimeout(function () {
          var host = document.getElementById('ns-main-content');
          if (host) {
            var banner = document.createElement('div');
            banner.id = 'chaos-cls-banner';
            banner.style.height = '180px';
            banner.style.marginBottom = '16px';
            banner.style.padding = '16px';
            banner.style.background = '#FEF3C7';
            banner.style.border = '1px solid #F59E0B';
            banner.innerHTML = '<strong>Scheduled Maintenance Window</strong><p>Delayed async banner causing cumulative layout shift.</p>';
            host.insertBefore(banner, host.firstChild);
          }
        }, 220);
      </script>`
    : '';

  const a11yChaosSnippet = flags.a11y_breaks
    ? `<section aria-label="Chaos Widget" style="margin-top:16px;padding:12px;border:1px solid #E2E8F0;background:#F8FAFC;">
        <input id="chaos-trap-input" type="text" style="color:#CBD5E1;background:#F8FAFC;border:1px solid #E2E8F0;padding:6px;" />
        <button id="chaos-unlabeled-btn" type="button" style="width:32px;height:32px;background:#E2E8F0;border:none;"></button>
        <span style="color:#CBD5E1;background:#F8FAFC;font-size:13px;">Low contrast settlement warning</span>
      </section>
      <script>
        (function () {
          var trap = document.getElementById('chaos-trap-input');
          if (!trap) return;
          trap.addEventListener('keydown', function (ev) {
            if (ev.key === 'Tab') {
              ev.preventDefault();
              trap.focus();
            }
          });
        })();
      </script>`
    : '';

  const overflowChaosSnippet = flags.layout_shift_and_broken_assets
    ? `<div style="margin-top:12px;display:flex;gap:12px;align-items:center;">
         <img src="/assets/missing-promo.png" alt="Broken promotional asset" />
         <div id="chaos-overflow-box" style="width:560px;min-width:560px;padding:10px;background:#FEE2E2;color:#991B1B;">
           Wide fixed-width overflow container (560px) breaking 360px mobile layout
         </div>
       </div>`
    : '';

  const navLinks = opts.user
    ? `<a href="/dashboard">Dashboard</a>
       <a href="/orders">Orders</a>
       <a href="/transfers">Transfers</a>
       <a href="/profile">Profile</a>
       <form method="post" action="/logout" style="display:inline;">
         <input type="hidden" name="_csrf" value="${escapeHtml(opts.csrfToken ?? '')}" />
         <button type="submit" class="btn-secondary">Sign Out</button>
       </form>`
    : `<a href="/login">Sign In</a>`;

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${escapeHtml(opts.title)} — NorthStar Ledger</title>
  <style>
    :root {
      color-scheme: light;
      --bg: #F8FAFC;
      --surface: #FFFFFF;
      --ink: #0F172A;
      --muted: #475569;
      --border: #E2E8F0;
      --accent: #0F766E;
      --accent-ink: #FFFFFF;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--ink);
      line-height: 1.5;
    }
    a:focus-visible, button:focus-visible, input:focus-visible, select:focus-visible, textarea:focus-visible {
      outline: 2px solid #0F766E;
      outline-offset: 2px;
    }
    header {
      background: var(--surface);
      border-bottom: 1px solid var(--border);
    }
    .container {
      width: 100%;
      max-width: 1040px;
      margin: 0 auto;
      padding: 0 16px;
    }
    .nav-bar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding: 12px 0;
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 10px;
      font-weight: 700;
      color: var(--ink);
      text-decoration: none;
    }
    nav {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 12px;
    }
    nav a {
      color: var(--ink);
      text-decoration: none;
      font-weight: 500;
      padding: 4px 6px;
      border-radius: 6px;
    }
    nav a:hover { background: #F1F5F9; }
    main { padding: 24px 0 48px; }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 20px;
      margin-bottom: 16px;
    }
    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
      gap: 16px;
    }
    label {
      display: block;
      font-weight: 600;
      margin-bottom: 4px;
      font-size: 14px;
    }
    input, select, textarea {
      width: 100%;
      max-width: 100%;
      padding: 9px 11px;
      border: 1px solid #CBD5E1;
      border-radius: 8px;
      font-size: 15px;
      background: #FFFFFF;
      color: var(--ink);
      margin-bottom: 12px;
    }
    .btn-primary {
      background: var(--accent);
      color: var(--accent-ink);
      border: 1px solid var(--accent);
      padding: 9px 16px;
      border-radius: 8px;
      font-weight: 600;
      cursor: pointer;
      font-size: 14px;
    }
    .btn-secondary {
      background: #FFFFFF;
      color: var(--ink);
      border: 1px solid #CBD5E1;
      padding: 7px 12px;
      border-radius: 8px;
      font-weight: 500;
      cursor: pointer;
      font-size: 14px;
    }
    .table-wrap { width: 100%; overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; font-size: 14px; }
    th, td {
      text-align: left;
      padding: 10px 8px;
      border-bottom: 1px solid var(--border);
      word-break: break-word;
    }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
    .alert {
      padding: 12px 14px;
      border-radius: 8px;
      margin-bottom: 16px;
      border: 1px solid #CBD5E1;
      background: #F1F5F9;
    }
    .alert-error { background: #FEF2F2; border-color: #FECACA; color: #991B1B; }
    .alert-ok { background: #ECFDF5; border-color: #A7F3D0; color: #065F46; }
    footer {
      border-top: 1px solid var(--border);
      background: var(--surface);
      padding: 16px 0;
      color: var(--muted);
      font-size: 13px;
    }
  </style>
</head>
<body>
  <header>
    <div class="container nav-bar">
      <a href="/" class="brand">
        <img src="/assets/logo.svg" alt="NorthStar Ledger Logo" width="36" height="36" />
        <span>NorthStar Ledger</span>
      </a>
      <nav aria-label="Primary Navigation">
        ${navLinks}
      </nav>
    </div>
  </header>
  <main id="ns-main-content" class="container">
    ${overflowChaosSnippet}
    ${opts.body}
    ${a11yChaosSnippet}
  </main>
  <footer>
    <div class="container">
      NorthStar Ledger • Multi-Tenant Settlement Demo Target for GhostUser
    </div>
  </footer>
  ${chaosScript}
</body>
</html>`;
}

export function buildWebRouter(): Router {
  const router = Router();

  router.get('/', (req, res) => {
    const { user, session } = extractSession(req);
    const body = `
      <div class="card">
        <h1>NorthStar Multi-Tenant Settlement Ledger</h1>
        <p>Manage treasury settlement orders, idempotent inter-account transfers, and tenant-isolated audit trails.</p>
        <div style="margin: 16px 0;">
          <img src="/assets/ledger-card.svg" alt="NorthStar Settlement Card" width="320" height="120" style="max-width:100%;height:auto;" />
        </div>
        ${
          user
            ? `<a href="/dashboard" class="btn-primary" style="display:inline-block;text-decoration:none;">Open Dashboard</a>`
            : `<a href="/login" class="btn-primary" style="display:inline-block;text-decoration:none;">Sign In to Ledger</a>`
        }
      </div>`;
    res.send(renderLayout({ title: 'Home', body, user, csrfToken: session?.csrfToken }));
  });

  router.get('/login', (req, res) => {
    const { user, session } = extractSession(req);
    if (user && session) {
      res.redirect('/dashboard');
      return;
    }
    const errMsg = typeof req.query.error === 'string' ? req.query.error : '';
    const body = `
      <div class="card" style="max-width: 440px; margin: 0 auto;">
        <h1>Sign In</h1>
        ${errMsg ? `<div class="alert alert-error" role="alert">${escapeHtml(errMsg)}</div>` : ''}
        <form method="post" action="/login" id="login-form">
          <label for="email">Work Email</label>
          <input id="email" name="email" type="email" autocomplete="username" required value="alice@acme.test" />
          <label for="password">Password</label>
          <input id="password" name="password" type="password" autocomplete="current-password" required value="Password123!" />
          <button type="submit" class="btn-primary" id="login-submit">Sign In</button>
        </form>
      </div>`;
    res.send(renderLayout({ title: 'Sign In', body }));
  });

  router.post('/login', (req, res) => {
    const email = typeof req.body?.email === 'string' ? req.body.email.trim() : '';
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    const auth = authenticateCredentials(email, password);
    if (!auth) {
      res.redirect(303, '/login?error=Invalid+credentials');
      return;
    }
    res.cookie(SESSION_COOKIE_NAME, auth.session.token, {
      httpOnly: true,
      sameSite: 'lax',
      path: '/',
    });
    res.redirect('/dashboard');
  });

  router.post('/logout', requireWebAuth, requireWebCsrf, (req: AuthedRequest, res) => {
    if (req.session) {
      revokeSession(req.session.token);
    }
    res.clearCookie(SESSION_COOKIE_NAME);
    res.redirect('/login');
  });

  router.get('/dashboard', requireWebAuth, asyncHandler(async (req: AuthedRequest, res) => {
    await maybeSlowQuery();
    const user = req.authUser!;
    const orders = listOrdersForTenant(user.tenantId, { limit: 10, offset: 0 });
    const transfers = listTransfersForTenant(user.tenantId);

    const body = `
      <h1>Treasury Dashboard</h1>
      <div class="grid">
        <div class="card">
          <h2>Available Balance</h2>
          <p id="dashboard-balance" class="mono" style="font-size: 24px; font-weight: 700;">${formatMoney(user.balanceCents)}</p>
          <p>Tenant: <span class="mono">${escapeHtml(user.tenantId)}</span></p>
        </div>
        <div class="card">
          <h2>Active Orders</h2>
          <p class="mono" style="font-size: 24px; font-weight: 700;">${orders.total}</p>
          <a href="/orders">Manage Orders</a>
        </div>
        <div class="card">
          <h2>Recorded Transfers</h2>
          <p class="mono" style="font-size: 24px; font-weight: 700;">${transfers.length}</p>
          <a href="/transfers">Send Transfer</a>
        </div>
      </div>`;
    res.send(renderLayout({ title: 'Dashboard', body, user, csrfToken: req.session?.csrfToken }));
  }));

  router.get('/orders', requireWebAuth, asyncHandler(async (req: AuthedRequest, res) => {
    await maybeSlowQuery();
    const flags = getChaosFlags();
    const user = req.authUser!;
    const rawQ = typeof req.query.q === 'string' ? req.query.q : '';
    const orders = listOrdersForTenant(user.tenantId, { q: rawQ || undefined, limit: 50, offset: 0 });

    // Reflect raw query unsafely ONLY when xss_and_csrf_bypass is toggled ON
    const renderedSearchTerm = flags.xss_and_csrf_bypass ? rawQ : escapeHtml(rawQ);
    const errBanner = typeof req.query.error === 'string' ? `<div class="alert alert-error" role="alert">${escapeHtml(req.query.error)}</div>` : '';

    const rows = orders.items
      .map(
        (o) => `<tr>
          <td class="mono"><a href="/orders/${escapeHtml(o.id)}">${escapeHtml(o.id)}</a></td>
          <td>${escapeHtml(o.title)}</td>
          <td class="mono">${formatMoney(o.amount_cents)} ${escapeHtml(o.currency)}</td>
          <td>${escapeHtml(o.status)}</td>
          <td class="mono">${escapeHtml(o.scheduled_at)}</td>
        </tr>`,
      )
      .join('');

    const body = `
      <h1>Settlement Orders</h1>
      ${errBanner}
      <div class="card">
        <form method="get" action="/orders">
          <label for="order-search">Filter Orders</label>
          <input id="order-search" name="q" type="text" value="${escapeHtml(rawQ)}" placeholder="Search title or notes" />
          <button type="submit" class="btn-secondary">Filter</button>
        </form>
        ${rawQ ? `<p id="search-echo">Results matching: ${renderedSearchTerm}</p>` : ''}
      </div>

      <div class="card">
        <h2>Create Settlement Order</h2>
        <form method="post" action="/orders" id="create-order-form">
          <input type="hidden" name="_csrf" value="${escapeHtml(req.session?.csrfToken ?? '')}" />
          <label for="order-title">Order Title</label>
          <input id="order-title" name="title" type="text" required maxlength="200" />
          <label for="order-amount">Amount (cents)</label>
          <input id="order-amount" name="amount_cents" type="number" min="1" max="100000000" required value="2500" />
          <label for="order-currency">Currency</label>
          <select id="order-currency" name="currency">
            <option value="CAD">CAD</option>
            <option value="USD">USD</option>
            <option value="EUR">EUR</option>
          </select>
          <label for="order-scheduled">Scheduled At (ISO-8601)</label>
          <input id="order-scheduled" name="scheduled_at" type="text" value="2026-12-20T12:00:00Z" />
          <label for="order-notes">Notes</label>
          <textarea id="order-notes" name="notes" rows="2" maxlength="2000"></textarea>
          <button type="submit" class="btn-primary" id="create-order-submit">Create Order</button>
        </form>
      </div>

      <div class="card">
        <h2>Ledger Orders (${orders.total})</h2>
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th>ID</th><th>Title</th><th>Amount</th><th>Status</th><th>Scheduled</th></tr>
            </thead>
            <tbody>${rows}</tbody>
          </table>
        </div>
      </div>`;

    res.send(renderLayout({ title: 'Orders', body, user, csrfToken: req.session?.csrfToken }));
  }));

  router.post('/orders', requireWebAuth, requireWebCsrf, (req: AuthedRequest, res) => {
    const title = typeof req.body?.title === 'string' ? req.body.title.trim() : '';
    const amountCents = parseFormAmountCents(req.body?.amount_cents);
    const notes = typeof req.body?.notes === 'string' ? req.body.notes : '';
    const currency = typeof req.body?.currency === 'string' ? req.body.currency : 'CAD';
    const rawScheduled = typeof req.body?.scheduled_at === 'string' ? req.body.scheduled_at.trim() : '';
    const scheduledAt = rawScheduled.length > 0 ? rawScheduled : undefined;

    if (
      !title ||
      title.length > 200 ||
      !Number.isSafeInteger(amountCents) ||
      amountCents < 1 ||
      amountCents > 100_000_000 ||
      notes.length > 2000
    ) {
      res.redirect(303, '/orders?error=Invalid+order+parameters');
      return;
    }
    const schedNorm = normalizeScheduledAt(scheduledAt);
    if (!schedNorm.ok) {
      res.redirect(303, '/orders?error=Invalid+scheduled_at+timestamp');
      return;
    }
    createOrder(req.authUser!.tenantId, {
      title,
      amount_cents: amountCents,
      currency: (['CAD', 'USD', 'EUR'].includes(currency) ? currency : 'CAD') as 'CAD' | 'USD' | 'EUR',
      notes,
      scheduled_at: scheduledAt,
    });
    res.redirect('/orders');
  });

  router.get('/orders/:id', requireWebAuth, (req: AuthedRequest, res) => {
    const orderId = String(req.params.id ?? '');
    const { order, forbidden } = getOrderById(orderId, req.authUser!.tenantId);
    if (forbidden) {
      res.status(403).send(
        renderLayout({
          title: 'Forbidden',
          user: req.authUser,
          csrfToken: req.session?.csrfToken,
          body: `<div class="card alert-error"><h1>403 Forbidden</h1><p>You do not have access to order ${escapeHtml(orderId)}.</p></div>`,
        }),
      );
      return;
    }
    if (!order) {
      res.status(404).send(
        renderLayout({
          title: 'Not Found',
          user: req.authUser,
          csrfToken: req.session?.csrfToken,
          body: `<div class="card"><h1>404 Order Not Found</h1></div>`,
        }),
      );
      return;
    }
    const body = `
      <div class="card">
        <h1>Order ${escapeHtml(order.id)}</h1>
        <p><strong>Title:</strong> ${escapeHtml(order.title)}</p>
        <p><strong>Tenant:</strong> <span class="mono">${escapeHtml(order.tenant_id)}</span></p>
        <p><strong>Amount:</strong> <span class="mono">${formatMoney(order.amount_cents)} ${escapeHtml(order.currency)}</span></p>
        <p><strong>Status:</strong> ${escapeHtml(order.status)}</p>
        <p><strong>Notes:</strong> ${escapeHtml(order.notes)}</p>
      </div>`;
    res.send(renderLayout({ title: `Order ${order.id}`, body, user: req.authUser, csrfToken: req.session?.csrfToken }));
  });

  router.get('/transfers', requireWebAuth, asyncHandler(async (req: AuthedRequest, res) => {
    await maybeSlowQuery();
    const user = req.authUser!;
    const transfers = listTransfersForTenant(user.tenantId);
    const idempotencyKey = `web-${crypto.randomUUID()}`;

    const rows = transfers
      .map(
        (tx) => `<tr>
          <td class="mono">${escapeHtml(tx.id)}</td>
          <td>${escapeHtml(tx.recipient)}</td>
          <td class="mono">${formatMoney(tx.amount_cents)}</td>
          <td class="mono">${escapeHtml(tx.idempotency_key ?? 'none')}</td>
          <td class="mono">${formatMoney(tx.balance_after_cents)}</td>
        </tr>`,
      )
      .join('');

    const body = `
      <h1>Ledger Transfers</h1>
      <div class="card">
        <p>Current Available Balance: <strong id="current-balance" data-balance-cents="${user.balanceCents}" class="mono">${formatMoney(user.balanceCents)}</strong></p>
        <div id="transfer-status" role="status" aria-live="polite"></div>
        <form id="transfer-form" data-idempotency-key="${idempotencyKey}" data-csrf-token="${escapeHtml(req.session?.csrfToken ?? '')}">
          <label for="tx-recipient">Recipient</label>
          <input id="tx-recipient" name="recipient" type="text" required value="Vendor Clearing Co" />
          <label for="tx-amount">Amount (cents)</label>
          <input id="tx-amount" name="amount_cents" type="number" min="1" max="10000000" required value="1000" />
          <label for="tx-memo">Memo</label>
          <input id="tx-memo" name="memo" type="text" value="Monthly clearing settlement" />
          <button type="submit" id="transfer-submit" class="btn-primary">Submit Transfer</button>
        </form>
      </div>

      <div class="card">
        <h2>Transfer History</h2>
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th>ID</th><th>Recipient</th><th>Amount</th><th>Idempotency Key</th><th>Balance After</th></tr>
            </thead>
            <tbody id="transfer-tbody">${rows}</tbody>
          </table>
        </div>
      </div>

      <script>
        (function () {
          var form = document.getElementById('transfer-form');
          var statusEl = document.getElementById('transfer-status');
          var balanceEl = document.getElementById('current-balance');
          var tbody = document.getElementById('transfer-tbody');
          if (!form) return;

          var submittedCurrentKey = false;
          function rotateIdemKeyIfSubmitted() {
            if (!submittedCurrentKey) return;
            var rand = (window.crypto && typeof window.crypto.randomUUID === 'function')
              ? window.crypto.randomUUID()
              : (String(Date.now()) + '-' + Math.random().toString(16).slice(2));
            form.dataset.idempotencyKey = 'web-' + rand;
            submittedCurrentKey = false;
          }
          ['tx-recipient', 'tx-amount', 'tx-memo'].forEach(function (id) {
            var el = document.getElementById(id);
            if (el) el.addEventListener('input', rotateIdemKeyIfSubmitted);
          });

          async function sendTransfer(payload, idemKey, attempt) {
            try {
              var res = await fetch('/api/transfers', {
                method: 'POST',
                headers: {
                  'Content-Type': 'application/json',
                  'Idempotency-Key': idemKey,
                  'X-CSRF-Token': form.dataset.csrfToken || ''
                },
                body: JSON.stringify(payload)
              });
              var data = await res.json().catch(function () { return {}; });
              if (!res.ok) {
                statusEl.className = 'alert alert-error';
                statusEl.textContent = 'Transfer failed (' + res.status + '): ' + (data.message || 'error');
                return;
              }
              submittedCurrentKey = true;
              statusEl.className = 'alert alert-ok';
              statusEl.textContent = (res.status === 200 ? 'Idempotent replay confirmed: ' : 'Transfer completed: ') + data.id;
              balanceEl.dataset.balanceCents = String(data.balance_after_cents);
              balanceEl.textContent = '$' + (data.balance_after_cents / 100).toFixed(2);
              if (res.status === 201) {
                var tr = document.createElement('tr');
                function addCell(text, mono) {
                  var td = document.createElement('td');
                  if (mono) td.className = 'mono';
                  td.textContent = text;
                  tr.appendChild(td);
                }
                addCell(String(data.id || ''), true);
                addCell(String(data.recipient || ''), false);
                addCell('$' + (data.amount_cents / 100).toFixed(2), true);
                addCell(String(data.idempotency_key || 'none'), true);
                addCell('$' + (data.balance_after_cents / 100).toFixed(2), true);
                tbody.insertBefore(tr, tbody.firstChild);
              }
            } catch (err) {
              if (attempt < 2) {
                setTimeout(function () { sendTransfer(payload, idemKey, attempt + 1); }, 350);
              } else {
                statusEl.className = 'alert alert-error';
                statusEl.textContent = 'Network error: ' + String(err);
              }
            }
          }

          form.addEventListener('submit', function (ev) {
            ev.preventDefault();
            var idemKey = form.dataset.idempotencyKey;
            var payload = {
              recipient: document.getElementById('tx-recipient').value,
              amount_cents: Number(document.getElementById('tx-amount').value),
              currency: 'CAD',
              memo: document.getElementById('tx-memo').value
            };
            sendTransfer(payload, idemKey, 0);
          });
        })();
      </script>`;

    res.send(renderLayout({ title: 'Transfers', body, user, csrfToken: req.session?.csrfToken }));
  }));

  router.post('/transfers', requireWebAuth, requireWebCsrf, asyncHandler(async (req: AuthedRequest, res) => {
    const recipient = typeof req.body?.recipient === 'string' ? req.body.recipient.trim() : '';
    const amountCents = parseFormAmountCents(req.body?.amount_cents);
    const memo = typeof req.body?.memo === 'string' ? req.body.memo : '';
    if (
      !recipient ||
      recipient.length > 120 ||
      !Number.isSafeInteger(amountCents) ||
      amountCents < 1 ||
      amountCents > 10_000_000 ||
      memo.length > 500
    ) {
      res.status(400).send('Invalid transfer input');
      return;
    }
    const result = await createTransfer(req.authUser!.id, {
      recipient,
      amount_cents: amountCents,
      memo,
      idempotencyKey: typeof req.body?._idempotency_key === 'string' ? req.body._idempotency_key : undefined,
    });
    if (result.status !== 'ok') {
      res.status(409).send('Transfer rejected');
      return;
    }
    res.redirect('/transfers');
  }));

  router.get('/profile', requireWebAuth, (req: AuthedRequest, res) => {
    const flags = getChaosFlags();
    const user = req.authUser!;
    const renderedName = flags.xss_and_csrf_bypass ? user.name : escapeHtml(user.name);
    const body = `
      <div class="card">
        <h1>Account Profile</h1>
        <p>Signed in as: <strong id="profile-display-name">${renderedName}</strong> (<span class="mono">${escapeHtml(user.email)}</span>)</p>
        <form method="post" action="/profile">
          <input type="hidden" name="_csrf" value="${escapeHtml(req.session?.csrfToken ?? '')}" />
          <label for="display_name">Display Name</label>
          <input id="display_name" name="display_name" type="text" maxlength="100" required value="${escapeHtml(user.name)}" />
          <button type="submit" class="btn-primary">Update Profile</button>
        </form>
      </div>`;
    res.send(renderLayout({ title: 'Profile', body, user, csrfToken: req.session?.csrfToken }));
  });

  router.post('/profile', requireWebAuth, requireWebCsrf, (req: AuthedRequest, res) => {
    const displayName = typeof req.body?.display_name === 'string' ? req.body.display_name.trim() : '';
    if (!displayName || displayName.length > 100) {
      res.status(400).send('Invalid display_name');
      return;
    }
    req.authUser!.name = displayName;
    res.redirect('/profile');
  });

  return router;
}
