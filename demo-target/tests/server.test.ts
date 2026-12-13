import request from 'supertest';
import { beforeEach, describe, expect, it } from 'vitest';
import { createApp } from '../src/app';
import { clearSessionsAndRateLimits } from '../src/auth';
import { resetChaosFlags, setChaosFlags } from '../src/chaos';
import { seedStore } from '../src/store';

describe('NorthStar Demo Target', () => {
  const app = createApp();

  beforeEach(() => {
    resetChaosFlags();
    seedStore();
    clearSessionsAndRateLimits();
  });

  async function loginAlice(): Promise<{ token: string; csrf: string; cookie: string }> {
    const res = await request(app)
      .post('/api/auth/login')
      .send({ email: 'alice@acme.test', password: 'Password123!' });
    expect(res.status).toBe(200);
    const setCookie = res.headers['set-cookie']?.[0] ?? '';
    return { token: res.body.token, csrf: res.body.csrf_token, cookie: setCookie };
  }

  it('exposes valid OpenAPI 3.0.3 spec with stateful links and health endpoint', async () => {
    const health = await request(app).get('/api/health');
    expect(health.status).toBe(200);
    expect(health.body.status).toBe('ok');
    expect(health.body.chaos_active).toEqual([]);

    const spec = await request(app).get('/openapi.json');
    expect(spec.status).toBe(200);
    expect(spec.body.openapi).toBe('3.0.3');
    expect(spec.body.paths['/api/orders'].post.responses['201'].links.GetCreatedOrder).toBeDefined();
  });

  it('enforces authentication and tenant isolation (IDOR) unless idor_bypass is active', async () => {
    const unauth = await request(app).get('/api/orders');
    expect(unauth.status).toBe(401);

    const { token } = await loginAlice();
    const crossTenant = await request(app)
      .get('/api/orders/ord-globex-1')
      .set('Authorization', `Bearer ${token}`);
    expect(crossTenant.status).toBe(403);

    setChaosFlags({ idor_bypass: true });
    const leaked = await request(app)
      .get('/api/orders/ord-globex-1')
      .set('Authorization', `Bearer ${token}`);
    expect(leaked.status).toBe(200);
    expect(leaked.body.tenant_id).toBe('globex');
  });

  it('handles CRUD lifecycle, DST dates, Unicode, and optimistic lock versioning', async () => {
    const { token } = await loginAlice();

    const badDst = await request(app)
      .post('/api/orders')
      .set('Authorization', `Bearer ${token}`)
      .send({ title: 'Spring Gap', amount_cents: 1200, scheduled_at: '2026-03-08T02:30:00' });
    expect(badDst.status).toBe(400);

    const created = await request(app)
      .post('/api/orders')
      .set('Authorization', `Bearer ${token}`)
      .send({
        title: 'مرحبا 🚀 こんにちは',
        amount_cents: 4500,
        currency: 'CAD',
        scheduled_at: '2026-11-01T01:30:00-04:00',
      });
    expect(created.status).toBe(201);
    expect(created.body.title).toBe('مرحبا 🚀 こんにちは');
    expect(created.body.version).toBe(1);

    const patch1 = await request(app)
      .patch(`/api/orders/${created.body.id}`)
      .set('Authorization', `Bearer ${token}`)
      .send({ status: 'APPROVED', version: 1 });
    expect(patch1.status).toBe(200);
    expect(patch1.body.version).toBe(2);

    const stalePatch = await request(app)
      .patch(`/api/orders/${created.body.id}`)
      .set('Authorization', `Bearer ${token}`)
      .send({ status: 'SETTLED', version: 1 });
    expect(stalePatch.status).toBe(409);

    const del = await request(app)
      .delete(`/api/orders/${created.body.id}`)
      .set('Authorization', `Bearer ${token}`);
    expect(del.status).toBe(204);
  });

  it('enforces Idempotency-Key and balance safety unless chaos flags enabled', async () => {
    const { token } = await loginAlice();

    const tx1 = await request(app)
      .post('/api/transfers')
      .set('Authorization', `Bearer ${token}`)
      .set('Idempotency-Key', 'idem-001')
      .send({ recipient: 'Vendor A', amount_cents: 1000 });
    expect(tx1.status).toBe(201);

    const tx2 = await request(app)
      .post('/api/transfers')
      .set('Authorization', `Bearer ${token}`)
      .set('Idempotency-Key', 'idem-001')
      .send({ recipient: 'Vendor A', amount_cents: 1000 });
    expect(tx2.status).toBe(200);
    expect(tx2.body.id).toBe(tx1.body.id);
    expect(tx2.body.balance_after_cents).toBe(249000);

    setChaosFlags({ idempotency_broken: true });
    const tx3 = await request(app)
      .post('/api/transfers')
      .set('Authorization', `Bearer ${token}`)
      .set('Idempotency-Key', 'idem-001')
      .send({ recipient: 'Vendor A', amount_cents: 1000 });
    expect(tx3.status).toBe(201);
    expect(tx3.body.id).not.toBe(tx1.body.id);
    expect(tx3.body.balance_after_cents).toBe(248000);
  });

  it('causes double-spend when race_condition flag is ON and protects balance when OFF', async () => {
    const { token } = await loginAlice();

    const cleanResults = await Promise.all([
      request(app)
        .post('/api/transfers')
        .set('Authorization', `Bearer ${token}`)
        .send({ recipient: 'R1', amount_cents: 2000 }),
      request(app)
        .post('/api/transfers')
        .set('Authorization', `Bearer ${token}`)
        .send({ recipient: 'R2', amount_cents: 2000 }),
    ]);
    expect(cleanResults.map((r) => r.status)).toEqual([201, 201]);
    const listClean = await request(app).get('/api/transfers').set('Authorization', `Bearer ${token}`);
    expect(listClean.body.balance_cents).toBe(246000);

    setChaosFlags({ race_condition: true });
    await Promise.all([
      request(app)
        .post('/api/transfers')
        .set('Authorization', `Bearer ${token}`)
        .send({ recipient: 'Race1', amount_cents: 2000 }),
      request(app)
        .post('/api/transfers')
        .set('Authorization', `Bearer ${token}`)
        .send({ recipient: 'Race2', amount_cents: 2000 }),
    ]);
    const listRace = await request(app).get('/api/transfers').set('Authorization', `Bearer ${token}`);
    // Both observed 246000 and deducted 2000 -> lost update leaves 244000 instead of 242000
    expect(listRace.body.balance_cents).toBe(244000);
  });

  it('triggers schema_drift, rate limit 429, and XSS escaping checks', async () => {
    const { token, cookie } = await loginAlice();

    setChaosFlags({ schema_drift: true });
    const drifted = await request(app).get('/api/orders').set('Authorization', `Bearer ${token}`);
    expect(drifted.status).toBe(200);
    expect(typeof drifted.body.items[0].amount_cents).toBe('string');
    expect(drifted.body.items[0].currency).toBeUndefined();
    expect(drifted.body.items[0].status).toBe('LEGACY_UNKNOWN');

    resetChaosFlags();

    // Rate limit 429 on scoped client
    let got429 = false;
    for (let i = 0; i < 15; i++) {
      const r = await request(app)
        .get('/api/orders')
        .set('Authorization', `Bearer ${token}`)
        .set('X-RateLimit-Client', 'unit-test-probe');
      if (r.status === 429) {
        got429 = true;
        break;
      }
    }
    expect(got429).toBe(true);

    // Web XSS escaping when clean vs unescaped when flag ON
    const cleanWeb = await request(app)
      .get('/orders?q=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E')
      .set('Cookie', cookie);
    expect(cleanWeb.status).toBe(200);
    expect(cleanWeb.text).toContain('&lt;img src=x onerror=alert(1)&gt;');

    setChaosFlags({ xss_and_csrf_bypass: true });
    const unsafeWeb = await request(app)
      .get('/orders?q=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E')
      .set('Cookie', cookie);
    expect(unsafeWeb.text).toContain('<img src=x onerror=alert(1)>');
  });

  it('rejects oversized integer offset and patch version beyond safe bounds with 400', async () => {
    const { token } = await loginAlice();

    const giantFloatOffset = await request(app)
      .get('/api/orders?offset=1815728323392292072479009953284096')
      .set('Authorization', `Bearer ${token}`);
    expect(giantFloatOffset.status).toBe(400);

    const overMaxOffset = await request(app)
      .get('/api/orders?offset=1000001')
      .set('Authorization', `Bearer ${token}`);
    expect(overMaxOffset.status).toBe(400);

    const badVersion = await request(app)
      .patch('/api/orders/ord-acme-1')
      .set('Authorization', `Bearer ${token}`)
      .send({ version: 1e33 });
    expect(badVersion.status).toBe(400);
  });

  it('revokes session on POST /logout and collapses unknown 404 paths in /metrics', async () => {
    const { token, csrf, cookie } = await loginAlice();

    const logoutRes = await request(app)
      .post('/logout')
      .set('Cookie', cookie)
      .type('form')
      .send({ _csrf: csrf });
    expect(logoutRes.status).toBe(302);

    const afterLogout = await request(app)
      .get('/api/orders')
      .set('Cookie', cookie)
      .set('Authorization', `Bearer ${token}`);
    expect(afterLogout.status).toBe(401);

    await request(app).get('/does-not-exist-random-probe-12345');
    const metricsRes = await request(app).get('/metrics');
    expect(metricsRes.status).toBe(200);
    expect(metricsRes.text).toContain('route="unmatched"');
    expect(metricsRes.text).not.toContain('does-not-exist-random-probe-12345');
  });

  it('enforces ring-buffer 12 req/10s rate limit per X-RateLimit-Client', async () => {
    const { token } = await loginAlice();
    for (let i = 0; i < 12; i++) {
      const res = await request(app)
        .get('/api/orders')
        .set('Authorization', `Bearer ${token}`)
        .set('X-RateLimit-Client', 'ring-test-a');
      expect(res.status).toBe(200);
    }
    const limited = await request(app)
      .get('/api/orders')
      .set('Authorization', `Bearer ${token}`)
      .set('X-RateLimit-Client', 'ring-test-a');
    expect(limited.status).toBe(429);
    expect(limited.headers['retry-after']).toBe('10');

    const isolated = await request(app)
      .get('/api/orders')
      .set('Authorization', `Bearer ${token}`)
      .set('X-RateLimit-Client', 'ring-test-b');
    expect(isolated.status).toBe(200);
  });

  it('rejects qs object query attacks cleanly, enforces cookie CSRF on API, and validates traceparent', async () => {
    const { token, csrf, cookie } = await loginAlice();

    const qsAttack = await request(app)
      .get('/api/orders?limit[valueOf]=1&limit[toString]=1&offset[valueOf]=1')
      .set('Authorization', `Bearer ${token}`)
      .set('traceparent', '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01');
    expect(qsAttack.status).toBe(400);
    expect(qsAttack.headers['x-trace-id']).toBe('4bf92f3577b34da6a3ce929d0e0e4736');

    const cookieNoCsrf = await request(app)
      .post('/api/orders')
      .set('Cookie', cookie)
      .send({ title: 'Cookie No CSRF', amount_cents: 100 });
    expect(cookieNoCsrf.status).toBe(403);

    const cookieWithCsrf = await request(app)
      .post('/api/orders')
      .set('Cookie', cookie)
      .set('X-CSRF-Token', csrf)
      .send({ title: 'Cookie Valid CSRF', amount_cents: 100 });
    expect(cookieWithCsrf.status).toBe(201);

    const bearerNoCsrf = await request(app)
      .post('/api/orders')
      .set('Authorization', `Bearer ${token}`)
      .send({ title: 'Bearer Client', amount_cents: 100 });
    expect(bearerNoCsrf.status).toBe(201);
  });

  it('isolates race_condition from Idempotency-Key deduplication, enforces 409 payload mismatch, and validates OpenAPI 3.0.3', async () => {
    const { token } = await loginAlice();

    // OpenAPI 3.0.3 nullable check
    const spec = await request(app).get('/openapi.json');
    expect(spec.body.components.schemas.Transfer.properties.idempotency_key).toEqual({
      type: 'string',
      nullable: true,
    });

    // Empty scheduled_at and >128 char Idempotency-Key return 400
    const badSched = await request(app)
      .post('/api/orders')
      .set('Authorization', `Bearer ${token}`)
      .send({ title: 'Blank Sched', amount_cents: 100, scheduled_at: '' });
    expect(badSched.status).toBe(400);

    const longIdem = await request(app)
      .post('/api/transfers')
      .set('Authorization', `Bearer ${token}`)
      .set('Idempotency-Key', 'k'.repeat(129))
      .send({ recipient: 'Vendor A', amount_cents: 500 });
    expect(longIdem.status).toBe(400);

    // race_condition ON with idempotency_broken OFF still deduplicates parallel Idempotency-Key requests
    setChaosFlags({ race_condition: true, idempotency_broken: false });
    const [p1, p2] = await Promise.all([
      request(app)
        .post('/api/transfers')
        .set('Authorization', `Bearer ${token}`)
        .set('Idempotency-Key', 'race-safe-idem-1')
        .send({ recipient: 'Vendor A', amount_cents: 1000 }),
      request(app)
        .post('/api/transfers')
        .set('Authorization', `Bearer ${token}`)
        .set('Idempotency-Key', 'race-safe-idem-1')
        .send({ recipient: 'Vendor A', amount_cents: 1000 }),
    ]);
    expect([p1.status, p2.status].sort()).toEqual([200, 201]);
    expect(p1.body.id).toBe(p2.body.id);
    const listAfter = await request(app).get('/api/transfers').set('Authorization', `Bearer ${token}`);
    expect(listAfter.body.balance_cents).toBe(249000);

    // Different payload with same Idempotency-Key returns 409
    const mismatch = await request(app)
      .post('/api/transfers')
      .set('Authorization', `Bearer ${token}`)
      .set('Idempotency-Key', 'race-safe-idem-1')
      .send({ recipient: 'Vendor B', amount_cents: 2000 });
    expect(mismatch.status).toBe(409);
  });
});
