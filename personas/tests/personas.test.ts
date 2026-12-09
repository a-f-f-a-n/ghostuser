import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { preparePersonaArtifacts } from '../src/artifacts';
import { computeFaultDecision, createSeededRng } from '../src/cdp-chaos';
import { loadTargetProfile } from '../src/profile';
import { buildCurlRepro, buildPlaywrightRepro } from '../src/repro';
import { parseOrCreateTraceContext } from '../src/tracing';

describe('GhostUser Personas Engine Unit Tests', () => {
  it('generates and propagates valid W3C traceparent headers', () => {
    const root = parseOrCreateTraceContext();
    expect(root.traceparent).toMatch(/^00-[0-9a-f]{32}-[0-9a-f]{16}-01$/);

    const child = parseOrCreateTraceContext(root.traceparent);
    expect(child.traceId).toBe(root.traceId);
    expect(child.spanId).not.toBe(root.spanId);
    expect(child.traceparent).toMatch(/^00-[0-9a-f]{32}-[0-9a-f]{16}-01$/);
  });

  it('computes deterministic seeded packet loss and jitter bounds', () => {
    const rng = createSeededRng(20261208);
    let drops = 0;
    const total = 200;
    for (let i = 0; i < total; i++) {
      const decision = computeFaultDecision(rng, { lossProbability: 0.15, maxJitterMs: 2000 });
      expect(decision.delayMs).toBeGreaterThanOrEqual(0);
      expect(decision.delayMs).toBeLessThan(2000);
      if (decision.drop) drops += 1;
    }
    expect(drops).toBeGreaterThan(10);
    expect(drops).toBeLessThan(55);
  });

  it('builds minimal curl and Playwright repro snippets', () => {
    const curl = buildCurlRepro({
      method: 'POST',
      url: 'http://localhost:3000/api/transfers',
      headers: { 'Idempotency-Key': 'abc' },
      body: { recipient: 'Acme', amount_cents: 1000 },
    });
    expect(curl).toContain("curl -i -X POST 'http://localhost:3000/api/transfers'");
    expect(curl).toContain("Idempotency-Key: abc");

    const pw = buildPlaywrightRepro({
      targetUrl: 'http://localhost:3000',
      path: '/transfers',
      selector: '#transfer-submit',
      actionNote: 'Double-click submit',
    });
    expect(pw).toContain("page.goto('http://localhost:3000/transfers')");
    expect(pw).toContain("page.locator('#transfer-submit').waitFor()");
  });

  it('prepares sanitized artifact paths under runId folder', async () => {
    const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'ghostuser-art-'));
    try {
      const paths = await preparePersonaArtifacts(tmp, 'run/2026:1', 'subway-tunnel');
      expect(paths.traceZipRel).toBe('run_2026_1/subway-tunnel_trace.zip');
      expect(paths.harRel).toBe('run_2026_1/subway-tunnel.har');
      expect(paths.screenshotRel).toBe('run_2026_1/subway-tunnel_failure.png');
      expect(paths.replayRel).toBe('run_2026_1/subway-tunnel_replay.json');
      const stat = await fs.stat(paths.runDir);
      expect(stat.isDirectory()).toBe(true);
    } finally {
      await fs.rm(tmp, { recursive: true, force: true });
    }
  });

  it('loads default and custom TargetProfile overrides', async () => {
    const def = loadTargetProfile();
    expect(def.routes.login).toBe('/login');
    expect(def.idor.crossTenantOrderId).toBe('ord-globex-1');

    const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'ghostuser-prof-'));
    const profPath = path.join(tmp, 'profile.json');
    try {
      await fs.writeFile(
        profPath,
        JSON.stringify({
          routes: { login: '/signin', apiOrders: '/v2/invoices' },
          auth: { email: 'qa@custom.test' },
          idor: { crossTenantOrderId: 'inv-other-99' },
        }),
        'utf8',
      );
      const custom = loadTargetProfile(profPath);
      expect(custom.routes.login).toBe('/signin');
      expect(custom.routes.apiOrders).toBe('/v2/invoices');
      expect(custom.routes.dashboard).toBe('/dashboard');
      expect(custom.auth.email).toBe('qa@custom.test');
      expect(custom.idor.crossTenantOrderId).toBe('inv-other-99');
    } finally {
      await fs.rm(tmp, { recursive: true, force: true });
    }
  });
});
