import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { preparePersonaArtifacts, screenshotPathForIndex } from '../src/artifacts';
import { computeFaultDecision, createSeededRng } from '../src/cdp-chaos';
import { hasUnescapedXssHtml } from '../src/personas/boundary-safety';
import {
  buildExpectedDefects,
  canonicalSha256,
  isRedirectToRoute,
  isSyntheticNetworkConsoleError,
  shouldAttachTraceparent,
} from '../src/personas/shared';
import { statusTextIndicatesServer500 } from '../src/personas/subway-tunnel';
import { loadTargetProfile } from '../src/profile';
import { buildCurlRepro, buildPlaywrightRepro } from '../src/repro';
import { partitionPersonasForExecution } from '../src/runner';
import { parseOrCreateTraceContext, parseTraceparentExact } from '../src/tracing';
import { ALL_PERSONAS } from '../src/types';
import {
  isAllowedTargetOrigin,
  isAuthorizedWorkerRequest,
  validateAndNormalizeHttpRunRequest,
} from '../src/index';
import { collectWebVitals, WEB_VITALS_INIT_SCRIPT } from '../src/vitals';

describe('GhostUser Personas Engine Unit Tests', () => {
  it('generates and propagates valid W3C traceparent headers and rejects all-zero IDs', () => {
    const root = parseOrCreateTraceContext();
    expect(root.traceparent).toMatch(/^00-[0-9a-f]{32}-[0-9a-f]{16}-01$/);

    const child = parseOrCreateTraceContext(root.traceparent);
    expect(child.traceId).toBe(root.traceId);
    expect(child.spanId).not.toBe(root.spanId);
    expect(child.traceparent).toMatch(/^00-[0-9a-f]{32}-[0-9a-f]{16}-01$/);

    expect(parseTraceparentExact('00-00000000000000000000000000000000-1111111111111111-01')).toBeNull();
    expect(parseTraceparentExact('00-11111111111111111111111111111111-0000000000000000-01')).toBeNull();
    const zeroParentFallback = parseOrCreateTraceContext('00-11111111111111111111111111111111-0000000000000000-01');
    expect(zeroParentFallback.traceId).not.toBe('11111111111111111111111111111111');
  });

  it('computes deterministic seeded packet loss, jitter bounds, and handles seed 0', () => {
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

    const zeroA = createSeededRng(0);
    const zeroB = createSeededRng(0);
    for (let i = 0; i < 50; i++) {
      const a = zeroA();
      const b = zeroB();
      expect(a).toBe(b);
      expect(a).toBeGreaterThanOrEqual(0);
      expect(a).toBeLessThan(1);
    }
  });

  it('builds safely quoted curl repros, redacts sensitive headers, and supports form POSTs', () => {
    const curl = buildCurlRepro({
      method: 'POST',
      url: "http://localhost:3000/api/transfers?note=it's",
      headers: {
        Authorization: 'Bearer super-secret-jwt-value',
        Cookie: 'ns_session=raw-session-secret',
        'X-API-Key': 'raw-api-key',
        'X-CSRF-Token': 'raw-csrf-secret',
        'Idempotency-Key': 'abc',
      },
      body: { recipient: "O'Connor Clearing", amount_cents: 1000 },
    });
    expect(curl).toContain("'http://localhost:3000/api/transfers?note=it'\\''s'");
    expect(curl).toContain('Authorization: Bearer <TOKEN>');
    expect(curl).toContain('Cookie: <COOKIE>');
    expect(curl).toContain('X-API-Key: <REDACTED>');
    expect(curl).toContain('X-CSRF-Token: <REDACTED>');
    expect(curl).not.toContain('super-secret-jwt-value');
    expect(curl).not.toContain('raw-session-secret');
    expect(curl).not.toContain('raw-api-key');
    expect(curl).not.toContain('raw-csrf-secret');
    expect(curl).toContain('Idempotency-Key: abc');
    expect(curl).toContain("O'\\''Connor Clearing");

    const formCurl = buildCurlRepro({
      method: 'POST',
      url: 'http://localhost:3000/profile',
      headers: { Cookie: 'ns_session=<COOKIE>' },
      form: { _csrf: 'stale', display_name: 'Alice Tremblay' },
    });
    expect(formCurl).toContain("-H 'Content-Type: application/x-www-form-urlencoded'");
    expect(formCurl).toContain("_csrf=stale&display_name=Alice+Tremblay");

    const pw = buildPlaywrightRepro({
      targetUrl: 'http://localhost:3000',
      path: '/transfers',
      selector: '#transfer-submit',
      actionNote: 'Double-click submit',
    });
    expect(pw).toContain("page.goto('http://localhost:3000/transfers')");
    expect(pw).toContain("page.locator('#transfer-submit').waitFor()");
  });

  it('prepares sanitized artifact paths and indexed screenshot paths', async () => {
    const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'ghostuser-art-'));
    try {
      const paths = await preparePersonaArtifacts(tmp, 'run/2026:1', 'subway-tunnel');
      expect(paths.traceZipRel).toBe('run_2026_1/subway-tunnel_trace.zip');
      expect(paths.harRel).toBe('run_2026_1/subway-tunnel.har');
      expect(paths.screenshotRel).toBe('run_2026_1/subway-tunnel_failure.png');
      expect(paths.replayRel).toBe('run_2026_1/subway-tunnel_replay.json');

      expect(screenshotPathForIndex(paths, 0).rel).toBe('run_2026_1/subway-tunnel_failure.png');
      expect(screenshotPathForIndex(paths, 1).rel).toBe('run_2026_1/subway-tunnel_failure_2.png');
      expect(screenshotPathForIndex(paths, 2).rel).toBe('run_2026_1/subway-tunnel_failure_3.png');

      const stat = await fs.stat(paths.runDir);
      expect(stat.isDirectory()).toBe(true);
    } finally {
      await fs.rm(tmp, { recursive: true, force: true });
    }
  });

  it('loads valid TargetProfile overrides and rejects invalid structures', async () => {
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

      await fs.writeFile(profPath, JSON.stringify(['not-an-object']), 'utf8');
      expect(() => loadTargetProfile(profPath)).toThrow(/root must be a JSON object/);

      await fs.writeFile(profPath, JSON.stringify({ routes: null }), 'utf8');
      expect(() => loadTargetProfile(profPath)).toThrow(/TargetProfile\.routes/);

      await fs.writeFile(profPath, JSON.stringify({ testData: { transferAmountCents: 0 } }), 'utf8');
      expect(() => loadTargetProfile(profPath)).toThrow(/transferAmountCents/);
    } finally {
      await fs.rm(tmp, { recursive: true, force: true });
    }
  });

  it('computes order-independent SHA-256 hashes and extracts expected defects for replay v2.0', () => {
    const hashA = canonicalSha256({
      chaos_flags: { race_condition: false, idempotency_broken: true },
      initial_balance_cents: 250000,
    });
    const hashB = canonicalSha256({
      initial_balance_cents: 250000,
      chaos_flags: { idempotency_broken: true, race_condition: false },
    });
    expect(hashA).toMatch(/^[0-9a-f]{64}$/);
    expect(hashA).toBe(hashB);

    const summary = buildExpectedDefects([
      {
        code: 'IDEMPOTENCY_DUPLICATE_DEBIT',
        persona: 'subway-tunnel',
        category: 'idempotency',
        severity: 'critical',
        title: 'Duplicate balance deduction',
        description: 'Duplicate debit',
        endpoint: '/api/transfers',
        selector: '#transfer-submit',
        stack_trace: 'Double charge trace',
        trace_id: 'abc',
        traceparent: '00-abc-def-01',
        repro_curl: 'curl ...',
        repro_playwright: 'await page.click(...)',
      },
    ]);
    expect(summary).toEqual([
      {
        code: 'IDEMPOTENCY_DUPLICATE_DEBIT',
        persona: 'subway-tunnel',
        category: 'idempotency',
        severity: 'critical',
        title: 'Duplicate balance deduction',
        endpoint: '/api/transfers',
        selector: '#transfer-submit',
        stack_trace: 'Double charge trace',
      },
    ]);
  });

  it('distinguishes synthetic network abort console errors from real asset and JS errors', () => {
    expect(isSyntheticNetworkConsoleError('Failed to load resource: net::ERR_CONNECTION_RESET')).toBe(true);
    expect(isSyntheticNetworkConsoleError('Failed to load resource: net::ERR_INTERNET_DISCONNECTED')).toBe(true);
    expect(isSyntheticNetworkConsoleError('Failed to load resource: net::ERR_FAILED')).toBe(true);
    expect(isSyntheticNetworkConsoleError('Failed to load resource: the server responded with a status of 404 (Not Found)')).toBe(false);
    expect(isSyntheticNetworkConsoleError('Failed to load resource: the server responded with a status of 500 (Internal Server Error)')).toBe(false);
    expect(isSyntheticNetworkConsoleError('TypeError: Cannot read properties of undefined')).toBe(false);
  });

  it('scopes traceparent header injection strictly to target origin', () => {
    expect(shouldAttachTraceparent('http://127.0.0.1:3000/api/orders', 'http://127.0.0.1:3000')).toBe(true);
    expect(shouldAttachTraceparent('https://app.example.com/login', 'https://app.example.com:443')).toBe(true);
    expect(shouldAttachTraceparent('http://127.0.0.1:3001/api/orders', 'http://127.0.0.1:3000')).toBe(false);
    expect(shouldAttachTraceparent('https://cdn.thirdparty.test/lib.js', 'http://127.0.0.1:3000')).toBe(false);
    expect(shouldAttachTraceparent('data:text/plain,hello', 'http://127.0.0.1:3000')).toBe(false);
    expect(shouldAttachTraceparent('not-a-url', 'http://127.0.0.1:3000')).toBe(false);
  });

  it('partitions vitals-sensitive personas outside parallel and mutating pools', () => {
    const { isolated, mutating, vitalsSensitive } = partitionPersonasForExecution(ALL_PERSONAS);
    expect(mutating).toEqual(['subway-tunnel', 'race-auth']);
    expect(isolated).toEqual(['boundary-safety']);
    expect(vitalsSensitive).toEqual(['keyboard-a11y', 'visual-stability']);
  });

  it('does not fall back to domContentLoadedEventEnd and exposes Web Vitals observation flags', async () => {
    expect(WEB_VITALS_INIT_SCRIPT).not.toContain('domContentLoadedEventEnd');
    expect(collectWebVitals.toString()).not.toContain('domContentLoadedEventEnd');

    const prevWindow = (globalThis as { window?: unknown }).window;
    try {
      (globalThis as { window?: unknown }).window = {
        __ghostuserVitals: {
          lcp_ms: 0,
          cls: 0,
          inp_ms: 0,
          lcp_observed: false,
          cls_observed: false,
          inp_observed: false,
        },
      };
      const fakePage = {
        evaluate: async <T>(fn: () => T) => fn(),
      } as unknown as Parameters<typeof collectWebVitals>[0];
      const unobserved = await collectWebVitals(fakePage);
      expect(unobserved).toEqual({
        lcp_ms: 0,
        cls: 0,
        inp_ms: 0,
        lcp_observed: false,
        cls_observed: false,
        inp_observed: false,
      });

      (globalThis as { window?: unknown }).window = {
        __ghostuserVitals: {
          lcp_ms: 842.4,
          cls: 0.012,
          inp_ms: 48.2,
          lcp_observed: true,
          cls_observed: true,
          inp_observed: true,
        },
      };
      const observed = await collectWebVitals(fakePage);
      expect(observed).toEqual({
        lcp_ms: 842,
        cls: 0.012,
        inp_ms: 48,
        lcp_observed: true,
        cls_observed: true,
        inp_observed: true,
      });
    } finally {
      if (prevWindow === undefined) {
        delete (globalThis as { window?: unknown }).window;
      } else {
        (globalThis as { window?: unknown }).window = prevWindow;
      }
    }
  });

  it('normalizes pr_gate mode to full and rejects unknown modes', () => {
    const req = validateAndNormalizeHttpRunRequest(
      { run_id: 'r-pr', target_url: 'http://demo-target:3000', mode: 'pr_gate' },
      undefined,
    );
    expect(req.mode).toBe('full');

    const canaryReq = validateAndNormalizeHttpRunRequest(
      { run_id: 'r-can', target_url: 'http://demo-target:3000', mode: 'canary' },
      undefined,
    );
    expect(canaryReq.mode).toBe('canary');

    expect(() =>
      validateAndNormalizeHttpRunRequest(
        { run_id: 'r-bad', target_url: 'http://demo-target:3000', mode: 'bogus' },
        undefined,
      ),
    ).toThrow(/mode must be full, canary, or pr_gate/);
  });

  it('enforces worker API key auth, target origin SSRF allowlist, and strict Cookie redaction', () => {
    expect(isAuthorizedWorkerRequest({}, {})).toBe(true);
    expect(isAuthorizedWorkerRequest({}, { RUNNER_API_KEY: 'worker-secret' })).toBe(false);
    expect(isAuthorizedWorkerRequest({ 'x-api-key': 'wrong' }, { RUNNER_API_KEY: 'worker-secret' })).toBe(false);
    expect(isAuthorizedWorkerRequest({ 'x-api-key': 'worker-secret' }, { RUNNER_API_KEY: 'worker-secret' })).toBe(true);
    expect(
      isAuthorizedWorkerRequest(
        { authorization: 'Bearer cp-secret' },
        { CONTROL_PLANE_API_KEY: 'cp-secret' },
      ),
    ).toBe(true);

    expect(isAllowedTargetOrigin('http://demo-target:3000/orders', { TARGET_URL: 'http://demo-target:3000' })).toBe(true);
    expect(isAllowedTargetOrigin('http://169.254.169.254/latest/meta-data', { TARGET_URL: 'http://demo-target:3000' })).toBe(false);
    expect(
      isAllowedTargetOrigin('https://staging.example.com:443/app', {
        ALLOWED_TARGET_ORIGINS: 'http://127.0.0.1:3000, https://staging.example.com',
      }),
    ).toBe(true);
    expect(
      isAllowedTargetOrigin('http://demo-target:3000', {
        ALLOWED_TARGET_ORIGINS: 'http://127.0.0.1:3000',
      }),
    ).toBe(false);
    expect(isAllowedTargetOrigin('http://any.example:8080', { ALLOWED_TARGET_ORIGINS: '*' })).toBe(true);
    expect(isAllowedTargetOrigin('file:///etc/passwd', { ALLOWED_TARGET_ORIGINS: '*' })).toBe(false);

    const mixedPlaceholder = buildCurlRepro({
      method: 'GET',
      url: 'http://localhost:3000/api/orders',
      headers: { Cookie: 'ns_session=real_secret_value; foo=<bar>' },
    });
    expect(mixedPlaceholder).toContain('Cookie: <COOKIE>');
    expect(mixedPlaceholder).not.toContain('real_secret_value');

    const mixedExpired = buildCurlRepro({
      method: 'GET',
      url: 'http://localhost:3000/api/orders',
      headers: { Cookie: 'ns_session=real_secret_value; x=expired_invalid_token' },
    });
    expect(mixedExpired).toContain('Cookie: <COOKIE>');
    expect(mixedExpired).not.toContain('real_secret_value');

    const safeExpired = buildCurlRepro({
      method: 'GET',
      url: 'http://localhost:3000/api/orders',
      headers: { Cookie: 'ns_session=expired_invalid_token_000' },
    });
    expect(safeExpired).toContain('Cookie: ns_session=expired_invalid_token_000');
  });

  it('detects quoted XSS HTML, avoids 500 substring false positives, and matches login redirects accurately', () => {
    expect(hasUnescapedXssHtml('<div><img src="x" onerror="window.__ghostuser_xss=1"></div>')).toBe(true);
    expect(hasUnescapedXssHtml('<div><img src=x onerror=window.__ghostuser_xss=1></div>')).toBe(true);
    expect(hasUnescapedXssHtml('<div>&lt;img src="x" onerror="window.__ghostuser_xss=1"&gt;</div>')).toBe(false);

    expect(statusTextIndicatesServer500('Transfer failed (500): Internal error')).toBe(true);
    expect(statusTextIndicatesServer500('HTTP 500 Internal Server Error')).toBe(true);
    expect(statusTextIndicatesServer500('Transfer completed: tx-acme-500')).toBe(false);
    expect(statusTextIndicatesServer500('Balance $500.00')).toBe(false);

    expect(isRedirectToRoute('/login?next=/profile', '/login', 'http://demo-target:3000')).toBe(true);
    expect(isRedirectToRoute('http://demo-target:3000/login/', '/login', 'http://demo-target:3000')).toBe(true);
    expect(isRedirectToRoute('/profile', '/login', 'http://demo-target:3000')).toBe(false);
    expect(isRedirectToRoute('/profile', '/profile', 'http://demo-target:3000')).toBe(true);
    expect(isRedirectToRoute('', '/login', 'http://demo-target:3000')).toBe(false);
  });
});
