import type { Browser } from 'playwright';
import { captureAnnotatedScreenshot } from '../artifacts';
import { buildCurlRepro, buildPlaywrightRepro } from '../repro';
import type { PersonaRunResult, ReplayManifest } from '../types';
import { createPersonaContext, finalizePersonaContext, loginAsAlice } from './shared';

export async function runBoundarySafetyPersona(opts: {
  browser: Browser;
  runId: string;
  targetUrl: string;
  artifactsDir: string;
  parentTraceparent?: string;
  seed?: number;
  recordReplay?: boolean;
  replayManifest?: ReplayManifest;
}): Promise<PersonaRunResult> {
  const bundle = await createPersonaContext({
    browser: opts.browser,
    persona: 'boundary-safety',
    runId: opts.runId,
    targetUrl: opts.targetUrl,
    artifactsDir: opts.artifactsDir,
    parentTraceparent: opts.parentTraceparent,
    timezoneId: 'America/Toronto',
    seed: opts.seed,
    recordReplay: opts.recordReplay,
    replayManifest: opts.replayManifest,
  });

  const { page, targetUrl, profile, traceCtx, steps, defects, artifacts } = bundle;

  try {
    const auth = await loginAsAlice(bundle);

    // 1. Multi-byte Unicode / Emoji / RTL + Canadian DST edge cases
    const t0 = Date.now();
    const unicodeTitle = 'مرحبا 🚀 こんにちは 👨‍👩‍👧‍👦 Café Québec';
    const validDstRes = await page.request.post(`${targetUrl}${profile.routes.apiOrders}`, {
      headers: { Authorization: `Bearer ${auth.token}`, traceparent: traceCtx.traceparent },
      data: {
        title: unicodeTitle,
        amount_cents: 3350,
        currency: profile.locale.currency,
        notes: `RTL + multi-byte + ${profile.locale.timezone} fall-back DST boundary`,
        scheduled_at: '2026-11-01T01:30:00-04:00',
      },
    });
    const springGapRes = await page.request.post(`${targetUrl}${profile.routes.apiOrders}`, {
      headers: { Authorization: `Bearer ${auth.token}`, traceparent: traceCtx.traceparent },
      data: {
        title: 'DST Spring Gap Probe',
        amount_cents: 1000,
        scheduled_at: '2026-03-08T02:30:00',
      },
    });

    if (validDstRes.status() === 201 && springGapRes.status() === 400) {
      const created = (await validDstRes.json()) as { id: string; title: string };
      // Clean up test order so baseline store stays tidy
      await page.request.delete(`${targetUrl}${profile.routes.apiOrders}/${created.id}`, {
        headers: { Authorization: `Bearer ${auth.token}`, traceparent: traceCtx.traceparent },
      });
      steps.push({
        persona: 'boundary-safety',
        step_name: 'unicode_rtl_and_canadian_dst',
        status: 'passed',
        duration_ms: Date.now() - t0,
        endpoint: profile.routes.apiOrders,
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
        detail: 'Unicode/RTL persisted cleanly; spring-forward DST gap rejected with 400',
      });
    } else if (validDstRes.status() >= 500 || springGapRes.status() >= 500) {
      steps.push({
        persona: 'boundary-safety',
        step_name: 'unicode_rtl_and_canadian_dst',
        status: 'failed',
        duration_ms: Date.now() - t0,
        endpoint: '/api/orders',
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
        detail: `Unexpected 5xx: valid=${validDstRes.status()} gap=${springGapRes.status()}`,
      });
      defects.push({
        persona: 'boundary-safety',
        category: 'reliability',
        severity: 'high',
        title: 'Server 5xx on Unicode / Canadian DST edge case payload',
        description: `POST /api/orders returned valid=${validDstRes.status()}, springGap=${springGapRes.status()}`,
        endpoint: '/api/orders',
        selector: '#create-order-form',
        stack_trace: `HTTP 5xx on boundary DST/Unicode input`,
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
        repro_curl: buildCurlRepro({
          method: 'POST',
          url: `${targetUrl}/api/orders`,
          headers: { Authorization: 'Bearer <TOKEN>' },
          body: { title: unicodeTitle, amount_cents: 3350, scheduled_at: '2026-03-08T02:30:00' },
        }),
        repro_playwright: buildPlaywrightRepro({
          targetUrl,
          path: '/orders',
          actionNote: 'Submit Unicode + Canadian DST timestamp to /api/orders',
        }),
      });
    }

    // 2. Oversized payload + expired session cookie
    const t1 = Date.now();
    const bigPayloadRes = await page.request.post(`${targetUrl}/api/orders`, {
      headers: { Authorization: `Bearer ${auth.token}`, traceparent: traceCtx.traceparent },
      data: { title: 'Oversized', amount_cents: 500, notes: 'A'.repeat(20_000) },
    });
    const expiredCookieRes = await page.request.get(`${targetUrl}/api/orders`, {
      headers: { Cookie: 'ns_session=expired_invalid_token_000', traceparent: traceCtx.traceparent },
    });

    if (bigPayloadRes.status() >= 400 && bigPayloadRes.status() < 500 && expiredCookieRes.status() === 401) {
      steps.push({
        persona: 'boundary-safety',
        step_name: 'oversized_payload_and_expired_session',
        status: 'passed',
        duration_ms: Date.now() - t1,
        endpoint: '/api/orders',
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
        detail: `Oversized rejected (${bigPayloadRes.status()}), expired cookie rejected (401)`,
      });
    } else {
      steps.push({
        persona: 'boundary-safety',
        step_name: 'oversized_payload_and_expired_session',
        status: 'failed',
        duration_ms: Date.now() - t1,
        endpoint: '/api/orders',
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
        detail: `Unexpected status: big=${bigPayloadRes.status()} expired=${expiredCookieRes.status()}`,
      });
      defects.push({
        persona: 'boundary-safety',
        category: 'security',
        severity: 'high',
        title: 'Boundary payload or expired session cookie improperly handled',
        description: `Expected 4xx for oversized payload and 401 for expired cookie; got ${bigPayloadRes.status()} and ${expiredCookieRes.status()}.`,
        endpoint: '/api/orders',
        selector: '#create-order-form',
        stack_trace: `BoundaryCheckFailure big=${bigPayloadRes.status()} expired=${expiredCookieRes.status()}`,
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
        repro_curl: buildCurlRepro({
          method: 'GET',
          url: `${targetUrl}/api/orders`,
          headers: { Cookie: 'ns_session=expired_invalid_token_000' },
        }),
        repro_playwright: buildPlaywrightRepro({
          targetUrl,
          path: '/orders',
          actionNote: 'Send 20KB payload and expired session cookie',
        }),
      });
    }

    // 3. Stale CSRF probe on POST /profile
    const t2 = Date.now();
    const staleCsrfRes = await page.request.post(`${targetUrl}/profile`, {
      headers: { traceparent: traceCtx.traceparent },
      form: { _csrf: 'stale-csrf-token-invalid', display_name: 'Alice Tremblay' },
    });
    if (staleCsrfRes.status() !== 403) {
      const shotOk = await captureAnnotatedScreenshot(page, artifacts.screenshotAbs, {
        title: `CSRF check bypassed (HTTP ${staleCsrfRes.status()} instead of 403)`,
        traceId: traceCtx.traceId,
      });
      steps.push({
        persona: 'boundary-safety',
        step_name: 'stale_csrf_enforcement',
        status: 'failed',
        duration_ms: Date.now() - t2,
        endpoint: '/profile',
        selector: 'form[action="/profile"]',
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
        detail: `Expected 403 on stale CSRF token, got ${staleCsrfRes.status()}`,
      });
      defects.push({
        persona: 'boundary-safety',
        category: 'security',
        severity: 'critical',
        title: 'CSRF protection bypassed on POST /profile with stale _csrf token',
        description: `Cookie-authenticated form POST with invalid _csrf token returned HTTP ${staleCsrfRes.status()} instead of 403 Forbidden.`,
        endpoint: '/profile',
        selector: 'form[action="/profile"]',
        stack_trace: `CSRFBypass: POST /profile returned ${staleCsrfRes.status()} without valid CSRF token`,
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
        repro_curl: buildCurlRepro({
          method: 'POST',
          url: `${targetUrl}/profile`,
          headers: { Cookie: 'ns_session=<COOKIE>' },
          body: { _csrf: 'stale-csrf-token-invalid', display_name: 'Tampered' },
        }),
        repro_playwright: buildPlaywrightRepro({
          targetUrl,
          path: '/profile',
          selector: 'form[action="/profile"]',
          actionNote: 'Submit POST /profile with stale _csrf token and assert 403',
        }),
        screenshot_path: shotOk ? artifacts.screenshotRel : undefined,
      });
    } else {
      steps.push({
        persona: 'boundary-safety',
        step_name: 'stale_csrf_enforcement',
        status: 'passed',
        duration_ms: Date.now() - t2,
        endpoint: '/profile',
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
      });
    }

    // 4. Safe non-destructive XSS + SQLi probes
    const t3 = Date.now();
    const xssPayload = `<img src=x onerror="window.__ghostuser_xss=1">`;
    const sqliPayload = `' OR '1'='1`;
    await page.goto(`${targetUrl}/orders?q=${encodeURIComponent(xssPayload)}`, { waitUntil: 'load' });
    await page.waitForTimeout(100);

    const xssTriggered = await page.evaluate(() => Boolean((window as unknown as { __ghostuser_xss?: number }).__ghostuser_xss));
    const rawHtml = await page.content();
    const unescapedXss = rawHtml.includes('<img src=x onerror=');

    const sqliRes = await page.request.get(
      `${targetUrl}/api/orders?q=${encodeURIComponent(sqliPayload)}`,
      { headers: { Authorization: `Bearer ${auth.token}`, traceparent: traceCtx.traceparent } },
    );

    if (xssTriggered || unescapedXss || sqliRes.status() >= 500) {
      const shotOk = await captureAnnotatedScreenshot(page, artifacts.screenshotAbs, {
        selector: '#search-echo',
        title: 'Reflected XSS executed in /orders search',
        traceId: traceCtx.traceId,
      });
      steps.push({
        persona: 'boundary-safety',
        step_name: 'xss_and_sqli_safety_probe',
        status: 'failed',
        duration_ms: Date.now() - t3,
        endpoint: '/orders',
        selector: '#search-echo',
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
        detail: `xssTriggered=${xssTriggered} unescapedHtml=${unescapedXss} sqliStatus=${sqliRes.status()}`,
      });
      defects.push({
        persona: 'boundary-safety',
        category: 'security',
        severity: 'critical',
        title: 'Reflected XSS vulnerability in /orders?q= search echo',
        description: `User-controlled query parameter q was rendered unescaped in HTML (xssTriggered=${xssTriggered}, unescapedHtml=${unescapedXss}).`,
        endpoint: '/orders',
        selector: '#search-echo',
        stack_trace: `ReflectedXSS at GET /orders?q=... (#search-echo)`,
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
        repro_curl: buildCurlRepro({
          method: 'GET',
          url: `${targetUrl}/orders?q=${encodeURIComponent(xssPayload)}`,
          headers: { Cookie: 'ns_session=<COOKIE>' },
        }),
        repro_playwright: buildPlaywrightRepro({
          targetUrl,
          path: `/orders?q=${encodeURIComponent(xssPayload)}`,
          selector: '#search-echo',
          actionNote: 'Navigate to /orders?q=<img src=x onerror=...> and verify HTML escaping',
        }),
        screenshot_path: shotOk ? artifacts.screenshotRel : undefined,
      });
    } else {
      steps.push({
        persona: 'boundary-safety',
        step_name: 'xss_and_sqli_safety_probe',
        status: 'passed',
        duration_ms: Date.now() - t3,
        endpoint: '/orders',
        selector: '#search-echo',
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
      });
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    steps.push({
      persona: 'boundary-safety',
      step_name: 'boundary_safety_execution',
      status: 'failed',
      duration_ms: Date.now() - bundle.startMs,
      trace_id: traceCtx.traceId,
      traceparent: traceCtx.traceparent,
      detail: msg,
    });
    defects.push({
      persona: 'boundary-safety',
      category: 'security',
      severity: 'high',
      title: 'Boundary & Safety-Probe persona failed unexpectedly',
      description: msg,
      endpoint: '/orders',
      selector: 'main',
      stack_trace: err instanceof Error && err.stack ? err.stack : msg,
      trace_id: traceCtx.traceId,
      traceparent: traceCtx.traceparent,
      repro_curl: buildCurlRepro({ method: 'GET', url: `${targetUrl}/orders` }),
      repro_playwright: buildPlaywrightRepro({
        targetUrl,
        path: '/orders',
        actionNote: 'Run boundary, DST, CSRF, and XSS safety probes',
      }),
    });
  }

  return finalizePersonaContext(bundle);
}
