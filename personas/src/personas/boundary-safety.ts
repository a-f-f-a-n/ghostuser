import type { Browser } from 'playwright';
import { captureAnnotatedScreenshot, screenshotPathForIndex } from '../artifacts';
import { buildCurlRepro, buildPlaywrightRepro } from '../repro';
import type { PersonaRunResult, ReplayManifest } from '../types';
import {
  createPersonaContext,
  finalizePersonaContext,
  isRedirectToRoute,
  loginAsAlice,
} from './shared';

const UNESCAPED_XSS_IMG_RE = /<img\b[^>]*\bonerror\s*=\s*["']?[^"']*__ghostuser_xss/i;

export function hasUnescapedXssHtml(html: string): boolean {
  return UNESCAPED_XSS_IMG_RE.test(html);
}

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
    const created =
      validDstRes.status() === 201
        ? ((await validDstRes.json().catch(() => undefined)) as { id?: string; title?: string } | undefined)
        : undefined;

    try {
      const springGapRes = await page.request.post(`${targetUrl}${profile.routes.apiOrders}`, {
        headers: { Authorization: `Bearer ${auth.token}`, traceparent: traceCtx.traceparent },
        data: {
          title: 'DST Spring Gap Probe',
          amount_cents: 1000,
          scheduled_at: '2026-03-08T02:30:00',
        },
      });
      const unicodeMatched = created?.title === unicodeTitle;

      if (validDstRes.status() === 201 && springGapRes.status() === 400 && unicodeMatched) {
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
      } else {
        const has5xx = validDstRes.status() >= 500 || springGapRes.status() >= 500;
        const detail = `Unexpected result: valid=${validDstRes.status()} (unicodeMatch=${unicodeMatched}) gap=${springGapRes.status()}`;
        steps.push({
          persona: 'boundary-safety',
          step_name: 'unicode_rtl_and_canadian_dst',
          status: 'failed',
          duration_ms: Date.now() - t0,
          endpoint: profile.routes.apiOrders,
          trace_id: traceCtx.traceId,
          traceparent: traceCtx.traceparent,
          detail,
        });
        defects.push({
          code: has5xx ? 'BOUNDARY_UNICODE_DST_5XX' : 'BOUNDARY_UNICODE_DST_MISMATCH',
          persona: 'boundary-safety',
          category: has5xx ? 'reliability' : 'functional',
          severity: 'high',
          title: has5xx
            ? 'Server 5xx on Unicode / Canadian DST edge case payload'
            : !unicodeMatched && validDstRes.status() === 201
              ? 'Unicode/RTL string corrupted on order persistence'
              : 'Unicode / Canadian DST boundary validation failed',
          description: `POST ${profile.routes.apiOrders} returned valid=${validDstRes.status()} (unicodeMatch=${unicodeMatched}), springGap=${springGapRes.status()}.`,
          endpoint: profile.routes.apiOrders,
          selector: '#create-order-form',
          stack_trace: `BoundaryUnicodeDstFailure valid=${validDstRes.status()} unicodeMatch=${unicodeMatched} gap=${springGapRes.status()}`,
          evidence: {
            valid_status: validDstRes.status(),
            unicode_matched: unicodeMatched,
            spring_gap_status: springGapRes.status(),
          },
          trace_id: traceCtx.traceId,
          traceparent: traceCtx.traceparent,
          repro_curl: buildCurlRepro({
            method: 'POST',
            url: `${targetUrl}${profile.routes.apiOrders}`,
            headers: { Authorization: 'Bearer <TOKEN>' },
            body: { title: unicodeTitle, amount_cents: 3350, scheduled_at: '2026-03-08T02:30:00' },
          }),
          repro_playwright: buildPlaywrightRepro({
            targetUrl,
            path: profile.routes.orders,
            actionNote: `Submit Unicode + Canadian DST timestamp to ${profile.routes.apiOrders}`,
          }),
        });
      }
    } finally {
      if (created?.id) {
        await page.request
          .delete(`${targetUrl}${profile.routes.apiOrders}/${created.id}`, {
            headers: { Authorization: `Bearer ${auth.token}`, traceparent: traceCtx.traceparent },
          })
          .catch(() => {});
      }
    }

    // 2. Oversized payload + expired session cookie
    const t1 = Date.now();
    const [bigPayloadRes, expiredCookieRes] = await Promise.all([
      page.request.post(`${targetUrl}${profile.routes.apiOrders}`, {
        headers: { Authorization: `Bearer ${auth.token}`, traceparent: traceCtx.traceparent },
        data: { title: 'Oversized', amount_cents: 500, notes: 'A'.repeat(20_000) },
      }),
      page.request.get(`${targetUrl}${profile.routes.apiOrders}`, {
        headers: { Cookie: 'ns_session=expired_invalid_token_000', traceparent: traceCtx.traceparent },
      }),
    ]);

    if (bigPayloadRes.status() >= 400 && bigPayloadRes.status() < 500 && expiredCookieRes.status() === 401) {
      steps.push({
        persona: 'boundary-safety',
        step_name: 'oversized_payload_and_expired_session',
        status: 'passed',
        duration_ms: Date.now() - t1,
        endpoint: profile.routes.apiOrders,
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
        endpoint: profile.routes.apiOrders,
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
        detail: `Unexpected status: big=${bigPayloadRes.status()} expired=${expiredCookieRes.status()}`,
      });
      defects.push({
        code: 'BOUNDARY_PAYLOAD_OR_EXPIRED_SESSION',
        persona: 'boundary-safety',
        category: 'security',
        severity: 'high',
        title: 'Boundary payload or expired session cookie improperly handled',
        description: `Expected 4xx for oversized payload and 401 for expired cookie; got ${bigPayloadRes.status()} and ${expiredCookieRes.status()}.`,
        endpoint: profile.routes.apiOrders,
        selector: '#create-order-form',
        stack_trace: `BoundaryCheckFailure big=${bigPayloadRes.status()} expired=${expiredCookieRes.status()}`,
        evidence: {
          big_payload_status: bigPayloadRes.status(),
          expired_cookie_status: expiredCookieRes.status(),
        },
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
        repro_curl: buildCurlRepro({
          method: 'GET',
          url: `${targetUrl}${profile.routes.apiOrders}`,
          headers: { Cookie: 'ns_session=expired_invalid_token_000' },
        }),
        repro_playwright: buildPlaywrightRepro({
          targetUrl,
          path: profile.routes.orders,
          actionNote: 'Send 20KB payload and expired session cookie',
        }),
      });
    }

    // 3. Stale CSRF probe on POST profile route
    const t2 = Date.now();
    const profileFormSelector = `form[action="${profile.routes.profile}"]`;
    const staleCsrfRes = await page.request.post(`${targetUrl}${profile.routes.profile}`, {
      headers: { traceparent: traceCtx.traceparent },
      form: { _csrf: 'stale-csrf-token-invalid', display_name: 'Alice Tremblay' },
      maxRedirects: 0,
    });
    const csrfStatus = staleCsrfRes.status();
    const csrfLocation = staleCsrfRes.headers()['location'] ?? '';
    const csrfRedirectedToLogin =
      csrfStatus >= 300 &&
      csrfStatus < 400 &&
      isRedirectToRoute(csrfLocation, profile.routes.login, targetUrl);
    if (csrfStatus === 403) {
      steps.push({
        persona: 'boundary-safety',
        step_name: 'stale_csrf_enforcement',
        status: 'passed',
        duration_ms: Date.now() - t2,
        endpoint: profile.routes.profile,
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
      });
    } else {
      const isBypass = csrfStatus >= 200 && csrfStatus < 400 && !csrfRedirectedToLogin;
      const is5xx = csrfStatus >= 500;
      const shot = screenshotPathForIndex(artifacts, defects.length);
      const shotOk = await captureAnnotatedScreenshot(page, shot.abs, {
        title: isBypass
          ? `CSRF check bypassed (HTTP ${csrfStatus} instead of 403)`
          : `Unexpected CSRF probe status HTTP ${csrfStatus}`,
        traceId: traceCtx.traceId,
      });
      steps.push({
        persona: 'boundary-safety',
        step_name: 'stale_csrf_enforcement',
        status: 'failed',
        duration_ms: Date.now() - t2,
        endpoint: profile.routes.profile,
        selector: profileFormSelector,
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
        detail: `Expected 403 on stale CSRF token, got ${csrfStatus}`,
      });
      defects.push({
        code: isBypass ? 'SECURITY_CSRF_BYPASS' : is5xx ? 'RELIABILITY_CSRF_PROBE_5XX' : 'SECURITY_CSRF_UNEXPECTED_STATUS',
        persona: 'boundary-safety',
        category: is5xx ? 'reliability' : 'security',
        severity: isBypass ? 'critical' : 'high',
        title: isBypass
          ? `CSRF protection bypassed on POST ${profile.routes.profile} with stale _csrf token`
          : `Unexpected HTTP status on stale CSRF probe at ${profile.routes.profile}`,
        description: `Cookie-authenticated form POST with invalid _csrf token returned HTTP ${csrfStatus} instead of 403 Forbidden.`,
        endpoint: profile.routes.profile,
        selector: profileFormSelector,
        stack_trace: isBypass
          ? `CSRFBypass: POST ${profile.routes.profile} returned ${csrfStatus} without valid CSRF token`
          : `CSRFProbeUnexpectedStatus: POST ${profile.routes.profile} returned ${csrfStatus}`,
        evidence: { actual_status: csrfStatus, expected_status: 403 },
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
        repro_curl: buildCurlRepro({
          method: 'POST',
          url: `${targetUrl}${profile.routes.profile}`,
          headers: { Cookie: 'ns_session=<COOKIE>' },
          form: { _csrf: 'stale-csrf-token-invalid', display_name: 'Tampered' },
        }),
        repro_playwright: buildPlaywrightRepro({
          targetUrl,
          path: profile.routes.profile,
          selector: profileFormSelector,
          actionNote: `Submit POST ${profile.routes.profile} with stale _csrf token and assert 403`,
        }),
        screenshot_path: shotOk ? shot.rel : undefined,
      });
    }

    // 4. Safe non-destructive XSS + SQLi probes
    const t3 = Date.now();
    const xssPayload = `<img src=x onerror="window.__ghostuser_xss=1">`;
    const sqliPayload = `' OR '1'='1`;
    await page.goto(`${targetUrl}${profile.routes.orders}?q=${encodeURIComponent(xssPayload)}`, {
      waitUntil: 'load',
    });
    await page.waitForTimeout(100);

    const xssProbe = await page.evaluate(() => ({
      triggered: Boolean((window as unknown as { __ghostuser_xss?: number }).__ghostuser_xss),
      domInjected: Boolean(document.querySelector('img[onerror*="__ghostuser_xss"]')),
    }));
    const rawHtml = await page.content();
    const xssTriggered = xssProbe.triggered;
    const unescapedXss = xssProbe.domInjected || hasUnescapedXssHtml(rawHtml);

    const sqliRes = await page.request.get(
      `${targetUrl}${profile.routes.apiOrders}?q=${encodeURIComponent(sqliPayload)}`,
      { headers: { Authorization: `Bearer ${auth.token}`, traceparent: traceCtx.traceparent } },
    );
    let sqliLeakedCrossTenant = false;
    if (sqliRes.status() === 200) {
      try {
        const sqliBody = (await sqliRes.json()) as { items?: Array<{ id?: string }> } | Array<{ id?: string }>;
        const items = Array.isArray(sqliBody) ? sqliBody : Array.isArray(sqliBody.items) ? sqliBody.items : [];
        sqliLeakedCrossTenant = items.some((item) => item?.id === profile.idor.crossTenantOrderId);
      } catch {
        // ignore non-JSON body
      }
    }

    const xssFailed = xssTriggered || unescapedXss;
    const sqliFailed =
      sqliRes.status() >= 500 ||
      sqliLeakedCrossTenant ||
      (sqliRes.status() !== 200 && sqliRes.status() !== 400);

    if (xssFailed || sqliFailed) {
      steps.push({
        persona: 'boundary-safety',
        step_name: 'xss_and_sqli_safety_probe',
        status: 'failed',
        duration_ms: Date.now() - t3,
        endpoint: xssFailed ? profile.routes.orders : profile.routes.apiOrders,
        selector: profile.selectors.searchEcho,
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
        detail: `xssTriggered=${xssTriggered} unescapedHtml=${unescapedXss} sqliStatus=${sqliRes.status()} sqliLeak=${sqliLeakedCrossTenant}`,
      });

      if (xssFailed) {
        const shot = screenshotPathForIndex(artifacts, defects.length);
        const shotOk = await captureAnnotatedScreenshot(page, shot.abs, {
          selector: profile.selectors.searchEcho,
          title: `Reflected XSS executed in ${profile.routes.orders} search`,
          traceId: traceCtx.traceId,
        });
        defects.push({
          code: 'SECURITY_REFLECTED_XSS',
          persona: 'boundary-safety',
          category: 'security',
          severity: 'critical',
          title: `Reflected XSS vulnerability in ${profile.routes.orders}?q= search echo`,
          description: `User-controlled query parameter q was rendered unescaped in HTML (xssTriggered=${xssTriggered}, unescapedHtml=${unescapedXss}).`,
          endpoint: profile.routes.orders,
          selector: profile.selectors.searchEcho,
          stack_trace: `ReflectedXSS at GET ${profile.routes.orders}?q=... (${profile.selectors.searchEcho})`,
          evidence: { xss_triggered: xssTriggered, unescaped_html: unescapedXss },
          trace_id: traceCtx.traceId,
          traceparent: traceCtx.traceparent,
          repro_curl: buildCurlRepro({
            method: 'GET',
            url: `${targetUrl}${profile.routes.orders}?q=${encodeURIComponent(xssPayload)}`,
            headers: { Cookie: 'ns_session=<COOKIE>' },
          }),
          repro_playwright: buildPlaywrightRepro({
            targetUrl,
            path: `${profile.routes.orders}?q=${encodeURIComponent(xssPayload)}`,
            selector: profile.selectors.searchEcho,
            actionNote: `Navigate to ${profile.routes.orders}?q=<img src=x onerror=...> and verify HTML escaping`,
          }),
          screenshot_path: shotOk ? shot.rel : undefined,
        });
      }

      if (sqliFailed) {
        const shot = screenshotPathForIndex(artifacts, defects.length);
        const shotOk = await captureAnnotatedScreenshot(page, shot.abs, {
          title: sqliLeakedCrossTenant
            ? 'SQLi probe exposed cross-tenant records'
            : `SQLi probe returned HTTP ${sqliRes.status()}`,
          traceId: traceCtx.traceId,
        });
        defects.push({
          code: sqliLeakedCrossTenant ? 'SECURITY_SQLI_CROSS_TENANT_LEAK' : 'RELIABILITY_SQLI_PROBE_FAILURE',
          persona: 'boundary-safety',
          category: sqliLeakedCrossTenant ? 'security' : 'reliability',
          severity: sqliLeakedCrossTenant ? 'critical' : 'high',
          title: sqliLeakedCrossTenant
            ? `SQL injection query leaked cross-tenant order on ${profile.routes.apiOrders}`
            : `SQL injection safety probe failed on ${profile.routes.apiOrders}`,
          description: `GET ${profile.routes.apiOrders}?q=... returned status=${sqliRes.status()}, crossTenantLeak=${sqliLeakedCrossTenant}.`,
          endpoint: profile.routes.apiOrders,
          selector: profile.selectors.searchEcho,
          stack_trace: `SQLiSafetyProbe at GET ${profile.routes.apiOrders}?q=... status=${sqliRes.status()} leak=${sqliLeakedCrossTenant}`,
          evidence: { status: sqliRes.status(), cross_tenant_leak: sqliLeakedCrossTenant },
          trace_id: traceCtx.traceId,
          traceparent: traceCtx.traceparent,
          repro_curl: buildCurlRepro({
            method: 'GET',
            url: `${targetUrl}${profile.routes.apiOrders}?q=${encodeURIComponent(sqliPayload)}`,
            headers: { Authorization: 'Bearer <TOKEN>' },
          }),
          repro_playwright: buildPlaywrightRepro({
            targetUrl,
            path: `${profile.routes.orders}?q=${encodeURIComponent(sqliPayload)}`,
            actionNote: `Send SQLi probe to ${profile.routes.apiOrders}?q=... and assert safe parameterized handling`,
          }),
          screenshot_path: shotOk ? shot.rel : undefined,
        });
      }
    } else {
      steps.push({
        persona: 'boundary-safety',
        step_name: 'xss_and_sqli_safety_probe',
        status: 'passed',
        duration_ms: Date.now() - t3,
        endpoint: profile.routes.orders,
        selector: profile.selectors.searchEcho,
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
      });
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const shot = screenshotPathForIndex(artifacts, defects.length);
    const shotOk = await captureAnnotatedScreenshot(page, shot.abs, {
      title: `Boundary-safety unhandled error: ${msg}`,
      traceId: traceCtx.traceId,
    });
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
      code: 'BOUNDARY_PERSONA_ERROR',
      persona: 'boundary-safety',
      category: 'security',
      severity: 'high',
      title: 'Boundary & Safety-Probe persona failed unexpectedly',
      description: msg,
      endpoint: profile.routes.orders,
      selector: 'main',
      stack_trace: err instanceof Error && err.stack ? err.stack : msg,
      evidence: { error: msg },
      trace_id: traceCtx.traceId,
      traceparent: traceCtx.traceparent,
      repro_curl: buildCurlRepro({ method: 'GET', url: `${targetUrl}${profile.routes.orders}` }),
      repro_playwright: buildPlaywrightRepro({
        targetUrl,
        path: profile.routes.orders,
        actionNote: 'Run boundary, DST, CSRF, and XSS safety probes',
      }),
      screenshot_path: shotOk ? shot.rel : undefined,
    });
  }

  return finalizePersonaContext(bundle);
}
