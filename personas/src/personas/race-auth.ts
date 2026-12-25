import type { Browser, BrowserContext } from 'playwright';
import { captureAnnotatedScreenshot, screenshotPathForIndex } from '../artifacts';
import { buildCurlRepro, buildPlaywrightRepro } from '../repro';
import type { PersonaRunResult, ReplayManifest } from '../types';
import {
  attachTargetOriginTraceparent,
  createPersonaContext,
  finalizePersonaContext,
  isRedirectToRoute,
  loginAsAlice,
} from './shared';

export async function runRaceAuthPersona(opts: {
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
    persona: 'race-auth',
    runId: opts.runId,
    targetUrl: opts.targetUrl,
    artifactsDir: opts.artifactsDir,
    parentTraceparent: opts.parentTraceparent,
    seed: opts.seed,
    recordReplay: opts.recordReplay,
    replayManifest: opts.replayManifest,
  });

  const { page, targetUrl, profile, traceCtx, steps, defects, artifacts } = bundle;
  let ctx2: BrowserContext | undefined;

  try {
    // Create a second isolated browser context inside try so bundle.context never leaks on failure
    ctx2 = await opts.browser.newContext();
    await attachTargetOriginTraceparent(ctx2, targetUrl, traceCtx.traceparent);

    const auth1 = await loginAsAlice(bundle);
    const page2 = await ctx2.newPage();
    const auth2Res = await page2.request.post(`${targetUrl}${profile.routes.apiLogin}`, {
      data: { email: profile.auth.email, password: profile.auth.password },
      headers: { traceparent: traceCtx.traceparent },
    });
    if (!auth2Res.ok()) {
      throw new Error(`Secondary login POST ${profile.routes.apiLogin} returned ${auth2Res.status()}`);
    }
    const auth2 = (await auth2Res.json()) as { token?: string };
    if (!auth2.token) {
      throw new Error(`Secondary login POST ${profile.routes.apiLogin} missing token`);
    }

    // 1. Parallel isolated contexts executing simultaneous transfers (lost-update / double-spend check)
    const t0 = Date.now();
    const beforeRes = await page.request.get(`${targetUrl}${profile.routes.apiTransfers}`, {
      headers: { Authorization: `Bearer ${auth1.token}`, traceparent: traceCtx.traceparent },
    });
    if (!beforeRes.ok()) {
      throw new Error(`GET ${profile.routes.apiTransfers} returned ${beforeRes.status()}`);
    }
    const beforeBalance = ((await beforeRes.json()) as { balance_cents: number }).balance_cents;

    const currency = profile.locale.currency;
    const [txA, txB] = await Promise.all([
      page.request.post(`${targetUrl}${profile.routes.apiTransfers}`, {
        headers: { Authorization: `Bearer ${auth1.token}`, traceparent: traceCtx.traceparent },
        data: { recipient: 'Parallel Tab A', amount_cents: 2000, currency },
      }),
      page2.request.post(`${targetUrl}${profile.routes.apiTransfers}`, {
        headers: { Authorization: `Bearer ${auth2.token}`, traceparent: traceCtx.traceparent },
        data: { recipient: 'Parallel Tab B', amount_cents: 2000, currency },
      }),
    ]);

    const afterRes = await page.request.get(`${targetUrl}${profile.routes.apiTransfers}`, {
      headers: { Authorization: `Bearer ${auth1.token}`, traceparent: traceCtx.traceparent },
    });
    if (!afterRes.ok()) {
      throw new Error(`GET ${profile.routes.apiTransfers} returned ${afterRes.status()}`);
    }
    const afterBalance = ((await afterRes.json()) as { balance_cents: number }).balance_cents;
    const expectedDrop = (txA.status() === 201 ? 2000 : 0) + (txB.status() === 201 ? 2000 : 0);
    const actualDrop = beforeBalance - afterBalance;
    const has5xx = txA.status() >= 500 || txB.status() >= 500;
    const bothFailed = txA.status() !== 201 && txB.status() !== 201;

    if (has5xx || bothFailed || actualDrop !== expectedDrop) {
      await page.goto(`${targetUrl}${profile.routes.transfers}`, { waitUntil: 'domcontentloaded' }).catch(() => {});
      const shot = screenshotPathForIndex(artifacts, defects.length);
      const shotOk = await captureAnnotatedScreenshot(page, shot.abs, {
        selector: profile.selectors.currentBalance,
        title:
          bothFailed || has5xx
            ? `Parallel transfer failed (${txA.status()}, ${txB.status()})`
            : `Race condition lost update: expected -${expectedDrop}c, actual -${actualDrop}c`,
        traceId: traceCtx.traceId,
      });
      steps.push({
        persona: 'race-auth',
        step_name: 'parallel_tab_transfer_race',
        status: 'failed',
        duration_ms: Date.now() - t0,
        endpoint: profile.routes.apiTransfers,
        selector: profile.selectors.currentBalance,
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
        detail: `Statuses=[${txA.status()}, ${txB.status()}], expected debit ${expectedDrop}c, observed ${actualDrop}c (${beforeBalance} -> ${afterBalance})`,
      });
      defects.push({
        code: actualDrop !== expectedDrop ? 'CONCURRENCY_TRANSFER_DOUBLE_SPEND' : 'RELIABILITY_CONCURRENT_TRANSFER_ERROR',
        persona: 'race-auth',
        category: actualDrop !== expectedDrop ? 'concurrency' : 'reliability',
        severity: 'critical',
        title:
          actualDrop !== expectedDrop
            ? 'Concurrent multi-tab transfer race condition causes lost update / double-spend'
            : 'Concurrent multi-tab transfer requests failed',
        description: `Two parallel isolated browser contexts executed 2000c transfers concurrently (${txA.status()}, ${txB.status()}). Balance dropped ${actualDrop}c instead of ${expectedDrop}c.`,
        endpoint: profile.routes.apiTransfers,
        selector: profile.selectors.currentBalance,
        stack_trace: `RaceCondition: statuses=[${txA.status()},${txB.status()}] balance before=${beforeBalance} after=${afterBalance} expected_drop=${expectedDrop}`,
        evidence: {
          statuses: [txA.status(), txB.status()],
          before_balance_cents: beforeBalance,
          after_balance_cents: afterBalance,
          expected_drop_cents: expectedDrop,
          actual_drop_cents: actualDrop,
        },
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
        repro_curl: buildCurlRepro({
          method: 'POST',
          url: `${targetUrl}${profile.routes.apiTransfers}`,
          headers: { Authorization: 'Bearer <TOKEN>', traceparent: traceCtx.traceparent },
          body: { recipient: 'Parallel Tab', amount_cents: 2000, currency },
        }),
        repro_playwright: buildPlaywrightRepro({
          targetUrl,
          path: profile.routes.transfers,
          selector: profile.selectors.currentBalance,
          actionNote: `Send 2 parallel POST ${profile.routes.apiTransfers} from isolated contexts and verify balance decreases by sum`,
        }),
        screenshot_path: shotOk ? shot.rel : undefined,
      });
    } else {
      steps.push({
        persona: 'race-auth',
        step_name: 'parallel_tab_transfer_race',
        status: 'passed',
        duration_ms: Date.now() - t0,
        endpoint: profile.routes.apiTransfers,
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
        detail: `Parallel transfers serialized cleanly (${beforeBalance} -> ${afterBalance})`,
      });
    }

    // 2. Parallel conflicting PATCH orders/:id optimistic lock check
    const t1 = Date.now();
    const tempOrderRes = await page.request.post(`${targetUrl}${profile.routes.apiOrders}`, {
      headers: { Authorization: `Bearer ${auth1.token}`, traceparent: traceCtx.traceparent },
      data: { title: 'Race Lock Probe Order', amount_cents: 5000, currency },
    });
    if (tempOrderRes.status() === 201) {
      const tempOrder = (await tempOrderRes.json()) as { id: string; version: number };
      try {
        const [patchA, patchB] = await Promise.all([
          page.request.patch(`${targetUrl}${profile.routes.apiOrders}/${tempOrder.id}`, {
            headers: { Authorization: `Bearer ${auth1.token}`, traceparent: traceCtx.traceparent },
            data: { status: 'APPROVED', version: tempOrder.version },
          }),
          page2.request.patch(`${targetUrl}${profile.routes.apiOrders}/${tempOrder.id}`, {
            headers: { Authorization: `Bearer ${auth2.token}`, traceparent: traceCtx.traceparent },
            data: { status: 'CANCELLED', version: tempOrder.version },
          }),
        ]);

        const sortedStatuses = [patchA.status(), patchB.status()].sort((a, b) => a - b);
        const validConflict = sortedStatuses[0] === 200 && sortedStatuses[1] === 409;

        if (!validConflict) {
          const both200 = sortedStatuses[0] === 200 && sortedStatuses[1] === 200;
          steps.push({
            persona: 'race-auth',
            step_name: 'optimistic_lock_conflict_check',
            status: 'failed',
            duration_ms: Date.now() - t1,
            endpoint: `${profile.routes.apiOrders}/:id`,
            trace_id: traceCtx.traceId,
            traceparent: traceCtx.traceparent,
            detail: `Expected [200, 409] on concurrent PATCH version=${tempOrder.version}, got [${patchA.status()}, ${patchB.status()}]`,
          });
          defects.push({
            code: both200 ? 'CONCURRENCY_OPTIMISTIC_LOCK_BYPASS' : 'RELIABILITY_OPTIMISTIC_LOCK_ERROR',
            persona: 'race-auth',
            category: both200 ? 'concurrency' : 'reliability',
            severity: 'high',
            title: both200
              ? `Optimistic lock bypassed on concurrent PATCH ${profile.routes.apiOrders}/:id`
              : `Unexpected concurrent PATCH statuses on ${profile.routes.apiOrders}/:id`,
            description: `Two concurrent PATCH requests with version=${tempOrder.version} returned [${patchA.status()}, ${patchB.status()}] instead of [200, 409 Conflict].`,
            endpoint: `${profile.routes.apiOrders}/:id`,
            selector: 'table',
            stack_trace: `OptimisticLockCheck: statuses=[${patchA.status()},${patchB.status()}] for version=${tempOrder.version}`,
            evidence: { statuses: [patchA.status(), patchB.status()], expected: [200, 409] },
            trace_id: traceCtx.traceId,
            traceparent: traceCtx.traceparent,
            repro_curl: buildCurlRepro({
              method: 'PATCH',
              url: `${targetUrl}${profile.routes.apiOrders}/${profile.idor.ownOrderId}`,
              headers: { Authorization: 'Bearer <TOKEN>' },
              body: { status: 'APPROVED', version: 1 },
            }),
            repro_playwright: buildPlaywrightRepro({
              targetUrl,
              path: profile.routes.orders,
              actionNote: 'Send two parallel PATCH requests with identical version and assert [200, 409]',
            }),
          });
        } else {
          steps.push({
            persona: 'race-auth',
            step_name: 'optimistic_lock_conflict_check',
            status: 'passed',
            duration_ms: Date.now() - t1,
            endpoint: `${profile.routes.apiOrders}/:id`,
            trace_id: traceCtx.traceId,
            traceparent: traceCtx.traceparent,
            detail: `Conflict statuses: [${patchA.status()}, ${patchB.status()}]`,
          });
        }
      } finally {
        await page.request
          .delete(`${targetUrl}${profile.routes.apiOrders}/${tempOrder.id}`, {
            headers: { Authorization: `Bearer ${auth1.token}`, traceparent: traceCtx.traceparent },
          })
          .catch(() => {});
      }
    } else {
      steps.push({
        persona: 'race-auth',
        step_name: 'optimistic_lock_conflict_check',
        status: 'failed',
        duration_ms: Date.now() - t1,
        endpoint: profile.routes.apiOrders,
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
        detail: `Failed to create probe order: HTTP ${tempOrderRes.status()}`,
      });
      defects.push({
        code: 'RELIABILITY_OPTIMISTIC_LOCK_SETUP_FAILED',
        persona: 'race-auth',
        category: 'reliability',
        severity: 'high',
        title: 'Unable to create probe order for optimistic lock check',
        description: `POST ${profile.routes.apiOrders} returned ${tempOrderRes.status()} instead of 201 Created.`,
        endpoint: profile.routes.apiOrders,
        selector: 'table',
        stack_trace: `OptimisticLockSetupFailed: POST ${profile.routes.apiOrders} -> ${tempOrderRes.status()}`,
        evidence: { status: tempOrderRes.status() },
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
        repro_curl: buildCurlRepro({
          method: 'POST',
          url: `${targetUrl}${profile.routes.apiOrders}`,
          headers: { Authorization: 'Bearer <TOKEN>' },
          body: { title: 'Race Lock Probe Order', amount_cents: 5000, currency },
        }),
        repro_playwright: buildPlaywrightRepro({
          targetUrl,
          path: profile.routes.orders,
          actionNote: `Verify POST ${profile.routes.apiOrders} returns 201 before concurrent PATCH check`,
        }),
      });
    }

    // 3. Cross-tenant IDOR URL + API tampering (403 Forbidden or 404 Not Found are valid denials)
    const t2 = Date.now();
    const targetIdorId = profile.idor.crossTenantOrderId;
    const idorApiRes = await page.request.get(`${targetUrl}${profile.routes.apiOrders}/${targetIdorId}`, {
      headers: { Authorization: `Bearer ${auth1.token}`, traceparent: traceCtx.traceparent },
      maxRedirects: 0,
    });
    const idorWebRes = await page.request.get(`${targetUrl}${profile.routes.orders}/${targetIdorId}`, {
      headers: { traceparent: traceCtx.traceparent },
      maxRedirects: 0,
    });
    const webStatus = idorWebRes.status();
    const webLocation = idorWebRes.headers()['location'] ?? '';
    const webRedirectedToLogin =
      webStatus >= 300 &&
      webStatus < 400 &&
      isRedirectToRoute(webLocation, profile.routes.login, targetUrl);

    const apiDenied = idorApiRes.status() === 403 || idorApiRes.status() === 404;
    const webDenied = webStatus === 403 || webStatus === 404 || webRedirectedToLogin;

    if (!apiDenied || !webDenied) {
      const leaked =
        (idorApiRes.status() >= 200 && idorApiRes.status() < 300) || (webStatus >= 200 && webStatus < 300);
      await page.goto(`${targetUrl}${profile.routes.orders}/${targetIdorId}`, { waitUntil: 'domcontentloaded' }).catch(() => {});
      const shot = screenshotPathForIndex(artifacts, defects.length);
      const shotOk = await captureAnnotatedScreenshot(page, shot.abs, {
        selector: 'main',
        title: leaked
          ? `Cross-tenant IDOR leak (API=${idorApiRes.status()}, Web=${webStatus})`
          : `Unexpected IDOR probe status (API=${idorApiRes.status()}, Web=${webStatus})`,
        traceId: traceCtx.traceId,
      });
      steps.push({
        persona: 'race-auth',
        step_name: 'cross_tenant_idor_boundary',
        status: 'failed',
        duration_ms: Date.now() - t2,
        endpoint: `${profile.routes.apiOrders}/:id`,
        selector: 'main',
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
        detail: `IDOR probe on ${targetIdorId}: API=${idorApiRes.status()} Web=${webStatus}`,
      });
      defects.push({
        code: leaked
          ? 'SECURITY_CROSS_TENANT_IDOR'
          : idorApiRes.status() >= 500 || webStatus >= 500
            ? 'RELIABILITY_IDOR_PROBE_5XX'
            : 'SECURITY_IDOR_UNEXPECTED_STATUS',
        persona: 'race-auth',
        category: leaked ? 'security' : idorApiRes.status() >= 500 || webStatus >= 500 ? 'reliability' : 'security',
        severity: leaked ? 'critical' : 'high',
        title: leaked
          ? `Cross-tenant IDOR vulnerability exposes ${targetIdorId}`
          : `Unexpected HTTP status on cross-tenant IDOR check for ${targetIdorId}`,
        description: `Cross-tenant probe for '${targetIdorId}' expected 403 or 404, received API=${idorApiRes.status()}, Web=${webStatus}.`,
        endpoint: `${profile.routes.apiOrders}/:id`,
        selector: 'main',
        stack_trace: leaked
          ? `IDORBypass: read ${targetIdorId} status=${idorApiRes.status()} web=${webStatus}`
          : `IDORUnexpectedStatus: read ${targetIdorId} api=${idorApiRes.status()} web=${webStatus}`,
        evidence: { api_status: idorApiRes.status(), web_status: webStatus, target_id: targetIdorId },
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
        repro_curl: buildCurlRepro({
          method: 'GET',
          url: `${targetUrl}${profile.routes.apiOrders}/${targetIdorId}`,
          headers: { Authorization: 'Bearer <ALICE_TOKEN>', traceparent: traceCtx.traceparent },
        }),
        repro_playwright: buildPlaywrightRepro({
          targetUrl,
          path: `${profile.routes.orders}/${targetIdorId}`,
          selector: 'main',
          actionNote: `Sign in as ${profile.auth.email} and navigate to ${profile.routes.orders}/${targetIdorId}; expect 403 or 404`,
        }),
        screenshot_path: shotOk ? shot.rel : undefined,
      });
    } else {
      steps.push({
        persona: 'race-auth',
        step_name: 'cross_tenant_idor_boundary',
        status: 'passed',
        duration_ms: Date.now() - t2,
        endpoint: `${profile.routes.apiOrders}/:id`,
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
      });
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const shot = screenshotPathForIndex(artifacts, defects.length);
    const shotOk = await captureAnnotatedScreenshot(page, shot.abs, {
      title: `Race-auth unhandled error: ${msg}`,
      traceId: traceCtx.traceId,
    });
    steps.push({
      persona: 'race-auth',
      step_name: 'race_auth_execution',
      status: 'failed',
      duration_ms: Date.now() - bundle.startMs,
      trace_id: traceCtx.traceId,
      traceparent: traceCtx.traceparent,
      detail: msg,
    });
    defects.push({
      code: 'RACE_AUTH_PERSONA_ERROR',
      persona: 'race-auth',
      category: 'concurrency',
      severity: 'high',
      title: 'Race & Auth Boundary persona failed unexpectedly',
      description: msg,
      endpoint: profile.routes.apiTransfers,
      selector: 'main',
      stack_trace: err instanceof Error && err.stack ? err.stack : msg,
      evidence: { error: msg },
      trace_id: traceCtx.traceId,
      traceparent: traceCtx.traceparent,
      repro_curl: buildCurlRepro({
        method: 'GET',
        url: `${targetUrl}${profile.routes.apiOrders}/${profile.idor.crossTenantOrderId}`,
      }),
      repro_playwright: buildPlaywrightRepro({
        targetUrl,
        path: profile.routes.transfers,
        actionNote: 'Run parallel context race and IDOR boundary checks',
      }),
      screenshot_path: shotOk ? shot.rel : undefined,
    });
  } finally {
    await ctx2?.close().catch(() => {});
  }

  return finalizePersonaContext(bundle);
}
