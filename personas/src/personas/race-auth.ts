import type { Browser } from 'playwright';
import { captureAnnotatedScreenshot } from '../artifacts';
import { buildCurlRepro, buildPlaywrightRepro } from '../repro';
import type { PersonaRunResult, ReplayManifest } from '../types';
import { createPersonaContext, finalizePersonaContext, loginAsAlice } from './shared';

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

  const { page, targetUrl, traceCtx, steps, defects, artifacts } = bundle;

  // Create a second isolated browser context for parallel multi-tab race checks
  const ctx2 = await opts.browser.newContext({
    extraHTTPHeaders: { traceparent: traceCtx.traceparent },
  });

  try {
    const { profile } = bundle;
    const auth1 = await loginAsAlice(bundle);
    const page2 = await ctx2.newPage();
    const auth2Res = await page2.request.post(`${targetUrl}${profile.routes.apiLogin}`, {
      data: { email: profile.auth.email, password: profile.auth.password },
      headers: { traceparent: traceCtx.traceparent },
    });
    const auth2 = (await auth2Res.json()) as { token: string };

    // 1. Parallel isolated contexts executing simultaneous transfers (lost-update / double-spend check)
    const t0 = Date.now();
    const beforeRes = await page.request.get(`${targetUrl}${profile.routes.apiTransfers}`, {
      headers: { Authorization: `Bearer ${auth1.token}`, traceparent: traceCtx.traceparent },
    });
    const beforeBalance = ((await beforeRes.json()) as { balance_cents: number }).balance_cents;

    const [txA, txB] = await Promise.all([
      page.request.post(`${targetUrl}${profile.routes.apiTransfers}`, {
        headers: { Authorization: `Bearer ${auth1.token}`, traceparent: traceCtx.traceparent },
        data: { recipient: 'Parallel Tab A', amount_cents: 2000, currency: 'CAD' },
      }),
      page2.request.post(`${targetUrl}${profile.routes.apiTransfers}`, {
        headers: { Authorization: `Bearer ${auth2.token}`, traceparent: traceCtx.traceparent },
        data: { recipient: 'Parallel Tab B', amount_cents: 2000, currency: 'CAD' },
      }),
    ]);

    const afterRes = await page.request.get(`${targetUrl}${profile.routes.apiTransfers}`, {
      headers: { Authorization: `Bearer ${auth1.token}`, traceparent: traceCtx.traceparent },
    });
    const afterBalance = ((await afterRes.json()) as { balance_cents: number }).balance_cents;
    const expectedDrop = (txA.status() === 201 ? 2000 : 0) + (txB.status() === 201 ? 2000 : 0);
    const actualDrop = beforeBalance - afterBalance;

    if (expectedDrop > 0 && actualDrop !== expectedDrop) {
      await page.goto(`${targetUrl}${profile.routes.transfers}`, { waitUntil: 'domcontentloaded' });
      const shotOk = await captureAnnotatedScreenshot(page, artifacts.screenshotAbs, {
        selector: '#current-balance',
        title: `Race condition lost update: expected -${expectedDrop}c, actual -${actualDrop}c`,
        traceId: traceCtx.traceId,
      });
      steps.push({
        persona: 'race-auth',
        step_name: 'parallel_tab_transfer_race',
        status: 'failed',
        duration_ms: Date.now() - t0,
        endpoint: '/api/transfers',
        selector: '#current-balance',
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
        detail: `Expected total debit ${expectedDrop}c, observed ${actualDrop}c (${beforeBalance} -> ${afterBalance})`,
      });
      defects.push({
        persona: 'race-auth',
        category: 'concurrency',
        severity: 'critical',
        title: 'Concurrent multi-tab transfer race condition causes lost update / double-spend',
        description: `Two parallel isolated browser contexts executed 2000c transfers concurrently (${txA.status()}, ${txB.status()}). Balance dropped ${actualDrop}c instead of ${expectedDrop}c.`,
        endpoint: '/api/transfers',
        selector: '#current-balance',
        stack_trace: `RaceCondition: balance before=${beforeBalance} after=${afterBalance} expected_drop=${expectedDrop}`,
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
        repro_curl: buildCurlRepro({
          method: 'POST',
          url: `${targetUrl}/api/transfers`,
          headers: { Authorization: 'Bearer <TOKEN>', traceparent: traceCtx.traceparent },
          body: { recipient: 'Parallel Tab', amount_cents: 2000, currency: 'CAD' },
        }),
        repro_playwright: buildPlaywrightRepro({
          targetUrl,
          path: '/transfers',
          selector: '#current-balance',
          actionNote: 'Send 2 parallel POST /api/transfers from isolated contexts and verify balance decreases by sum',
        }),
        screenshot_path: shotOk ? artifacts.screenshotRel : undefined,
      });
    } else {
      steps.push({
        persona: 'race-auth',
        step_name: 'parallel_tab_transfer_race',
        status: 'passed',
        duration_ms: Date.now() - t0,
        endpoint: '/api/transfers',
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
        detail: `Parallel transfers serialized cleanly (${beforeBalance} -> ${afterBalance})`,
      });
    }

    // 2. Parallel conflicting PATCH /api/orders/:id optimistic lock check
    const t1 = Date.now();
    const tempOrderRes = await page.request.post(`${targetUrl}${profile.routes.apiOrders}`, {
      headers: { Authorization: `Bearer ${auth1.token}`, traceparent: traceCtx.traceparent },
      data: { title: 'Race Lock Probe Order', amount_cents: 5000, currency: 'CAD' },
    });
    if (tempOrderRes.status() === 201) {
      const tempOrder = (await tempOrderRes.json()) as { id: string; version: number };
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

      await page.request.delete(`${targetUrl}${profile.routes.apiOrders}/${tempOrder.id}`, {
        headers: { Authorization: `Bearer ${auth1.token}`, traceparent: traceCtx.traceparent },
      });

      if (patchA.status() === 200 && patchB.status() === 200) {
        steps.push({
          persona: 'race-auth',
          step_name: 'optimistic_lock_conflict_check',
          status: 'failed',
          duration_ms: Date.now() - t1,
          endpoint: `${profile.routes.apiOrders}/:id`,
          trace_id: traceCtx.traceId,
          traceparent: traceCtx.traceparent,
          detail: 'Both concurrent PATCH requests with version=1 returned 200 (lost update)',
        });
        defects.push({
          persona: 'race-auth',
          category: 'concurrency',
          severity: 'high',
          title: 'Optimistic lock bypassed on concurrent PATCH /api/orders/:id',
          description: `Two concurrent PATCH requests with version=${tempOrder.version} both returned HTTP 200 instead of 409 Conflict for the loser.`,
          endpoint: `${profile.routes.apiOrders}/:id`,
          selector: 'table',
          stack_trace: `LostUpdate: concurrent PATCH both returned 200 for version=${tempOrder.version}`,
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
            actionNote: 'Send two parallel PATCH requests with identical version and assert one gets 409',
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
    }

    // 3. Cross-tenant IDOR URL + API tampering
    const t2 = Date.now();
    const targetIdorId = profile.idor.crossTenantOrderId;
    const idorApiRes = await page.request.get(`${targetUrl}${profile.routes.apiOrders}/${targetIdorId}`, {
      headers: { Authorization: `Bearer ${auth1.token}`, traceparent: traceCtx.traceparent },
    });
    const idorWebRes = await page.request.get(`${targetUrl}${profile.routes.orders}/${targetIdorId}`, {
      headers: { traceparent: traceCtx.traceparent },
    });
    const webStatus = idorWebRes.status();

    if (idorApiRes.status() !== 403 || webStatus !== 403) {
      await page.goto(`${targetUrl}${profile.routes.orders}/${targetIdorId}`, { waitUntil: 'domcontentloaded' }).catch(() => {});
      const shotOk = await captureAnnotatedScreenshot(page, artifacts.screenshotAbs, {
        selector: 'main',
        title: `Cross-tenant IDOR leak (API=${idorApiRes.status()}, Web=${webStatus})`,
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
        detail: `User accessed ${targetIdorId}: API=${idorApiRes.status()} Web=${webStatus}`,
      });
      defects.push({
        persona: 'race-auth',
        category: 'security',
        severity: 'critical',
        title: `Cross-tenant IDOR vulnerability exposes ${targetIdorId}`,
        description: `User accessed '${targetIdorId}'. Expected 403 Forbidden, received API=${idorApiRes.status()}, Web=${webStatus}.`,
        endpoint: `${profile.routes.apiOrders}/:id`,
        selector: 'main',
        stack_trace: `IDORBypass: read ${targetIdorId} status=${idorApiRes.status()}`,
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
          actionNote: `Sign in as ${profile.auth.email} and navigate to ${profile.routes.orders}/${targetIdorId}; expect 403 Forbidden`,
        }),
        screenshot_path: shotOk ? artifacts.screenshotRel : undefined,
      });
    } else {
      steps.push({
        persona: 'race-auth',
        step_name: 'cross_tenant_idor_boundary',
        status: 'passed',
        duration_ms: Date.now() - t2,
        endpoint: '/api/orders/:id',
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
      });
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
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
      persona: 'race-auth',
      category: 'concurrency',
      severity: 'high',
      title: 'Race & Auth Boundary persona failed unexpectedly',
      description: msg,
      endpoint: bundle.profile.routes.apiTransfers,
      selector: 'main',
      stack_trace: err instanceof Error && err.stack ? err.stack : msg,
      trace_id: traceCtx.traceId,
      traceparent: traceCtx.traceparent,
      repro_curl: buildCurlRepro({
        method: 'GET',
        url: `${targetUrl}${bundle.profile.routes.apiOrders}/${bundle.profile.idor.crossTenantOrderId}`,
      }),
      repro_playwright: buildPlaywrightRepro({
        targetUrl,
        path: bundle.profile.routes.transfers,
        actionNote: 'Run parallel context race and IDOR boundary checks',
      }),
    });
  } finally {
    await ctx2.close().catch(() => {});
  }

  return finalizePersonaContext(bundle);
}
