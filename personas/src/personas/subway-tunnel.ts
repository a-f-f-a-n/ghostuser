import type { Browser } from 'playwright';
import { captureAnnotatedScreenshot } from '../artifacts';
import { attachPacketLossRoute, enableCdpNetworkAndCpuChaos } from '../cdp-chaos';
import { buildCurlRepro, buildPlaywrightRepro } from '../repro';
import type { PersonaRunResult, ReplayManifest } from '../types';
import { createPersonaContext, finalizePersonaContext, loginAsAlice } from './shared';

export async function runSubwayTunnelPersona(opts: {
  browser: Browser;
  runId: string;
  targetUrl: string;
  artifactsDir: string;
  parentTraceparent?: string;
  mode?: 'full' | 'canary';
  seed?: number;
  recordReplay?: boolean;
  replayManifest?: ReplayManifest;
}): Promise<PersonaRunResult> {
  const bundle = await createPersonaContext({
    browser: opts.browser,
    persona: 'subway-tunnel',
    runId: opts.runId,
    targetUrl: opts.targetUrl,
    artifactsDir: opts.artifactsDir,
    parentTraceparent: opts.parentTraceparent,
    viewport: { width: 390, height: 844 },
    isMobile: true,
    hasTouch: true,
    mode: opts.mode,
    seed: opts.seed,
    recordReplay: opts.recordReplay,
    replayManifest: opts.replayManifest,
  });

  const { page, context, targetUrl, profile, traceCtx, steps, defects, artifacts } = bundle;
  let detachRoute: (() => void) | undefined;

  try {
    const latencyMs = opts.replayManifest?.network_fault_schedule.cdp_latency_ms ?? 120;
    const cpuRate = opts.replayManifest?.network_fault_schedule.cdp_cpu_rate ?? 2;
    const lossProbability = opts.replayManifest?.network_fault_schedule.loss_probability ?? 0.15;
    const maxJitterMs =
      opts.replayManifest?.network_fault_schedule.max_jitter_ms ?? (opts.mode === 'canary' ? 400 : 2000);
    bundle.cdpConfig = { latencyMs, cpuRate, lossProbability, maxJitterMs };

    await enableCdpNetworkAndCpuChaos(context, page, { latencyMs, cpuRate });
    const auth = await loginAsAlice(bundle);

    const t0 = Date.now();
    await page.goto(`${targetUrl}${profile.routes.transfers}`, { waitUntil: 'domcontentloaded' });
    const beforeRes = await page.request.get(`${targetUrl}${profile.routes.apiTransfers}`, {
      headers: { Authorization: `Bearer ${auth.token}`, traceparent: traceCtx.traceparent },
    });
    const beforeData = (await beforeRes.json()) as { balance_cents: number };
    const beforeBalance = beforeData.balance_cents;

    steps.push({
      persona: 'subway-tunnel',
      step_name: 'navigate_mobile_transfers',
      status: 'passed',
      duration_ms: Date.now() - t0,
      endpoint: profile.routes.transfers,
      trace_id: traceCtx.traceId,
      traceparent: traceCtx.traceparent,
    });

    // Attach 15% packet loss + latency jitter (recorded & replayable)
    let droppedCount = 0;
    detachRoute = await attachPacketLossRoute(
      page,
      targetUrl,
      {
        lossProbability,
        maxJitterMs,
        seed: bundle.seed,
        recordedSchedule: bundle.faultSchedule,
        replaySchedule: opts.replayManifest?.network_fault_schedule.events,
        startTimeMs: bundle.startMs,
      },
      () => {
        droppedCount += 1;
      },
    );

    const server500Responses: string[] = [];
    const createdTransferIds = new Set<string>();
    let settledTransferPosts = 0;
    page.on('response', async (res) => {
      if (res.url().includes('/api/transfers') && res.request().method() === 'POST') {
        if (res.status() >= 500) {
          server500Responses.push(`${res.status()} ${res.url()}`);
          settledTransferPosts += 1;
        } else {
          if (res.status() === 201) {
            try {
              const data = (await res.json()) as { id?: string };
              if (data.id) createdTransferIds.add(data.id);
            } catch {
              // ignore
            }
          }
          settledTransferPosts += 1;
        }
      }
    });

    // Double-click transfer submit to test idempotency under jitter/packet loss
    const t1 = Date.now();
    await page.fill(profile.selectors.transferRecipient, profile.testData.transferRecipient);
    await page.fill(profile.selectors.transferAmount, String(profile.testData.transferAmountCents));
    await page.fill('#tx-memo', 'Subway tunnel mobile transfer');

    await page.click(profile.selectors.transferSubmit);
    await page.click(profile.selectors.transferSubmit);

    // Wait until both double-click submissions (and any automatic retry after packet drop) settle
    const deadline = Date.now() + 12000;
    while (settledTransferPosts < 2 && Date.now() < deadline) {
      await page.waitForTimeout(100);
    }
    const statusSel = profile.selectors.transferStatus;
    await page.waitForFunction(
      (sel) => {
        const el = document.querySelector(sel);
        return Boolean(el && el.textContent && el.textContent.trim().length > 0);
      },
      statusSel,
      { timeout: 6000 },
    );
    await page.waitForTimeout(150);

    // Emulate mid-flight offline/online drop & recovery + Back/Refresh resilience check
    await context.setOffline(true);
    await page.waitForTimeout(180);
    await context.setOffline(false);

    await page.goto(`${targetUrl}${profile.routes.dashboard}`, { waitUntil: 'domcontentloaded' });
    await page.goBack({ waitUntil: 'domcontentloaded' });
    await page.reload({ waitUntil: 'domcontentloaded' });

    const statusText = (await page.locator(statusSel).textContent()) ?? '';
    const afterRes = await page.request.get(`${targetUrl}/api/transfers`, {
      headers: { Authorization: `Bearer ${auth.token}`, traceparent: traceCtx.traceparent },
    });
    const afterData = (await afterRes.json()) as { balance_cents: number };
    const deducted = beforeBalance - afterData.balance_cents;

    if (server500Responses.length > 0 || statusText.includes('500')) {
      const shotOk = await captureAnnotatedScreenshot(page, artifacts.screenshotAbs, {
        selector: '#transfer-status',
        title: 'HTTP 500 during mobile packet-loss transfer',
        traceId: traceCtx.traceId,
      });
      steps.push({
        persona: 'subway-tunnel',
        step_name: 'double_click_idempotent_transfer',
        status: 'failed',
        duration_ms: Date.now() - t1,
        endpoint: '/api/transfers',
        selector: '#transfer-submit',
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
        detail: `Server returned 500 under mobile retry (${server500Responses.join(', ')})`,
      });
      defects.push({
        persona: 'subway-tunnel',
        category: 'reliability',
        severity: 'critical',
        title: 'Transient HTTP 500 on POST /api/transfers during mobile retry',
        description: `Transfer submission hit HTTP 500 under 15% packet loss / offline drop (${droppedCount} dropped packets).`,
        endpoint: '/api/transfers',
        selector: '#transfer-submit',
        stack_trace: `HTTP 500 Internal Server Error at POST /api/transfers`,
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
        repro_curl: buildCurlRepro({
          method: 'POST',
          url: `${targetUrl}/api/transfers`,
          headers: {
            Authorization: 'Bearer <TOKEN>',
            'Idempotency-Key': 'repro-subway-001',
            traceparent: traceCtx.traceparent,
          },
          body: { recipient: 'Metro Clearing Ltd', amount_cents: 1000, currency: 'CAD' },
        }),
        repro_playwright: buildPlaywrightRepro({
          targetUrl,
          path: '/transfers',
          selector: '#transfer-submit',
          actionNote: 'Double-click #transfer-submit under 15% packet loss and verify zero 500 errors',
        }),
        screenshot_path: shotOk ? artifacts.screenshotRel : undefined,
      });
    } else if (deducted > 1000 || createdTransferIds.size > 1) {
      const shotOk = await captureAnnotatedScreenshot(page, artifacts.screenshotAbs, {
        selector: '#current-balance',
        title: `Idempotency broken: ${createdTransferIds.size} transfers created (deducted ${deducted}c)`,
        traceId: traceCtx.traceId,
      });
      steps.push({
        persona: 'subway-tunnel',
        step_name: 'double_click_idempotent_transfer',
        status: 'failed',
        duration_ms: Date.now() - t1,
        endpoint: '/api/transfers',
        selector: '#transfer-submit',
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
        detail: `Double-click created ${createdTransferIds.size} transfers and deducted ${deducted}c`,
      });
      defects.push({
        persona: 'subway-tunnel',
        category: 'idempotency',
        severity: 'critical',
        title: 'Duplicate balance deduction on double-clicked transfer with Idempotency-Key',
        description: `Expected balance deduction of 1000 cents, but observed ${deducted} cents (${beforeBalance} -> ${afterData.balance_cents}). Idempotency-Key replay failed to deduplicate.`,
        endpoint: '/api/transfers',
        selector: '#transfer-submit',
        stack_trace: `IdempotencyViolation: double-click deducted ${deducted}c instead of 1000c`,
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
        repro_curl: buildCurlRepro({
          method: 'POST',
          url: `${targetUrl}/api/transfers`,
          headers: {
            Authorization: 'Bearer <TOKEN>',
            'Idempotency-Key': 'repro-idem-doubleclick',
            traceparent: traceCtx.traceparent,
          },
          body: { recipient: 'Metro Clearing Ltd', amount_cents: 1000, currency: 'CAD' },
        }),
        repro_playwright: buildPlaywrightRepro({
          targetUrl,
          path: '/transfers',
          selector: '#transfer-submit',
          actionNote: 'Double-click #transfer-submit and assert balance drops by 1000 cents only once',
        }),
        screenshot_path: shotOk ? artifacts.screenshotRel : undefined,
      });
    } else if (deducted !== 1000) {
      const shotOk = await captureAnnotatedScreenshot(page, artifacts.screenshotAbs, {
        selector: '#transfer-status',
        title: `Transfer failed to settle under mobile packet loss (deducted ${deducted}c)`,
        traceId: traceCtx.traceId,
      });
      steps.push({
        persona: 'subway-tunnel',
        step_name: 'double_click_idempotent_transfer',
        status: 'failed',
        duration_ms: Date.now() - t1,
        endpoint: '/api/transfers',
        selector: '#transfer-submit',
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
        detail: `Expected single 1000c deduction, observed ${deducted}c (status=${statusText})`,
      });
      defects.push({
        persona: 'subway-tunnel',
        category: 'reliability',
        severity: 'high',
        title: 'Transfer did not complete cleanly under 15% mobile packet loss',
        description: `Double-clicked 1000c transfer resulted in net deduction of ${deducted} cents (${beforeBalance} -> ${afterData.balance_cents}).`,
        endpoint: '/api/transfers',
        selector: '#transfer-submit',
        stack_trace: `TransferUnsettled: deducted=${deducted}c expected=1000c`,
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
        repro_curl: buildCurlRepro({
          method: 'POST',
          url: `${targetUrl}/api/transfers`,
          headers: {
            Authorization: 'Bearer <TOKEN>',
            'Idempotency-Key': 'repro-subway-001',
            traceparent: traceCtx.traceparent,
          },
          body: { recipient: 'Metro Clearing Ltd', amount_cents: 1000, currency: 'CAD' },
        }),
        repro_playwright: buildPlaywrightRepro({
          targetUrl,
          path: '/transfers',
          selector: '#transfer-submit',
          actionNote: 'Submit transfer under 15% packet loss and verify retry settles for 1000 cents',
        }),
        screenshot_path: shotOk ? artifacts.screenshotRel : undefined,
      });
    } else {
      steps.push({
        persona: 'subway-tunnel',
        step_name: 'double_click_idempotent_transfer',
        status: 'passed',
        duration_ms: Date.now() - t1,
        endpoint: '/api/transfers',
        selector: '#transfer-submit',
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
        detail: `Balance deducted cleanly (${deducted}c) with packet_loss_drops=${droppedCount}`,
      });
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const shotOk = await captureAnnotatedScreenshot(page, artifacts.screenshotAbs, {
      title: `Subway-tunnel unhandled error: ${msg}`,
      traceId: traceCtx.traceId,
    });
    steps.push({
      persona: 'subway-tunnel',
      step_name: 'subway_tunnel_execution',
      status: 'failed',
      duration_ms: Date.now() - bundle.startMs,
      endpoint: '/transfers',
      trace_id: traceCtx.traceId,
      traceparent: traceCtx.traceparent,
      detail: msg,
    });
    defects.push({
      persona: 'subway-tunnel',
      category: 'reliability',
      severity: 'high',
      title: 'Mobile packet-loss flow failed unexpectedly',
      description: msg,
      endpoint: '/transfers',
      selector: '#transfer-form',
      stack_trace: err instanceof Error && err.stack ? err.stack : msg,
      trace_id: traceCtx.traceId,
      traceparent: traceCtx.traceparent,
      repro_curl: buildCurlRepro({ method: 'GET', url: `${targetUrl}/transfers` }),
      repro_playwright: buildPlaywrightRepro({
        targetUrl,
        path: '/transfers',
        actionNote: 'Emulate 15% packet loss + offline drop on /transfers',
      }),
      screenshot_path: shotOk ? artifacts.screenshotRel : undefined,
    });
  } finally {
    detachRoute?.();
  }

  return finalizePersonaContext(bundle);
}
