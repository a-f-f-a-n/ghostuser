import type { Browser } from 'playwright';
import { captureAnnotatedScreenshot, screenshotPathForIndex } from '../artifacts';
import { attachPacketLossRoute, enableCdpNetworkAndCpuChaos } from '../cdp-chaos';
import { buildCurlRepro, buildPlaywrightRepro } from '../repro';
import type { PersonaRunResult, ReplayManifest } from '../types';
import { createPersonaContext, finalizePersonaContext, loginAsAlice } from './shared';

const SERVER_500_TEXT_RE =
  /\(\s*500\s*\)|\b(?:http|status|error)\s*[:=]?\s*500\b|\b500\s+internal\s+server\s+error\b|\bserver\s+error\s*\(?\s*500\s*\)?/i;

export function statusTextIndicatesServer500(text: string): boolean {
  return SERVER_500_TEXT_RE.test(text);
}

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
    const latencyMs = opts.replayManifest?.network_fault_schedule?.cdp_latency_ms ?? 120;
    const cpuRate = opts.replayManifest?.network_fault_schedule?.cdp_cpu_rate ?? 2;
    const lossProbability = opts.replayManifest?.network_fault_schedule?.loss_probability ?? 0.15;
    const maxJitterMs =
      opts.replayManifest?.network_fault_schedule?.max_jitter_ms ?? (opts.mode === 'canary' ? 400 : 2000);
    bundle.cdpConfig = { latencyMs, cpuRate, lossProbability, maxJitterMs };

    await enableCdpNetworkAndCpuChaos(context, page, { latencyMs, cpuRate });
    const auth = await loginAsAlice(bundle);

    const t0 = Date.now();
    await page.goto(`${targetUrl}${profile.routes.transfers}`, { waitUntil: 'domcontentloaded' });
    const beforeRes = await page.request.get(`${targetUrl}${profile.routes.apiTransfers}`, {
      headers: { Authorization: `Bearer ${auth.token}`, traceparent: traceCtx.traceparent },
    });
    if (!beforeRes.ok()) {
      throw new Error(`GET ${profile.routes.apiTransfers} returned ${beforeRes.status()}`);
    }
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
        replaySchedule: opts.replayManifest?.network_fault_schedule?.events,
        startTimeMs: bundle.startMs,
      },
      () => {
        droppedCount += 1;
        bundle.recordSyntheticNetworkDrop();
      },
    );

    const server500Responses: string[] = [];
    const createdTransferIds = new Set<string>();
    let settledTransferPosts = 0;
    const isTransferPost = (reqUrl: string, method: string): boolean => {
      if (method !== 'POST') return false;
      try {
        return new URL(reqUrl).pathname === profile.routes.apiTransfers;
      } catch {
        return reqUrl.includes(profile.routes.apiTransfers);
      }
    };
    page.on('response', async (res) => {
      if (isTransferPost(res.url(), res.request().method())) {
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

    const expectedAmount = profile.testData.transferAmountCents;
    const recipient = profile.testData.transferRecipient;
    const currency = profile.locale.currency;
    const statusSel = profile.selectors.transferStatus;

    // Double-click transfer submit to test idempotency under jitter/packet loss
    const t1 = Date.now();
    await page.fill(profile.selectors.transferRecipient, recipient);
    await page.fill(profile.selectors.transferAmount, String(expectedAmount));
    if ((await page.locator('#tx-memo').count()) > 0) {
      await page.fill('#tx-memo', 'Subway tunnel mobile transfer');
    }

    await page.click(profile.selectors.transferSubmit);
    await page.click(profile.selectors.transferSubmit);

    // Wait until both double-click submissions (and any automatic retry after packet drop) settle
    const deadline = Date.now() + 9000;
    while (settledTransferPosts < 2 && Date.now() < deadline) {
      await page.waitForTimeout(100);
    }
    await page.waitForFunction(
      (sel) => {
        const el = document.querySelector(sel);
        return Boolean(el && el.textContent && el.textContent.trim().length > 0);
      },
      statusSel,
      { timeout: 6000 },
    );
    await page.waitForTimeout(150);
    const statusText = (await page.locator(statusSel).textContent()) ?? '';

    // Emulate mid-flight offline/online drop & recovery + Back/Refresh resilience check
    bundle.setSyntheticOffline(true);
    try {
      await context.setOffline(true);
      await page.waitForTimeout(180);
    } finally {
      await context.setOffline(false).catch(() => {});
      bundle.setSyntheticOffline(false);
    }

    await page.goto(`${targetUrl}${profile.routes.dashboard}`, { waitUntil: 'domcontentloaded' });
    await page.goBack({ waitUntil: 'domcontentloaded' });
    await page.reload({ waitUntil: 'domcontentloaded' });

    const afterRes = await page.request.get(`${targetUrl}${profile.routes.apiTransfers}`, {
      headers: { Authorization: `Bearer ${auth.token}`, traceparent: traceCtx.traceparent },
    });
    if (!afterRes.ok()) {
      throw new Error(`GET ${profile.routes.apiTransfers} returned ${afterRes.status()}`);
    }
    const afterData = (await afterRes.json()) as { balance_cents: number };
    const deducted = beforeBalance - afterData.balance_cents;

    const has500 = server500Responses.length > 0 || statusTextIndicatesServer500(statusText);
    const idempotencyViolated = deducted > expectedAmount || createdTransferIds.size > 1;
    const transferUnsettled = !has500 && !idempotencyViolated && deducted !== expectedAmount;

    if (has500 || idempotencyViolated || transferUnsettled) {
      const failureDetails: string[] = [];
      if (has500) {
        failureDetails.push(`Server returned 500 under mobile retry (${server500Responses.join(', ')})`);
        const shot = screenshotPathForIndex(artifacts, defects.length);
        const shotOk = await captureAnnotatedScreenshot(page, shot.abs, {
          selector: statusSel,
          title: 'HTTP 500 during mobile packet-loss transfer',
          traceId: traceCtx.traceId,
        });
        defects.push({
          code: 'RELIABILITY_MOBILE_HTTP_500',
          persona: 'subway-tunnel',
          category: 'reliability',
          severity: 'critical',
          title: `Transient HTTP 500 on POST ${profile.routes.apiTransfers} during mobile retry`,
          description: `Transfer submission hit HTTP 500 under 15% packet loss / offline drop (${droppedCount} dropped packets).`,
          endpoint: profile.routes.apiTransfers,
          selector: profile.selectors.transferSubmit,
          stack_trace: `HTTP 500 Internal Server Error at POST ${profile.routes.apiTransfers}`,
          evidence: { dropped_packets: droppedCount, server_500_responses: server500Responses },
          trace_id: traceCtx.traceId,
          traceparent: traceCtx.traceparent,
          repro_curl: buildCurlRepro({
            method: 'POST',
            url: `${targetUrl}${profile.routes.apiTransfers}`,
            headers: {
              Authorization: 'Bearer <TOKEN>',
              'Idempotency-Key': 'repro-subway-001',
              traceparent: traceCtx.traceparent,
            },
            body: { recipient, amount_cents: expectedAmount, currency },
          }),
          repro_playwright: buildPlaywrightRepro({
            targetUrl,
            path: profile.routes.transfers,
            selector: profile.selectors.transferSubmit,
            actionNote: `Double-click ${profile.selectors.transferSubmit} under 15% packet loss and verify zero 500 errors`,
          }),
          screenshot_path: shotOk ? shot.rel : undefined,
        });
      }

      if (idempotencyViolated) {
        failureDetails.push(
          `Double-click created ${createdTransferIds.size} transfers and deducted ${deducted}c (expected ${expectedAmount}c)`,
        );
        const shot = screenshotPathForIndex(artifacts, defects.length);
        const shotOk = await captureAnnotatedScreenshot(page, shot.abs, {
          selector: profile.selectors.currentBalance,
          title: `Idempotency broken: ${createdTransferIds.size} transfers created (deducted ${deducted}c)`,
          traceId: traceCtx.traceId,
        });
        defects.push({
          code: 'IDEMPOTENCY_DUPLICATE_DEBIT',
          persona: 'subway-tunnel',
          category: 'idempotency',
          severity: 'critical',
          title: 'Duplicate balance deduction on double-clicked transfer with Idempotency-Key',
          description: `Expected balance deduction of ${expectedAmount} cents, but observed ${deducted} cents (${beforeBalance} -> ${afterData.balance_cents}). Idempotency-Key replay failed to deduplicate.`,
          endpoint: profile.routes.apiTransfers,
          selector: profile.selectors.transferSubmit,
          stack_trace: `IdempotencyViolation: double-click deducted ${deducted}c instead of ${expectedAmount}c`,
          evidence: {
            expected_cents: expectedAmount,
            deducted_cents: deducted,
            created_transfer_count: createdTransferIds.size,
            dropped_packets: droppedCount,
          },
          trace_id: traceCtx.traceId,
          traceparent: traceCtx.traceparent,
          repro_curl: buildCurlRepro({
            method: 'POST',
            url: `${targetUrl}${profile.routes.apiTransfers}`,
            headers: {
              Authorization: 'Bearer <TOKEN>',
              'Idempotency-Key': 'repro-idem-doubleclick',
              traceparent: traceCtx.traceparent,
            },
            body: { recipient, amount_cents: expectedAmount, currency },
          }),
          repro_playwright: buildPlaywrightRepro({
            targetUrl,
            path: profile.routes.transfers,
            selector: profile.selectors.transferSubmit,
            actionNote: `Double-click ${profile.selectors.transferSubmit} and assert balance drops by ${expectedAmount} cents only once`,
          }),
          screenshot_path: shotOk ? shot.rel : undefined,
        });
      }

      if (transferUnsettled) {
        failureDetails.push(
          `Expected single ${expectedAmount}c deduction, observed ${deducted}c (status=${statusText})`,
        );
        const shot = screenshotPathForIndex(artifacts, defects.length);
        const shotOk = await captureAnnotatedScreenshot(page, shot.abs, {
          selector: statusSel,
          title: `Transfer failed to settle under mobile packet loss (deducted ${deducted}c)`,
          traceId: traceCtx.traceId,
        });
        defects.push({
          code: 'RELIABILITY_TRANSFER_UNSETTLED',
          persona: 'subway-tunnel',
          category: 'reliability',
          severity: 'high',
          title: 'Transfer did not complete cleanly under 15% mobile packet loss',
          description: `Double-clicked ${expectedAmount}c transfer resulted in net deduction of ${deducted} cents (${beforeBalance} -> ${afterData.balance_cents}).`,
          endpoint: profile.routes.apiTransfers,
          selector: profile.selectors.transferSubmit,
          stack_trace: `TransferUnsettled: deducted=${deducted}c expected=${expectedAmount}c`,
          evidence: {
            expected_cents: expectedAmount,
            deducted_cents: deducted,
            dropped_packets: droppedCount,
          },
          trace_id: traceCtx.traceId,
          traceparent: traceCtx.traceparent,
          repro_curl: buildCurlRepro({
            method: 'POST',
            url: `${targetUrl}${profile.routes.apiTransfers}`,
            headers: {
              Authorization: 'Bearer <TOKEN>',
              'Idempotency-Key': 'repro-subway-001',
              traceparent: traceCtx.traceparent,
            },
            body: { recipient, amount_cents: expectedAmount, currency },
          }),
          repro_playwright: buildPlaywrightRepro({
            targetUrl,
            path: profile.routes.transfers,
            selector: profile.selectors.transferSubmit,
            actionNote: `Submit transfer under 15% packet loss and verify retry settles for ${expectedAmount} cents`,
          }),
          screenshot_path: shotOk ? shot.rel : undefined,
        });
      }

      steps.push({
        persona: 'subway-tunnel',
        step_name: 'double_click_idempotent_transfer',
        status: 'failed',
        duration_ms: Date.now() - t1,
        endpoint: profile.routes.apiTransfers,
        selector: profile.selectors.transferSubmit,
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
        detail: failureDetails.join('; '),
      });
    } else {
      steps.push({
        persona: 'subway-tunnel',
        step_name: 'double_click_idempotent_transfer',
        status: 'passed',
        duration_ms: Date.now() - t1,
        endpoint: profile.routes.apiTransfers,
        selector: profile.selectors.transferSubmit,
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
        detail: `Balance deducted cleanly (${deducted}c) with packet_loss_drops=${droppedCount}`,
      });
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const shot = screenshotPathForIndex(artifacts, defects.length);
    const shotOk = await captureAnnotatedScreenshot(page, shot.abs, {
      title: `Subway-tunnel unhandled error: ${msg}`,
      traceId: traceCtx.traceId,
    });
    steps.push({
      persona: 'subway-tunnel',
      step_name: 'subway_tunnel_execution',
      status: 'failed',
      duration_ms: Date.now() - bundle.startMs,
      endpoint: profile.routes.transfers,
      trace_id: traceCtx.traceId,
      traceparent: traceCtx.traceparent,
      detail: msg,
    });
    defects.push({
      code: 'SUBWAY_PERSONA_ERROR',
      persona: 'subway-tunnel',
      category: 'reliability',
      severity: 'high',
      title: 'Mobile packet-loss flow failed unexpectedly',
      description: msg,
      endpoint: profile.routes.transfers,
      selector: profile.selectors.transferForm,
      stack_trace: err instanceof Error && err.stack ? err.stack : msg,
      evidence: { error: msg },
      trace_id: traceCtx.traceId,
      traceparent: traceCtx.traceparent,
      repro_curl: buildCurlRepro({ method: 'GET', url: `${targetUrl}${profile.routes.transfers}` }),
      repro_playwright: buildPlaywrightRepro({
        targetUrl,
        path: profile.routes.transfers,
        actionNote: `Emulate 15% packet loss + offline drop on ${profile.routes.transfers}`,
      }),
      screenshot_path: shotOk ? shot.rel : undefined,
    });
  } finally {
    detachRoute?.();
  }

  return finalizePersonaContext(bundle);
}
