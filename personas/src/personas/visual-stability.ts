import type { Browser } from 'playwright';
import { captureAnnotatedScreenshot, screenshotPathForIndex } from '../artifacts';
import { buildCurlRepro, buildPlaywrightRepro } from '../repro';
import type { PersonaRunResult, ReplayManifest, WebVitals } from '../types';
import { collectWebVitals, inspectLayoutAndImages } from '../vitals';
import { createPersonaContext, finalizePersonaContext, loginAsAlice } from './shared';

export async function runVisualStabilityPersona(opts: {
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
    persona: 'visual-stability',
    runId: opts.runId,
    targetUrl: opts.targetUrl,
    artifactsDir: opts.artifactsDir,
    parentTraceparent: opts.parentTraceparent,
    viewport: { width: 1440, height: 900 },
    seed: opts.seed,
    recordReplay: opts.recordReplay,
    replayManifest: opts.replayManifest,
  });

  const { page, targetUrl, profile, traceCtx, steps, defects, artifacts } = bundle;
  let maxVitals: WebVitals = {
    lcp_ms: 0,
    cls: 0,
    inp_ms: 0,
    lcp_observed: false,
    cls_observed: false,
    inp_observed: false,
  };
  const uniqueBrokenImages = new Set<string>();

  try {
    await loginAsAlice(bundle);

    const viewports = [
      { name: 'desktop_1440', width: 1440, height: 900 },
      { name: 'mobile_360', width: 360, height: 800 },
    ];

    for (const vp of viewports) {
      const tStep = Date.now();
      await page.setViewportSize({ width: vp.width, height: vp.height });
      await page.goto(`${targetUrl}${profile.routes.dashboard}`, { waitUntil: 'load' });
      // Allow delayed layout-shift banners or async promises to settle
      await page.waitForTimeout(350);
      // Trigger a real non-navigating pointer click so Event Timing records interactionId for INP
      await page
        .locator('h1')
        .first()
        .click({ timeout: 2000, position: { x: 4, y: 4 } })
        .catch(async () => {
          await page
            .locator('main')
            .first()
            .click({ timeout: 2000, position: { x: 4, y: 4 } })
            .catch(() => {});
        });
      // Wait two animation frames so Event Timing entries flush before reading INP
      await page
        .evaluate(
          () =>
            new Promise<void>((resolve) =>
              requestAnimationFrame(() => requestAnimationFrame(() => resolve())),
            ),
        )
        .catch(() => {});

      const vitals = await collectWebVitals(page);
      maxVitals = {
        lcp_ms: Math.max(maxVitals.lcp_ms, vitals.lcp_ms),
        cls: Math.max(maxVitals.cls, vitals.cls),
        inp_ms: Math.max(maxVitals.inp_ms, vitals.inp_ms),
        lcp_observed: Boolean(maxVitals.lcp_observed || vitals.lcp_observed),
        cls_observed: Boolean(maxVitals.cls_observed || vitals.cls_observed),
        inp_observed: Boolean(maxVitals.inp_observed || vitals.inp_observed),
      };

      const { overflowPx, brokenImages } = await inspectLayoutAndImages(page);
      for (const src of brokenImages) {
        uniqueBrokenImages.add(src);
      }

      const stepFailed =
        overflowPx > 2 ||
        brokenImages.length > 0 ||
        vitals.cls > 0.1 ||
        vitals.lcp_ms > 2500 ||
        vitals.inp_ms > 200;

      steps.push({
        persona: 'visual-stability',
        step_name: `audit_viewport_${vp.name}`,
        status: stepFailed ? 'failed' : 'passed',
        duration_ms: Date.now() - tStep,
        endpoint: profile.routes.dashboard,
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
        detail: `LCP=${vitals.lcp_ms}ms CLS=${vitals.cls} INP=${vitals.inp_ms}ms overflow=${overflowPx}px brokenImgs=${brokenImages.length}`,
      });

      if (overflowPx > 2) {
        const shot = screenshotPathForIndex(artifacts, defects.length);
        const shotOk = await captureAnnotatedScreenshot(page, shot.abs, {
          selector: '#chaos-overflow-box',
          title: `Horizontal layout overflow (${overflowPx}px) at ${vp.width}px viewport`,
          traceId: traceCtx.traceId,
        });
        defects.push({
          code: 'VISUAL_HORIZONTAL_OVERFLOW',
          persona: 'visual-stability',
          category: 'visual_stability',
          severity: 'high',
          title: 'Horizontal layout overflow detected',
          description: `documentElement.scrollWidth exceeded clientWidth by ${overflowPx}px on ${profile.routes.dashboard} at ${vp.width}x${vp.height}.`,
          endpoint: profile.routes.dashboard,
          selector: '#chaos-overflow-box',
          stack_trace: `LayoutOverflow(${vp.width}px): overflowPx=${overflowPx}`,
          evidence: {
            overflow_px: overflowPx,
            viewport_width: vp.width,
            viewport_height: vp.height,
            viewport_name: vp.name,
          },
          trace_id: traceCtx.traceId,
          traceparent: traceCtx.traceparent,
          repro_curl: buildCurlRepro({ method: 'GET', url: `${targetUrl}${profile.routes.dashboard}` }),
          repro_playwright: buildPlaywrightRepro({
            targetUrl,
            path: profile.routes.dashboard,
            actionNote: `Set viewport ${vp.width}x${vp.height} and check scrollWidth <= clientWidth`,
          }),
          screenshot_path: shotOk ? shot.rel : undefined,
        });
      }

      if (brokenImages.length > 0) {
        const escapedSrc = brokenImages[0].replace(/\\/g, '\\\\').replace(/"/g, '\\"');
        const imgSel = `img[src="${escapedSrc}"]`;
        let brokenUrl = `${targetUrl}${profile.routes.dashboard}`;
        try {
          brokenUrl = new URL(brokenImages[0], targetUrl).toString();
        } catch {
          // fallback to dashboard URL
        }
        const shot = screenshotPathForIndex(artifacts, defects.length);
        const shotOk = await captureAnnotatedScreenshot(page, shot.abs, {
          selector: imgSel,
          title: `Broken image asset(s): ${brokenImages.join(', ')}`,
          traceId: traceCtx.traceId,
        });
        defects.push({
          code: 'VISUAL_BROKEN_IMAGE',
          persona: 'visual-stability',
          category: 'visual_stability',
          severity: 'high',
          title: 'Broken image / 404 asset detected',
          description: `Found ${brokenImages.length} broken image(s) with naturalWidth === 0: ${brokenImages.join(', ')}`,
          endpoint: profile.routes.dashboard,
          selector: imgSel,
          stack_trace: `BrokenAssetError: ${brokenImages.join(', ')}`,
          evidence: {
            broken_images: brokenImages,
            count: brokenImages.length,
            viewport_name: vp.name,
          },
          trace_id: traceCtx.traceId,
          traceparent: traceCtx.traceparent,
          repro_curl: buildCurlRepro({ method: 'GET', url: brokenUrl }),
          repro_playwright: buildPlaywrightRepro({
            targetUrl,
            path: profile.routes.dashboard,
            selector: imgSel,
            actionNote: 'Verify all <img> elements load with naturalWidth > 0',
          }),
          screenshot_path: shotOk ? shot.rel : undefined,
        });
      }

      if (vitals.cls > 0.1) {
        const shot = screenshotPathForIndex(artifacts, defects.length);
        const shotOk = await captureAnnotatedScreenshot(page, shot.abs, {
          selector: '#chaos-cls-banner',
          title: `Core Web Vitals CLS threshold breach (${vitals.cls} > 0.10)`,
          traceId: traceCtx.traceId,
        });
        defects.push({
          code: 'VISUAL_CLS_BUDGET_EXCEEDED',
          persona: 'visual-stability',
          category: 'visual_stability',
          severity: 'high',
          title: 'Cumulative Layout Shift exceeds 0.10 budget',
          description: `CLS measured ${vitals.cls} on ${profile.routes.dashboard} (${vp.name}) due to unsized/late-injected DOM elements.`,
          endpoint: profile.routes.dashboard,
          selector: '#chaos-cls-banner',
          stack_trace: `WebVitalsCLSExceeded: cls=${vitals.cls} > 0.10`,
          evidence: { cls: vitals.cls, budget: 0.1, viewport_name: vp.name },
          trace_id: traceCtx.traceId,
          traceparent: traceCtx.traceparent,
          repro_curl: buildCurlRepro({ method: 'GET', url: `${targetUrl}${profile.routes.dashboard}` }),
          repro_playwright: buildPlaywrightRepro({
            targetUrl,
            path: profile.routes.dashboard,
            actionNote: 'Observe layout-shift PerformanceObserver and assert CLS <= 0.10',
          }),
          screenshot_path: shotOk ? shot.rel : undefined,
        });
      }

      if (vitals.lcp_ms > 2500) {
        defects.push({
          code: 'PERF_LCP_BUDGET_EXCEEDED',
          persona: 'visual-stability',
          category: 'performance',
          severity: 'medium',
          title: 'Largest Contentful Paint exceeds 2500ms budget',
          description: `LCP measured ${vitals.lcp_ms}ms on ${profile.routes.dashboard} (${vp.name}).`,
          endpoint: profile.routes.dashboard,
          selector: 'main',
          stack_trace: `WebVitalsLCPExceeded: lcp_ms=${vitals.lcp_ms} > 2500`,
          evidence: { lcp_ms: vitals.lcp_ms, budget_ms: 2500, viewport_name: vp.name },
          trace_id: traceCtx.traceId,
          traceparent: traceCtx.traceparent,
          repro_curl: buildCurlRepro({ method: 'GET', url: `${targetUrl}${profile.routes.dashboard}` }),
          repro_playwright: buildPlaywrightRepro({
            targetUrl,
            path: profile.routes.dashboard,
            actionNote: 'Measure LCP via PerformanceObserver and assert <= 2500ms',
          }),
        });
      }

      if (vitals.inp_ms > 200) {
        const shot = screenshotPathForIndex(artifacts, defects.length);
        const shotOk = await captureAnnotatedScreenshot(page, shot.abs, {
          selector: 'main',
          title: `Core Web Vitals INP threshold breach (${vitals.inp_ms}ms > 200ms)`,
          traceId: traceCtx.traceId,
        });
        defects.push({
          code: 'PERF_INP_BUDGET_EXCEEDED',
          persona: 'visual-stability',
          category: 'performance',
          severity: 'high',
          title: 'Interaction to Next Paint exceeds 200ms budget',
          description: `INP measured ${vitals.inp_ms}ms on ${profile.routes.dashboard} (${vp.name}).`,
          endpoint: profile.routes.dashboard,
          selector: 'main',
          stack_trace: `WebVitalsINPExceeded: inp_ms=${vitals.inp_ms} > 200`,
          evidence: { inp_ms: vitals.inp_ms, budget_ms: 200, viewport_name: vp.name },
          trace_id: traceCtx.traceId,
          traceparent: traceCtx.traceparent,
          repro_curl: buildCurlRepro({ method: 'GET', url: `${targetUrl}${profile.routes.dashboard}` }),
          repro_playwright: buildPlaywrightRepro({
            targetUrl,
            path: profile.routes.dashboard,
            actionNote: 'Measure INP via Event Timing observer and assert <= 200ms',
          }),
          screenshot_path: shotOk ? shot.rel : undefined,
        });
      }
    }

    // Check console errors, unhandled promise rejections, and failed asset requests across navigations
    const tConsole = Date.now();
    if (bundle.consoleRecords.length > 0 || bundle.failedAssetUrls.length > 0) {
      const shot = screenshotPathForIndex(artifacts, defects.length);
      const shotOk = await captureAnnotatedScreenshot(page, shot.abs, {
        title: `${bundle.consoleRecords.length} console/pageerror(s), ${bundle.failedAssetUrls.length} failed assets`,
        traceId: traceCtx.traceId,
      });
      steps.push({
        persona: 'visual-stability',
        step_name: 'console_and_asset_health',
        status: 'failed',
        duration_ms: Date.now() - tConsole,
        endpoint: profile.routes.dashboard,
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
        detail: `${bundle.consoleRecords.length} runtime console/page errors; ${bundle.failedAssetUrls.length} HTTP>=400 assets`,
      });

      if (bundle.consoleRecords.length > 0) {
        const firstErr = bundle.consoleRecords[0];
        defects.push({
          code: 'VISUAL_RUNTIME_CONSOLE_ERROR',
          persona: 'visual-stability',
          category: 'visual_stability',
          severity: 'high',
          title: `Uncaught runtime ${firstErr.type} on ${profile.routes.dashboard}`,
          description: `Captured ${bundle.consoleRecords.length} browser error(s): ${bundle.consoleRecords.map((r) => `[${r.type}] ${r.text}`).join(' | ')}`,
          endpoint: profile.routes.dashboard,
          selector: 'body',
          stack_trace: `BrowserRuntimeError(${firstErr.type}): ${firstErr.text}`,
          evidence: { count: bundle.consoleRecords.length, first_type: firstErr.type },
          trace_id: traceCtx.traceId,
          traceparent: traceCtx.traceparent,
          repro_curl: buildCurlRepro({ method: 'GET', url: `${targetUrl}${profile.routes.dashboard}` }),
          repro_playwright: buildPlaywrightRepro({
            targetUrl,
            path: profile.routes.dashboard,
            actionNote: 'Listen to page.on("console") and page.on("pageerror") and assert 0 errors',
          }),
          screenshot_path: shotOk ? shot.rel : undefined,
        });
      }

      if (bundle.failedAssetUrls.length > 0) {
        const firstAsset = bundle.failedAssetUrls[0];
        defects.push({
          code: 'VISUAL_FAILED_ASSET_REQUEST',
          persona: 'visual-stability',
          category: 'visual_stability',
          severity: 'high',
          title: `Failed static/asset request returned HTTP >= 400 on ${profile.routes.dashboard}`,
          description: `Observed ${bundle.failedAssetUrls.length} failed asset request(s): ${bundle.failedAssetUrls.join(', ')}`,
          endpoint: profile.routes.dashboard,
          selector: 'body',
          stack_trace: `FailedAssetRequest: ${bundle.failedAssetUrls.join(' | ')}`,
          evidence: { failed_asset_urls: bundle.failedAssetUrls, count: bundle.failedAssetUrls.length },
          trace_id: traceCtx.traceId,
          traceparent: traceCtx.traceparent,
          repro_curl: buildCurlRepro({
            method: 'GET',
            url: firstAsset.replace(/^\d{3}\s+/, ''),
          }),
          repro_playwright: buildPlaywrightRepro({
            targetUrl,
            path: profile.routes.dashboard,
            actionNote: 'Inspect failed asset network requests (status >= 400) and verify 200 OK',
          }),
          screenshot_path: shotOk ? shot.rel : undefined,
        });
      }
    } else {
      steps.push({
        persona: 'visual-stability',
        step_name: 'console_and_asset_health',
        status: 'passed',
        duration_ms: Date.now() - tConsole,
        endpoint: profile.routes.dashboard,
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
      });
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const shot = screenshotPathForIndex(artifacts, defects.length);
    const shotOk = await captureAnnotatedScreenshot(page, shot.abs, {
      title: `Visual-stability unhandled error: ${msg}`,
      traceId: traceCtx.traceId,
    });
    steps.push({
      persona: 'visual-stability',
      step_name: 'visual_stability_execution',
      status: 'failed',
      duration_ms: Date.now() - bundle.startMs,
      trace_id: traceCtx.traceId,
      traceparent: traceCtx.traceparent,
      detail: msg,
    });
    defects.push({
      code: 'VISUAL_PERSONA_ERROR',
      persona: 'visual-stability',
      category: 'visual_stability',
      severity: 'high',
      title: 'Visual Stability & Asset-Health persona failed unexpectedly',
      description: msg,
      endpoint: profile.routes.dashboard,
      selector: 'main',
      stack_trace: err instanceof Error && err.stack ? err.stack : msg,
      evidence: { error: msg },
      trace_id: traceCtx.traceId,
      traceparent: traceCtx.traceparent,
      repro_curl: buildCurlRepro({ method: 'GET', url: `${targetUrl}${profile.routes.dashboard}` }),
      repro_playwright: buildPlaywrightRepro({
        targetUrl,
        path: profile.routes.dashboard,
        actionNote: 'Run Core Web Vitals, layout overflow, and asset health audit',
      }),
      screenshot_path: shotOk ? shot.rel : undefined,
    });
  }

  return finalizePersonaContext(bundle, {
    vitals: maxVitals,
    brokenAssets: Math.max(uniqueBrokenImages.size, bundle.failedAssetUrls.length),
  });
}
