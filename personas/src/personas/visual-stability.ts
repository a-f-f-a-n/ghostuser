import type { Browser } from 'playwright';
import { captureAnnotatedScreenshot } from '../artifacts';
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
  let maxVitals: WebVitals = { lcp_ms: 0, cls: 0, inp_ms: 0 };
  let totalBrokenImages = 0;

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
      // Trigger a real interaction so INP observer can measure response latency
      await page.locator(`a[href="${profile.routes.orders}"]`).first().focus();

      const vitals = await collectWebVitals(page);
      maxVitals = {
        lcp_ms: Math.max(maxVitals.lcp_ms, vitals.lcp_ms),
        cls: Math.max(maxVitals.cls, vitals.cls),
        inp_ms: Math.max(maxVitals.inp_ms, vitals.inp_ms),
      };

      const { overflowPx, brokenImages } = await inspectLayoutAndImages(page);
      totalBrokenImages += brokenImages.length;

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
        endpoint: '/dashboard',
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
        detail: `LCP=${vitals.lcp_ms}ms CLS=${vitals.cls} INP=${vitals.inp_ms}ms overflow=${overflowPx}px brokenImgs=${brokenImages.length}`,
      });

      if (overflowPx > 2) {
        const shotOk = await captureAnnotatedScreenshot(page, artifacts.screenshotAbs, {
          selector: '#chaos-overflow-box',
          title: `Horizontal layout overflow (${overflowPx}px) at ${vp.width}px viewport`,
          traceId: traceCtx.traceId,
        });
        defects.push({
          persona: 'visual-stability',
          category: 'visual_stability',
          severity: 'high',
          title: `Horizontal layout overflow (${overflowPx}px) at ${vp.width}px width`,
          description: `documentElement.scrollWidth exceeded clientWidth by ${overflowPx}px on /dashboard at ${vp.width}x${vp.height}.`,
          endpoint: '/dashboard',
          selector: '#chaos-overflow-box',
          stack_trace: `LayoutOverflow(${vp.width}px): overflowPx=${overflowPx}`,
          trace_id: traceCtx.traceId,
          traceparent: traceCtx.traceparent,
          repro_curl: buildCurlRepro({ method: 'GET', url: `${targetUrl}/dashboard` }),
          repro_playwright: buildPlaywrightRepro({
            targetUrl,
            path: '/dashboard',
            actionNote: `Set viewport ${vp.width}x${vp.height} and check scrollWidth <= clientWidth`,
          }),
          screenshot_path: shotOk ? artifacts.screenshotRel : undefined,
        });
      }

      if (brokenImages.length > 0) {
        const shotOk = await captureAnnotatedScreenshot(page, artifacts.screenshotAbs, {
          selector: `img[src="${brokenImages[0]}"]`,
          title: `Broken image asset(s): ${brokenImages.join(', ')}`,
          traceId: traceCtx.traceId,
        });
        defects.push({
          persona: 'visual-stability',
          category: 'visual_stability',
          severity: 'high',
          title: `Broken image / 404 asset detected: ${brokenImages[0]}`,
          description: `Found ${brokenImages.length} broken image(s) with naturalWidth === 0: ${brokenImages.join(', ')}`,
          endpoint: '/dashboard',
          selector: `img[src="${brokenImages[0]}"]`,
          stack_trace: `BrokenAssetError: ${brokenImages.join(', ')}`,
          trace_id: traceCtx.traceId,
          traceparent: traceCtx.traceparent,
          repro_curl: buildCurlRepro({ method: 'GET', url: `${targetUrl}${brokenImages[0]}` }),
          repro_playwright: buildPlaywrightRepro({
            targetUrl,
            path: '/dashboard',
            selector: `img[src="${brokenImages[0]}"]`,
            actionNote: 'Verify all <img> elements load with naturalWidth > 0',
          }),
          screenshot_path: shotOk ? artifacts.screenshotRel : undefined,
        });
      }

      if (vitals.cls > 0.1) {
        const shotOk = await captureAnnotatedScreenshot(page, artifacts.screenshotAbs, {
          selector: '#chaos-cls-banner',
          title: `Core Web Vitals CLS threshold breach (${vitals.cls} > 0.10)`,
          traceId: traceCtx.traceId,
        });
        defects.push({
          persona: 'visual-stability',
          category: 'visual_stability',
          severity: 'high',
          title: `Cumulative Layout Shift (CLS=${vitals.cls}) exceeds 0.10 budget`,
          description: `CLS measured ${vitals.cls} on /dashboard (${vp.name}) due to unsized/late-injected DOM elements.`,
          endpoint: '/dashboard',
          selector: '#chaos-cls-banner',
          stack_trace: `WebVitalsCLSExceeded: cls=${vitals.cls} > 0.10`,
          trace_id: traceCtx.traceId,
          traceparent: traceCtx.traceparent,
          repro_curl: buildCurlRepro({ method: 'GET', url: `${targetUrl}/dashboard` }),
          repro_playwright: buildPlaywrightRepro({
            targetUrl,
            path: '/dashboard',
            actionNote: 'Observe layout-shift PerformanceObserver and assert CLS <= 0.10',
          }),
          screenshot_path: shotOk ? artifacts.screenshotRel : undefined,
        });
      }

      if (vitals.lcp_ms > 2500) {
        defects.push({
          persona: 'visual-stability',
          category: 'performance',
          severity: 'medium',
          title: `Largest Contentful Paint (LCP=${vitals.lcp_ms}ms) exceeds 2500ms budget`,
          description: `LCP measured ${vitals.lcp_ms}ms on /dashboard (${vp.name}).`,
          endpoint: '/dashboard',
          selector: 'main',
          stack_trace: `WebVitalsLCPExceeded: lcp_ms=${vitals.lcp_ms} > 2500`,
          trace_id: traceCtx.traceId,
          traceparent: traceCtx.traceparent,
          repro_curl: buildCurlRepro({ method: 'GET', url: `${targetUrl}/dashboard` }),
          repro_playwright: buildPlaywrightRepro({
            targetUrl,
            path: '/dashboard',
            actionNote: 'Measure LCP via PerformanceObserver and assert <= 2500ms',
          }),
        });
      }
    }

    // Check console errors and unhandled promise rejections collected across navigations
    const tConsole = Date.now();
    if (bundle.consoleRecords.length > 0 || bundle.failedAssetUrls.length > 0) {
      const shotOk = await captureAnnotatedScreenshot(page, artifacts.screenshotAbs, {
        title: `${bundle.consoleRecords.length} console/pageerror(s), ${bundle.failedAssetUrls.length} failed assets`,
        traceId: traceCtx.traceId,
      });
      steps.push({
        persona: 'visual-stability',
        step_name: 'console_and_asset_health',
        status: 'failed',
        duration_ms: Date.now() - tConsole,
        endpoint: '/dashboard',
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
        detail: `${bundle.consoleRecords.length} runtime console/page errors; ${bundle.failedAssetUrls.length} HTTP>=400 assets`,
      });

      if (bundle.consoleRecords.length > 0) {
        const firstErr = bundle.consoleRecords[0];
        defects.push({
          persona: 'visual-stability',
          category: 'visual_stability',
          severity: 'high',
          title: `Uncaught runtime ${firstErr.type} on /dashboard`,
          description: `Captured ${bundle.consoleRecords.length} browser error(s): ${bundle.consoleRecords.map((r) => `[${r.type}] ${r.text}`).join(' | ')}`,
          endpoint: '/dashboard',
          selector: 'body',
          stack_trace: `BrowserRuntimeError(${firstErr.type}): ${firstErr.text}`,
          trace_id: traceCtx.traceId,
          traceparent: traceCtx.traceparent,
          repro_curl: buildCurlRepro({ method: 'GET', url: `${targetUrl}/dashboard` }),
          repro_playwright: buildPlaywrightRepro({
            targetUrl,
            path: '/dashboard',
            actionNote: 'Listen to page.on("console") and page.on("pageerror") and assert 0 errors',
          }),
          screenshot_path: shotOk ? artifacts.screenshotRel : undefined,
        });
      }
    } else {
      steps.push({
        persona: 'visual-stability',
        step_name: 'console_and_asset_health',
        status: 'passed',
        duration_ms: Date.now() - tConsole,
        endpoint: '/dashboard',
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
      });
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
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
      persona: 'visual-stability',
      category: 'visual_stability',
      severity: 'high',
      title: 'Visual Stability & Asset-Health persona failed unexpectedly',
      description: msg,
      endpoint: '/dashboard',
      selector: 'main',
      stack_trace: err instanceof Error && err.stack ? err.stack : msg,
      trace_id: traceCtx.traceId,
      traceparent: traceCtx.traceparent,
      repro_curl: buildCurlRepro({ method: 'GET', url: `${targetUrl}/dashboard` }),
      repro_playwright: buildPlaywrightRepro({
        targetUrl,
        path: '/dashboard',
        actionNote: 'Run Core Web Vitals, layout overflow, and asset health audit',
      }),
    });
  }

  return finalizePersonaContext(bundle, {
    vitals: maxVitals,
    brokenAssets: Math.max(totalBrokenImages, bundle.failedAssetUrls.length),
  });
}
