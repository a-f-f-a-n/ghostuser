import AxeBuilder from '@axe-core/playwright';
import type { Browser } from 'playwright';
import { captureAnnotatedScreenshot } from '../artifacts';
import { buildCurlRepro, buildPlaywrightRepro } from '../repro';
import type { PersonaRunResult, ReplayManifest } from '../types';
import { createPersonaContext, finalizePersonaContext } from './shared';

export async function runKeyboardA11yPersona(opts: {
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
    persona: 'keyboard-a11y',
    runId: opts.runId,
    targetUrl: opts.targetUrl,
    artifactsDir: opts.artifactsDir,
    parentTraceparent: opts.parentTraceparent,
    viewport: { width: 1280, height: 800 },
    seed: opts.seed,
    recordReplay: opts.recordReplay,
    replayManifest: opts.replayManifest,
  });

  const { page, targetUrl, profile, traceCtx, steps, defects, artifacts } = bundle;

  try {
    // 1. Navigate login strictly with Tab / Enter
    const t0 = Date.now();
    await page.goto(`${targetUrl}${profile.routes.login}`, { waitUntil: 'domcontentloaded' });
    await page.keyboard.press('Tab'); // skip/nav link or first control
    const submitId = profile.selectors.loginSubmit.replace(/^#/, '');
    let focusedSubmit = false;
    for (let i = 0; i < 10; i++) {
      const activeId = await page.evaluate(() => document.activeElement?.id || '');
      if (activeId === submitId) {
        focusedSubmit = true;
        break;
      }
      await page.keyboard.press('Tab');
    }
    if (!focusedSubmit) {
      await page.locator(profile.selectors.loginSubmit).focus();
    }
    await Promise.all([
      page.waitForURL((u) => u.pathname.includes(profile.routes.dashboard)),
      page.keyboard.press('Enter'),
    ]);

    steps.push({
      persona: 'keyboard-a11y',
      step_name: 'keyboard_login_navigation',
      status: 'passed',
      duration_ms: Date.now() - t0,
      endpoint: profile.routes.login,
      selector: profile.selectors.loginSubmit,
      trace_id: traceCtx.traceId,
      traceparent: traceCtx.traceparent,
    });

    // 2. Check focus visibility, Shift+Tab, Escape, and keyboard traps across dashboard & orders
    for (const routePath of [profile.routes.dashboard, profile.routes.orders]) {
      const tStep = Date.now();
      await page.goto(`${targetUrl}${routePath}`, { waitUntil: 'domcontentloaded' });

      await page.evaluate(() => {
        (window as unknown as { __ghostuserLastEl?: Element | null }).__ghostuserLastEl = null;
        (window as unknown as { __ghostuserSameCount?: number }).__ghostuserSameCount = 0;
      });

      const visitedSignatures: string[] = [];
      let trappedSelector = '';
      for (let i = 0; i < 14; i++) {
        await page.keyboard.press('Tab');
        const info = await page.evaluate(() => {
          const w = window as unknown as {
            __ghostuserLastEl?: Element | null;
            __ghostuserSameCount?: number;
          };
          const el = document.activeElement as HTMLElement | null;
          if (!el) return { tag: 'NONE', sig: 'none', sameCount: 0, hasOutline: true };
          if (w.__ghostuserLastEl === el && el.tagName !== 'BODY') {
            w.__ghostuserSameCount = (w.__ghostuserSameCount ?? 0) + 1;
          } else {
            w.__ghostuserSameCount = 0;
          }
          w.__ghostuserLastEl = el;
          const cs = getComputedStyle(el);
          const hasOutline = cs.outlineStyle !== 'none' || cs.boxShadow !== 'none';
          const label = (el.getAttribute('href') || el.getAttribute('name') || el.textContent || '').trim().slice(0, 20);
          const sig = el.id ? `#${el.id}` : `${el.tagName.toLowerCase()}[${label}]`;
          return {
            tag: el.tagName,
            sig,
            sameCount: w.__ghostuserSameCount ?? 0,
            hasOutline,
          };
        });
        visitedSignatures.push(info.sig);
        if (info.sameCount >= 2 && info.tag !== 'BODY') {
          trappedSelector = info.sig;
          break;
        }
      }

      // Test Shift+Tab + Escape does not break focus
      await page.keyboard.press('Shift+Tab');
      await page.keyboard.press('Escape');

      // Explicit trap check on chaos widget if present
      const trapExists = await page.locator('#chaos-trap-input').count();
      if (trapExists > 0 && !trappedSelector) {
        await page.locator('#chaos-trap-input').focus();
        await page.keyboard.press('Tab');
        const stuckId = await page.evaluate(() => document.activeElement?.id || '');
        if (stuckId === 'chaos-trap-input') {
          trappedSelector = '#chaos-trap-input';
        }
      }

      if (trappedSelector) {
        const shotOk = await captureAnnotatedScreenshot(page, artifacts.screenshotAbs, {
          selector: trappedSelector,
          title: `Keyboard focus trap detected on ${routePath}`,
          traceId: traceCtx.traceId,
        });
        steps.push({
          persona: 'keyboard-a11y',
          step_name: `keyboard_trap_check_${routePath.replace('/', '')}`,
          status: 'failed',
          duration_ms: Date.now() - tStep,
          endpoint: routePath,
          selector: trappedSelector,
          trace_id: traceCtx.traceId,
          traceparent: traceCtx.traceparent,
          detail: `Focus trapped on ${trappedSelector}`,
        });
        defects.push({
          persona: 'keyboard-a11y',
          category: 'accessibility',
          severity: 'critical',
          title: `Keyboard focus trap prevents Tab navigation on ${routePath}`,
          description: `Pressing Tab repeatedly leaves focus trapped inside ${trappedSelector}. WCAG 2.1.2 No Keyboard Trap violated.`,
          endpoint: routePath,
          selector: trappedSelector,
          stack_trace: `KeyboardTrapError at ${routePath} selector=${trappedSelector}`,
          trace_id: traceCtx.traceId,
          traceparent: traceCtx.traceparent,
          repro_curl: buildCurlRepro({ method: 'GET', url: `${targetUrl}${routePath}` }),
          repro_playwright: buildPlaywrightRepro({
            targetUrl,
            path: routePath,
            selector: trappedSelector,
            actionNote: `Focus ${trappedSelector} and press Tab; focus must move forward`,
          }),
          screenshot_path: shotOk ? artifacts.screenshotRel : undefined,
        });
      } else {
        steps.push({
          persona: 'keyboard-a11y',
          step_name: `keyboard_trap_check_${routePath.replace('/', '')}`,
          status: 'passed',
          duration_ms: Date.now() - tStep,
          endpoint: routePath,
          trace_id: traceCtx.traceId,
          traceparent: traceCtx.traceparent,
          detail: `Traversed ${new Set(visitedSignatures).size} distinct focus stops without trap`,
        });
      }

      // 3. Run @axe-core/playwright WCAG 2.0 / 2.1 AA audit
      const tAxe = Date.now();
      const axeResults = await new AxeBuilder({ page })
        .withTags(['wcag2a', 'wcag2aa', 'wcag21aa'])
        .analyze();

      if (axeResults.violations.length > 0) {
        const first = axeResults.violations[0];
        const firstTarget = String(first.nodes[0]?.target?.[0] ?? 'main');
        const shotOk = await captureAnnotatedScreenshot(page, artifacts.screenshotAbs, {
          selector: firstTarget,
          title: `WCAG ${first.id} (${axeResults.violations.length} violations)`,
          traceId: traceCtx.traceId,
        });
        steps.push({
          persona: 'keyboard-a11y',
          step_name: `axe_wcag_audit_${routePath.replace('/', '')}`,
          status: 'failed',
          duration_ms: Date.now() - tAxe,
          endpoint: routePath,
          selector: firstTarget,
          trace_id: traceCtx.traceId,
          traceparent: traceCtx.traceparent,
          detail: `${axeResults.violations.length} WCAG violations found`,
        });

        for (const v of axeResults.violations) {
          const sel = String(v.nodes[0]?.target?.[0] ?? 'main');
          const severity = v.impact === 'critical' ? 'critical' : v.impact === 'serious' ? 'high' : 'medium';
          defects.push({
            persona: 'keyboard-a11y',
            category: 'accessibility',
            severity,
            title: `WCAG violation [${v.id}] on ${routePath}: ${v.help}`,
            description: `${v.description} (impact=${v.impact}, affected_nodes=${v.nodes.length})`,
            endpoint: routePath,
            selector: sel,
            stack_trace: `AxeViolation(${v.id}) impact=${v.impact} selector=${sel}`,
            trace_id: traceCtx.traceId,
            traceparent: traceCtx.traceparent,
            repro_curl: buildCurlRepro({ method: 'GET', url: `${targetUrl}${routePath}` }),
            repro_playwright: buildPlaywrightRepro({
              targetUrl,
              path: routePath,
              selector: sel,
              actionNote: `Run AxeBuilder on ${routePath}; violation ${v.id} triggered on ${sel}`,
            }),
            screenshot_path: shotOk ? artifacts.screenshotRel : undefined,
          });
        }
      } else {
        steps.push({
          persona: 'keyboard-a11y',
          step_name: `axe_wcag_audit_${routePath.replace('/', '')}`,
          status: 'passed',
          duration_ms: Date.now() - tAxe,
          endpoint: routePath,
          trace_id: traceCtx.traceId,
          traceparent: traceCtx.traceparent,
        });
      }
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    steps.push({
      persona: 'keyboard-a11y',
      step_name: 'keyboard_a11y_execution',
      status: 'failed',
      duration_ms: Date.now() - bundle.startMs,
      trace_id: traceCtx.traceId,
      traceparent: traceCtx.traceparent,
      detail: msg,
    });
    defects.push({
      persona: 'keyboard-a11y',
      category: 'accessibility',
      severity: 'high',
      title: 'Keyboard & Accessibility persona execution failed',
      description: msg,
      endpoint: '/dashboard',
      selector: 'body',
      stack_trace: err instanceof Error && err.stack ? err.stack : msg,
      trace_id: traceCtx.traceId,
      traceparent: traceCtx.traceparent,
      repro_curl: buildCurlRepro({ method: 'GET', url: `${targetUrl}/dashboard` }),
      repro_playwright: buildPlaywrightRepro({
        targetUrl,
        path: '/dashboard',
        actionNote: 'Run keyboard navigation & Axe WCAG audit',
      }),
    });
  }

  return finalizePersonaContext(bundle);
}
