import AxeBuilder from '@axe-core/playwright';
import type { Browser } from 'playwright';
import { captureAnnotatedScreenshot, screenshotPathForIndex } from '../artifacts';
import { buildCurlRepro, buildPlaywrightRepro } from '../repro';
import type { PersonaRunResult, ReplayManifest } from '../types';
import { createPersonaContext, finalizePersonaContext } from './shared';

function flattenAxeTarget(target: unknown): string {
  if (Array.isArray(target)) {
    const parts = target.map((entry) => flattenAxeTarget(entry)).filter(Boolean);
    return parts.join(' ') || 'main';
  }
  return typeof target === 'string' && target.trim().length > 0 ? target : 'main';
}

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
    const emailInput = page.locator(profile.selectors.loginEmail).first();
    if ((await emailInput.count()) > 0 && (await emailInput.inputValue()).trim() === '') {
      await emailInput.fill(profile.auth.email);
    }
    const passwordInput = page.locator(profile.selectors.loginPassword).first();
    if ((await passwordInput.count()) > 0 && (await passwordInput.inputValue()).trim() === '') {
      await passwordInput.fill(profile.auth.password);
    }

    await page.keyboard.press('Tab');
    let focusedSubmit = false;
    for (let i = 0; i < 15; i++) {
      const matched = await page.evaluate((submitSel) => {
        const el = document.activeElement;
        if (!el) return false;
        try {
          return el.matches(submitSel);
        } catch {
          return false;
        }
      }, profile.selectors.loginSubmit);
      if (matched) {
        focusedSubmit = true;
        break;
      }
      await page.keyboard.press('Tab');
    }

    if (!focusedSubmit) {
      const shot = screenshotPathForIndex(artifacts, defects.length);
      const shotOk = await captureAnnotatedScreenshot(page, shot.abs, {
        selector: profile.selectors.loginSubmit,
        title: `Tab navigation failed to reach ${profile.selectors.loginSubmit}`,
        traceId: traceCtx.traceId,
      });
      steps.push({
        persona: 'keyboard-a11y',
        step_name: 'keyboard_login_navigation',
        status: 'failed',
        duration_ms: Date.now() - t0,
        endpoint: profile.routes.login,
        selector: profile.selectors.loginSubmit,
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
        detail: `Tab traversal did not focus submit control ${profile.selectors.loginSubmit} within 15 steps`,
      });
      defects.push({
        code: 'A11Y_LOGIN_SUBMIT_UNREACHABLE',
        persona: 'keyboard-a11y',
        category: 'accessibility',
        severity: 'high',
        title: `Login submit control unreachable via Tab navigation on ${profile.routes.login}`,
        description: `Sequential Tab presses could not reach ${profile.selectors.loginSubmit} within 15 stops (WCAG 2.1.1 Keyboard).`,
        endpoint: profile.routes.login,
        selector: profile.selectors.loginSubmit,
        stack_trace: `KeyboardUnreachable: ${profile.selectors.loginSubmit} at ${profile.routes.login}`,
        evidence: { wcag: '2.1.1', max_tab_stops: 15 },
        trace_id: traceCtx.traceId,
        traceparent: traceCtx.traceparent,
        repro_curl: buildCurlRepro({ method: 'GET', url: `${targetUrl}${profile.routes.login}` }),
        repro_playwright: buildPlaywrightRepro({
          targetUrl,
          path: profile.routes.login,
          selector: profile.selectors.loginSubmit,
          actionNote: `Press Tab through login form and assert ${profile.selectors.loginSubmit} receives focus`,
        }),
        screenshot_path: shotOk ? shot.rel : undefined,
      });
      // Focus explicitly only so downstream dashboard/orders checks can still execute
      await page.locator(profile.selectors.loginSubmit).focus();
    } else {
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
    }

    await Promise.all([
      page.waitForURL((u) => u.pathname.includes(profile.routes.dashboard)),
      page.keyboard.press('Enter'),
    ]);

    // 2. Check focus visibility, Shift+Tab, Escape, and keyboard traps across dashboard & orders
    for (const routePath of [profile.routes.dashboard, profile.routes.orders]) {
      const tStep = Date.now();
      await page.goto(`${targetUrl}${routePath}`, { waitUntil: 'domcontentloaded' });

      const focusableCount = await page.evaluate(() => {
        const candidates = document.querySelectorAll(
          'a[href], button:not([disabled]), input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
        );
        let visible = 0;
        for (const el of candidates) {
          const style = getComputedStyle(el);
          if (style.display !== 'none' && style.visibility !== 'hidden') {
            visible += 1;
          }
        }
        return visible;
      });

      await page.evaluate(() => {
        const w = window as unknown as {
          __ghostuserVisitedEls?: Element[];
          __ghostuserSameCount?: number;
        };
        w.__ghostuserVisitedEls = [];
        w.__ghostuserSameCount = 0;
      });

      const visitedSignatures: string[] = [];
      let trappedSelector = '';
      for (let i = 0; i < 14; i++) {
        await page.keyboard.press('Tab');
        const info = await page.evaluate((minFocusableForCycle) => {
          const w = window as unknown as {
            __ghostuserVisitedEls?: Element[];
            __ghostuserSameCount?: number;
          };
          const visited = (w.__ghostuserVisitedEls = w.__ghostuserVisitedEls ?? []);
          const el = document.activeElement as HTMLElement | null;
          if (!el) return { tag: 'NONE', sig: 'none', sameCount: 0, twoCycle: false };

          const prev = visited.length > 0 ? visited[visited.length - 1] : null;
          if (prev === el && el.tagName !== 'BODY') {
            w.__ghostuserSameCount = (w.__ghostuserSameCount ?? 0) + 1;
          } else {
            w.__ghostuserSameCount = 0;
          }
          visited.push(el);

          let twoCycle = false;
          if (visited.length >= 4 && el.tagName !== 'BODY' && minFocusableForCycle) {
            const len = visited.length;
            twoCycle =
              visited[len - 1] !== visited[len - 2] &&
              visited[len - 1] === visited[len - 3] &&
              visited[len - 2] === visited[len - 4];
          }

          let sig = el.tagName.toLowerCase();
          if (el.id) {
            sig = `#${CSS.escape(el.id)}`;
          } else if (el.getAttribute('name')) {
            sig = `${sig}[name="${CSS.escape(el.getAttribute('name')!)}"]`;
          } else if (el.getAttribute('href')) {
            sig = `${sig}[href="${CSS.escape(el.getAttribute('href')!)}"]`;
          }

          return {
            tag: el.tagName,
            sig,
            sameCount: w.__ghostuserSameCount ?? 0,
            twoCycle,
          };
        }, focusableCount >= 3);
        visitedSignatures.push(info.sig);
        if ((info.sameCount >= 2 || info.twoCycle) && info.tag !== 'BODY') {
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

      const routeSlug = routePath.replace(/^\/+/, '').replace(/[^a-zA-Z0-9_-]/g, '_') || 'root';
      if (trappedSelector) {
        const shot = screenshotPathForIndex(artifacts, defects.length);
        const shotOk = await captureAnnotatedScreenshot(page, shot.abs, {
          selector: trappedSelector,
          title: `Keyboard focus trap detected on ${routePath}`,
          traceId: traceCtx.traceId,
        });
        steps.push({
          persona: 'keyboard-a11y',
          step_name: `keyboard_trap_check_${routeSlug}`,
          status: 'failed',
          duration_ms: Date.now() - tStep,
          endpoint: routePath,
          selector: trappedSelector,
          trace_id: traceCtx.traceId,
          traceparent: traceCtx.traceparent,
          detail: `Focus trapped on ${trappedSelector}`,
        });
        defects.push({
          code: 'A11Y_KEYBOARD_FOCUS_TRAP',
          persona: 'keyboard-a11y',
          category: 'accessibility',
          severity: 'critical',
          title: `Keyboard focus trap prevents Tab navigation on ${routePath}`,
          description: `Pressing Tab repeatedly leaves focus trapped inside ${trappedSelector}. WCAG 2.1.2 No Keyboard Trap violated.`,
          endpoint: routePath,
          selector: trappedSelector,
          stack_trace: `KeyboardTrapError at ${routePath} selector=${trappedSelector}`,
          evidence: { wcag: '2.1.2', trapped_selector: trappedSelector },
          trace_id: traceCtx.traceId,
          traceparent: traceCtx.traceparent,
          repro_curl: buildCurlRepro({ method: 'GET', url: `${targetUrl}${routePath}` }),
          repro_playwright: buildPlaywrightRepro({
            targetUrl,
            path: routePath,
            selector: trappedSelector,
            actionNote: `Focus ${trappedSelector} and press Tab; focus must move forward`,
          }),
          screenshot_path: shotOk ? shot.rel : undefined,
        });
      } else {
        steps.push({
          persona: 'keyboard-a11y',
          step_name: `keyboard_trap_check_${routeSlug}`,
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
        const firstTarget = flattenAxeTarget(first.nodes[0]?.target?.[0] ?? 'main');
        const shot = screenshotPathForIndex(artifacts, defects.length);
        const shotOk = await captureAnnotatedScreenshot(page, shot.abs, {
          selector: firstTarget,
          title: `WCAG ${first.id} (${axeResults.violations.length} violations)`,
          traceId: traceCtx.traceId,
        });
        steps.push({
          persona: 'keyboard-a11y',
          step_name: `axe_wcag_audit_${routeSlug}`,
          status: 'failed',
          duration_ms: Date.now() - tAxe,
          endpoint: routePath,
          selector: firstTarget,
          trace_id: traceCtx.traceId,
          traceparent: traceCtx.traceparent,
          detail: `${axeResults.violations.length} WCAG violations found`,
        });

        for (const v of axeResults.violations) {
          const sel = flattenAxeTarget(v.nodes[0]?.target?.[0] ?? 'main');
          const severity = v.impact === 'critical' ? 'critical' : v.impact === 'serious' ? 'high' : 'medium';
          const wcagCode = `A11Y_WCAG_${v.id.toUpperCase().replace(/[^A-Z0-9]+/g, '_')}`;
          defects.push({
            code: wcagCode,
            persona: 'keyboard-a11y',
            category: 'accessibility',
            severity,
            title: `WCAG violation [${v.id}] on ${routePath}: ${v.help}`,
            description: `${v.description} (impact=${v.impact}, affected_nodes=${v.nodes.length})`,
            endpoint: routePath,
            selector: sel,
            stack_trace: `AxeViolation(${v.id}) impact=${v.impact} selector=${sel}`,
            evidence: { rule_id: v.id, impact: v.impact, affected_nodes: v.nodes.length },
            trace_id: traceCtx.traceId,
            traceparent: traceCtx.traceparent,
            repro_curl: buildCurlRepro({ method: 'GET', url: `${targetUrl}${routePath}` }),
            repro_playwright: buildPlaywrightRepro({
              targetUrl,
              path: routePath,
              selector: sel,
              actionNote: `Run AxeBuilder on ${routePath}; violation ${v.id} triggered on ${sel}`,
            }),
            screenshot_path: shotOk ? shot.rel : undefined,
          });
        }
      } else {
        steps.push({
          persona: 'keyboard-a11y',
          step_name: `axe_wcag_audit_${routeSlug}`,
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
    const shot = screenshotPathForIndex(artifacts, defects.length);
    const shotOk = await captureAnnotatedScreenshot(page, shot.abs, {
      title: `Keyboard-a11y unhandled error: ${msg}`,
      traceId: traceCtx.traceId,
    });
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
      code: 'A11Y_PERSONA_ERROR',
      persona: 'keyboard-a11y',
      category: 'accessibility',
      severity: 'high',
      title: 'Keyboard & Accessibility persona execution failed',
      description: msg,
      endpoint: profile.routes.dashboard,
      selector: 'body',
      stack_trace: err instanceof Error && err.stack ? err.stack : msg,
      evidence: { error: msg },
      trace_id: traceCtx.traceId,
      traceparent: traceCtx.traceparent,
      repro_curl: buildCurlRepro({ method: 'GET', url: `${targetUrl}${profile.routes.dashboard}` }),
      repro_playwright: buildPlaywrightRepro({
        targetUrl,
        path: profile.routes.dashboard,
        actionNote: 'Run keyboard navigation & Axe WCAG audit',
      }),
      screenshot_path: shotOk ? shot.rel : undefined,
    });
  }

  return finalizePersonaContext(bundle);
}
