import type { Browser, BrowserContext, Page } from 'playwright';
import { type ConsoleRecord, preparePersonaArtifacts, writeConsoleLog } from '../artifacts';
import { loadTargetProfile, type TargetProfile } from '../profile';
import { parseOrCreateTraceContext, type TraceContext } from '../tracing';
import type { DefectFinding, PersonaName, StepResult, WebVitals } from '../types';
import { collectWebVitals, WEB_VITALS_INIT_SCRIPT } from '../vitals';

export interface PersonaContextBundle {
  persona: PersonaName;
  targetUrl: string;
  profile: TargetProfile;
  traceCtx: TraceContext;
  context: BrowserContext;
  page: Page;
  steps: StepResult[];
  defects: DefectFinding[];
  consoleRecords: ConsoleRecord[];
  failedAssetUrls: string[];
  artifacts: Awaited<ReturnType<typeof preparePersonaArtifacts>>;
  startMs: number;
}

export async function createPersonaContext(opts: {
  browser: Browser;
  persona: PersonaName;
  runId: string;
  targetUrl: string;
  artifactsDir: string;
  parentTraceparent?: string;
  viewport?: { width: number; height: number };
  isMobile?: boolean;
  hasTouch?: boolean;
  timezoneId?: string;
}): Promise<PersonaContextBundle> {
  const traceCtx = parseOrCreateTraceContext(opts.parentTraceparent);
  const artifacts = await preparePersonaArtifacts(opts.artifactsDir, opts.runId, opts.persona);
  const profile = loadTargetProfile();

  const context = await opts.browser.newContext({
    viewport: opts.viewport ?? { width: 1280, height: 800 },
    isMobile: opts.isMobile ?? false,
    hasTouch: opts.hasTouch ?? false,
    timezoneId: opts.timezoneId ?? 'America/Toronto',
    recordHar: { path: artifacts.harAbs, mode: 'minimal' },
    extraHTTPHeaders: {
      traceparent: traceCtx.traceparent,
    },
  });

  await context.tracing.start({ screenshots: true, snapshots: true, sources: false });
  await context.addInitScript(WEB_VITALS_INIT_SCRIPT);

  const page = await context.newPage();
  const consoleRecords: ConsoleRecord[] = [];
  const failedAssetUrls: string[] = [];

  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      consoleRecords.push({
        ts: new Date().toISOString(),
        type: 'console.error',
        text: msg.text(),
      });
    }
  });

  page.on('pageerror', (err) => {
    consoleRecords.push({
      ts: new Date().toISOString(),
      type: 'pageerror',
      text: err.message || String(err),
    });
  });

  page.on('response', (res) => {
    const req = res.request();
    const rType = req.resourceType();
    if (
      res.status() >= 400 &&
      (rType === 'image' || rType === 'stylesheet' || rType === 'script' || rType === 'font')
    ) {
      failedAssetUrls.push(`${res.status()} ${res.url()}`);
    }
  });

  return {
    persona: opts.persona,
    targetUrl: opts.targetUrl.replace(/\/$/, ''),
    profile,
    traceCtx,
    context,
    page,
    steps: [],
    defects: [],
    consoleRecords,
    failedAssetUrls,
    artifacts,
    startMs: Date.now(),
  };
}

export async function loginAsAlice(bundle: PersonaContextBundle): Promise<{
  token: string;
  csrfToken: string;
  initialBalanceCents: number;
}> {
  const { page, targetUrl, profile } = bundle;
  await page.goto(`${targetUrl}${profile.routes.login}`, { waitUntil: 'domcontentloaded' });
  await page.fill(profile.selectors.loginEmail, profile.auth.email);
  await page.fill(profile.selectors.loginPassword, profile.auth.password);
  await Promise.all([
    page.waitForURL((u) => u.pathname.includes(profile.routes.dashboard)),
    page.click(profile.selectors.loginSubmit),
  ]);

  // Also obtain Bearer token + CSRF token via API inside the same session
  const authRes = await page.request.post(`${targetUrl}${profile.routes.apiLogin}`, {
    data: { email: profile.auth.email, password: profile.auth.password },
    headers: { traceparent: bundle.traceCtx.traceparent },
  });
  const authJson = (await authRes.json()) as {
    token: string;
    csrf_token: string;
    user: { balance_cents: number };
  };
  return {
    token: authJson.token,
    csrfToken: authJson.csrf_token,
    initialBalanceCents: authJson.user.balance_cents,
  };
}

export async function finalizePersonaContext(
  bundle: PersonaContextBundle,
  opts: { vitals?: WebVitals; brokenAssets?: number } = {},
) {
  let vitals = opts.vitals;
  if (!vitals) {
    try {
      vitals = await collectWebVitals(bundle.page);
    } catch {
      vitals = { lcp_ms: 0, cls: 0, inp_ms: 0 };
    }
  }

  await writeConsoleLog(bundle.artifacts.consoleAbs, bundle.consoleRecords);

  try {
    await bundle.context.tracing.stop({ path: bundle.artifacts.traceZipAbs });
  } catch {
    // Best-effort trace save
  }

  try {
    await bundle.context.close();
  } catch {
    // Best-effort context close (flushes HAR file)
  }

  const hasScreenshot = bundle.defects.some((d) => Boolean(d.screenshot_path));
  for (const defect of bundle.defects) {
    defect.trace_zip_path = bundle.artifacts.traceZipRel;
    defect.har_path = bundle.artifacts.harRel;
    defect.console_log_path = bundle.artifacts.consoleRel;
  }

  return {
    persona: bundle.persona,
    status: bundle.defects.length > 0 ? ('failed' as const) : ('passed' as const),
    duration_ms: Date.now() - bundle.startMs,
    trace_id: bundle.traceCtx.traceId,
    traceparent: bundle.traceCtx.traceparent,
    steps: bundle.steps,
    defects: bundle.defects,
    vitals,
    console_errors: bundle.consoleRecords.length,
    broken_assets: opts.brokenAssets ?? bundle.failedAssetUrls.length,
    trace_zip_path: bundle.artifacts.traceZipRel,
    har_path: bundle.artifacts.harRel,
    screenshot_path: hasScreenshot ? bundle.artifacts.screenshotRel : undefined,
    console_log_path: bundle.artifacts.consoleRel,
  };
}
