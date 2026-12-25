import crypto from 'node:crypto';
import type { Browser, BrowserContext, Page, Request } from 'playwright';
import {
  type ConsoleRecord,
  preparePersonaArtifacts,
  writeConsoleLog,
  writeReplayManifest,
} from '../artifacts';
import { loadTargetProfile, type TargetProfile } from '../profile';
import { parseOrCreateTraceContext, type TraceContext } from '../tracing';
import type {
  DefectFinding,
  ExpectedDefectSummary,
  FaultScheduleEntry,
  PersonaName,
  ReplayManifest,
  RequestTimingEntry,
  StepResult,
  WebVitals,
} from '../types';
import { collectWebVitals, WEB_VITALS_INIT_SCRIPT } from '../vitals';

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value) ?? 'null';
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item === undefined ? null : item)).join(',')}]`;
  }
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`).join(',')}}`;
}

export function canonicalSha256(value: unknown): string {
  return crypto.createHash('sha256').update(canonicalJson(value)).digest('hex');
}

export function buildExpectedDefects(defects: DefectFinding[]): ExpectedDefectSummary[] {
  return defects.map((d) => ({
    code: d.code,
    persona: d.persona,
    category: d.category,
    severity: d.severity,
    title: d.title,
    endpoint: d.endpoint,
    selector: d.selector,
    stack_trace: d.stack_trace,
  }));
}

const SYNTHETIC_NETWORK_CONSOLE_ERR_RE =
  /Failed to load resource:\s*net::ERR_(CONNECTION_RESET|INTERNET_DISCONNECTED|FAILED)\b/;

export function isSyntheticNetworkConsoleError(text: string): boolean {
  return SYNTHETIC_NETWORK_CONSOLE_ERR_RE.test(text);
}

export function isRedirectToRoute(location: string, routePath: string, baseUrl: string): boolean {
  if (!location || !routePath) {
    return false;
  }
  try {
    const resolved = new URL(location, baseUrl);
    const cleanRoute = routePath !== '/' ? routePath.replace(/\/+$/, '') : '/';
    const cleanPath = resolved.pathname !== '/' ? resolved.pathname.replace(/\/+$/, '') : '/';
    if (cleanRoute === '/') {
      return cleanPath === '/';
    }
    return cleanPath === cleanRoute || cleanPath.startsWith(`${cleanRoute}/`);
  } catch {
    return false;
  }
}

export function shouldAttachTraceparent(requestUrl: string, targetUrl: string): boolean {
  try {
    const req = new URL(requestUrl);
    const target = new URL(targetUrl);
    if (req.protocol !== 'http:' && req.protocol !== 'https:') {
      return false;
    }
    return req.origin !== 'null' && req.origin === target.origin;
  } catch {
    return false;
  }
}

export async function attachTargetOriginTraceparent(
  context: BrowserContext,
  targetUrl: string,
  traceparent: string,
): Promise<void> {
  await context.route('**/*', async (route) => {
    const req = route.request();
    if (!shouldAttachTraceparent(req.url(), targetUrl)) {
      await route.fallback().catch(() => {});
      return;
    }
    const headers = { ...req.headers(), traceparent };
    await route.fallback({ headers }).catch(() => {});
  });
}

export interface PersonaContextBundle {
  runId: string;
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
  faultSchedule: FaultScheduleEntry[];
  requestTimings: RequestTimingEntry[];
  seed: number;
  recordReplay: boolean;
  replayManifest?: ReplayManifest;
  cdpConfig: {
    latencyMs?: number;
    cpuRate?: number;
    lossProbability?: number;
    maxJitterMs?: number;
  };
  initialState: {
    initialBalanceCents?: number;
    chaosFlags?: Record<string, boolean>;
  };
  appVersion: {
    service: string;
    version: string;
    personas_engine: string;
  };
  envMeta: {
    viewport: { width: number; height: number };
    is_mobile: boolean;
    has_touch: boolean;
    timezone_id: string;
    mode: 'full' | 'canary';
  };
  artifacts: Awaited<ReturnType<typeof preparePersonaArtifacts>>;
  startMs: number;
  recordSyntheticNetworkDrop: () => void;
  setSyntheticOffline: (active: boolean) => void;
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
  mode?: 'full' | 'canary';
  seed?: number;
  recordReplay?: boolean;
  replayManifest?: ReplayManifest;
}): Promise<PersonaContextBundle> {
  const traceCtx = parseOrCreateTraceContext(opts.parentTraceparent);
  const artifacts = await preparePersonaArtifacts(opts.artifactsDir, opts.runId, opts.persona);
  const profile = loadTargetProfile();
  const cleanTarget = opts.targetUrl.replace(/\/$/, '');
  const replayEnv = opts.replayManifest?.environment;
  const viewport = replayEnv?.viewport ?? opts.viewport ?? { width: 1280, height: 800 };
  const isMobile = replayEnv?.is_mobile ?? opts.isMobile ?? false;
  const hasTouch = replayEnv?.has_touch ?? opts.hasTouch ?? false;
  const timezoneId = replayEnv?.timezone_id ?? opts.timezoneId ?? profile.locale.timezone;
  const mode = replayEnv?.mode ?? opts.mode ?? 'full';

  const rawEnvSeed = process.env.GHOSTUSER_SEED?.trim();
  const envSeed = rawEnvSeed ? Number(rawEnvSeed) : undefined;
  let seed: number;
  if (typeof opts.seed === 'number' && Number.isFinite(opts.seed)) {
    seed = opts.seed >>> 0;
  } else if (typeof opts.replayManifest?.random_seed === 'number' && Number.isFinite(opts.replayManifest.random_seed)) {
    seed = opts.replayManifest.random_seed >>> 0;
  } else if (envSeed !== undefined && Number.isFinite(envSeed)) {
    seed = envSeed >>> 0;
  } else {
    seed = (Date.now() ^ Math.floor(Math.random() * 0x100000000)) >>> 0;
  }
  const startMs = Date.now();

  const context = await opts.browser.newContext({
    viewport,
    isMobile,
    hasTouch,
    timezoneId,
    recordHar: { path: artifacts.harAbs, mode: 'minimal' },
  });

  let page: Page;
  try {
    await attachTargetOriginTraceparent(context, opts.targetUrl, traceCtx.traceparent);
    await context.tracing.start({ screenshots: true, snapshots: true, sources: false });
    await context.addInitScript(WEB_VITALS_INIT_SCRIPT);
    page = await context.newPage();
  } catch (err) {
    await context.close().catch(() => {});
    throw err;
  }

  const consoleRecords: ConsoleRecord[] = [];
  const failedAssetUrls: string[] = [];
  const faultSchedule: FaultScheduleEntry[] = [];
  const requestTimings: RequestTimingEntry[] = [];
  const responseStatusByReq = new WeakMap<Request, number>();
  let reqSeq = 0;
  let expectedAbortConsoleErrors = 0;
  let syntheticOfflineActive = false;

  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      const text = msg.text();
      if (isSyntheticNetworkConsoleError(text)) {
        if (expectedAbortConsoleErrors > 0) {
          expectedAbortConsoleErrors -= 1;
          return;
        }
        if (syntheticOfflineActive) {
          return;
        }
      }
      consoleRecords.push({
        ts: new Date().toISOString(),
        type: 'console.error',
        text,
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
    responseStatusByReq.set(req, res.status());
    const rType = req.resourceType();
    if (
      res.status() >= 400 &&
      (rType === 'image' || rType === 'stylesheet' || rType === 'script' || rType === 'font')
    ) {
      failedAssetUrls.push(`${res.status()} ${res.url()}`);
    }
  });

  page.on('requestfinished', (req) => {
    const t = req.timing();
    const startOffset = t.startTime > 0 ? Math.max(0, Math.round(t.startTime - startMs)) : Math.max(0, Date.now() - startMs);
    requestTimings.push({
      seq: reqSeq++,
      method: req.method(),
      url: req.url(),
      resource_type: req.resourceType(),
      start_offset_ms: startOffset,
      duration_ms: t.responseEnd > 0 ? Math.round(t.responseEnd) : 0,
      status: responseStatusByReq.get(req) ?? 0,
    });
  });

  page.on('requestfailed', (req) => {
    const t = req.timing();
    const startOffset = t.startTime > 0 ? Math.max(0, Math.round(t.startTime - startMs)) : Math.max(0, Date.now() - startMs);
    requestTimings.push({
      seq: reqSeq++,
      method: req.method(),
      url: req.url(),
      resource_type: req.resourceType(),
      start_offset_ms: startOffset,
      duration_ms: 0,
      status: 0,
    });
  });

  // Best-effort capture of target application version & initial chaos flags
  const appVersion = { service: 'unknown', version: 'unknown', personas_engine: '1.0.0' };
  const initialState: { initialBalanceCents?: number; chaosFlags?: Record<string, boolean> } = {};
  try {
    const healthRes = await page.request.get(`${cleanTarget}/api/health`, { timeout: 2500 });
    if (healthRes.ok()) {
      const hJson = (await healthRes.json()) as { service?: string; version?: string };
      appVersion.service = hJson.service || appVersion.service;
      appVersion.version = hJson.version || appVersion.version;
    }
  } catch {
    // Non-fatal if target has no /api/health
  }
  try {
    const chaosRes = await page.request.get(`${cleanTarget}/api/chaos/flags`, { timeout: 2500 });
    if (chaosRes.ok()) {
      initialState.chaosFlags = (await chaosRes.json()) as Record<string, boolean>;
    }
  } catch {
    // Non-fatal if target has no /api/chaos/flags
  }

  return {
    runId: opts.runId,
    persona: opts.persona,
    targetUrl: cleanTarget,
    profile,
    traceCtx,
    context,
    page,
    steps: [],
    defects: [],
    consoleRecords,
    failedAssetUrls,
    faultSchedule,
    requestTimings,
    seed,
    recordReplay: Boolean(opts.recordReplay),
    replayManifest: opts.replayManifest,
    cdpConfig: {},
    initialState,
    appVersion,
    envMeta: {
      viewport,
      is_mobile: isMobile,
      has_touch: hasTouch,
      timezone_id: timezoneId,
      mode,
    },
    artifacts,
    startMs,
    recordSyntheticNetworkDrop: () => {
      expectedAbortConsoleErrors += 1;
    },
    setSyntheticOffline: (active: boolean) => {
      syntheticOfflineActive = active;
    },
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
  if (!authRes.ok()) {
    throw new Error(`API login failed (${authRes.status()}): ${await authRes.text().catch(() => '')}`);
  }
  const authJson = (await authRes.json()) as {
    token?: string;
    csrf_token?: string;
    user?: { balance_cents?: number };
  };
  if (!authJson.token || typeof authJson.user?.balance_cents !== 'number') {
    throw new Error('Malformed API login response: missing token or user.balance_cents');
  }
  bundle.initialState.initialBalanceCents = authJson.user.balance_cents;
  return {
    token: authJson.token,
    csrfToken: authJson.csrf_token ?? '',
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

  let consoleOk = false;
  try {
    await writeConsoleLog(bundle.artifacts.consoleAbs, bundle.consoleRecords);
    consoleOk = true;
  } catch {
    // Non-fatal; continue tearing down trace and context
  }

  let traceZipOk = false;
  try {
    await bundle.context.tracing.stop({ path: bundle.artifacts.traceZipAbs });
    traceZipOk = true;
  } catch {
    // Best-effort trace save
  }

  let harOk = false;
  try {
    await bundle.context.close();
    harOk = true;
  } catch {
    // Best-effort context close (flushes HAR file)
  }

  const firstScreenshot = bundle.defects.find((d) => Boolean(d.screenshot_path))?.screenshot_path;
  for (const defect of bundle.defects) {
    if (traceZipOk) defect.trace_zip_path = bundle.artifacts.traceZipRel;
    if (harOk) defect.har_path = bundle.artifacts.harRel;
    if (consoleOk) defect.console_log_path = bundle.artifacts.consoleRel;
  }

  let replayPath: string | undefined;
  if (bundle.defects.length > 0 || bundle.recordReplay) {
    const manifest: ReplayManifest = {
      schema_version: '2.0',
      run_id: bundle.runId,
      persona: bundle.persona,
      target_url: bundle.targetUrl,
      random_seed: bundle.seed,
      trace_id: bundle.traceCtx.traceId,
      traceparent: bundle.traceCtx.traceparent,
      application_version: bundle.appVersion,
      initial_test_state: {
        initial_balance_cents: bundle.initialState.initialBalanceCents,
        chaos_flags: bundle.initialState.chaosFlags,
      },
      initial_state_hash: canonicalSha256({
        initial_balance_cents: bundle.initialState.initialBalanceCents ?? null,
        chaos_flags: bundle.initialState.chaosFlags ?? null,
      }),
      config_hash: canonicalSha256(bundle.profile),
      expected_defects: buildExpectedDefects(bundle.defects),
      network_fault_schedule: {
        cdp_latency_ms: bundle.cdpConfig.latencyMs,
        cdp_cpu_rate: bundle.cdpConfig.cpuRate,
        loss_probability: bundle.cdpConfig.lossProbability,
        max_jitter_ms: bundle.cdpConfig.maxJitterMs,
        events: bundle.faultSchedule,
      },
      browser_actions: bundle.steps.map((s, idx) => ({
        seq: idx,
        step_name: s.step_name,
        status: s.status,
        endpoint: s.endpoint,
        selector: s.selector,
        duration_ms: s.duration_ms,
        detail: s.detail,
      })),
      request_timing: bundle.requestTimings,
      environment: {
        node_version: process.version,
        platform: process.platform,
        arch: process.arch,
        ...bundle.envMeta,
      },
      artifacts: {
        trace_zip_path: traceZipOk ? bundle.artifacts.traceZipRel : undefined,
        har_path: harOk ? bundle.artifacts.harRel : undefined,
        screenshot_path: firstScreenshot,
        console_log_path: consoleOk ? bundle.artifacts.consoleRel : undefined,
      },
      created_at: new Date().toISOString(),
    };
    await writeReplayManifest(bundle.artifacts.replayAbs, manifest).catch(() => {});
    replayPath = bundle.artifacts.replayRel;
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
    trace_zip_path: traceZipOk ? bundle.artifacts.traceZipRel : undefined,
    har_path: harOk ? bundle.artifacts.harRel : undefined,
    screenshot_path: firstScreenshot,
    console_log_path: consoleOk ? bundle.artifacts.consoleRel : undefined,
    replay_path: replayPath,
  };
}
