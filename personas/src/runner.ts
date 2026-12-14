import fs from 'node:fs';
import { type Browser, chromium } from 'playwright';
import { runBoundarySafetyPersona } from './personas/boundary-safety';
import { runKeyboardA11yPersona } from './personas/keyboard-a11y';
import { runRaceAuthPersona } from './personas/race-auth';
import { runSubwayTunnelPersona } from './personas/subway-tunnel';
import { runVisualStabilityPersona } from './personas/visual-stability';
import { emitOtlpSpan, parseOrCreateTraceContext, parseTraceparentExact } from './tracing';
import {
  ALL_PERSONAS,
  type PersonaName,
  type PersonaRunResult,
  type RunRequest,
  type RunResponse,
} from './types';

function resolveChromiumLaunchOptions(): { executablePath?: string; args: string[] } {
  const args = [
    '--no-sandbox',
    '--disable-setuid-sandbox',
    '--disable-dev-shm-usage',
  ];
  const explicit = process.env.CHROMIUM_EXECUTABLE_PATH?.trim();
  if (explicit && fs.existsSync(explicit)) {
    return { executablePath: explicit, args };
  }
  return { args };
}

async function launchBrowser(): Promise<Browser> {
  const opts = resolveChromiumLaunchOptions();
  try {
    return await chromium.launch({ headless: true, ...opts });
  } catch (err) {
    // Fallback to system Google Chrome if present on host without Playwright browser cache
    if (!opts.executablePath && fs.existsSync('/usr/bin/google-chrome')) {
      return chromium.launch({
        headless: true,
        executablePath: '/usr/bin/google-chrome',
        args: opts.args,
      });
    }
    throw err;
  }
}

let sharedBrowser: Browser | null = null;
let sharedBrowserLaunching: Promise<Browser> | null = null;

async function getOrLaunchSharedBrowser(): Promise<Browser> {
  if (sharedBrowser && sharedBrowser.isConnected()) {
    return sharedBrowser;
  }
  if (!sharedBrowserLaunching) {
    sharedBrowserLaunching = launchBrowser()
      .then((browser) => {
        sharedBrowser = browser;
        browser.on('disconnected', () => {
          if (sharedBrowser === browser) {
            sharedBrowser = null;
          }
        });
        return browser;
      })
      .finally(() => {
        sharedBrowserLaunching = null;
      });
  }
  return sharedBrowserLaunching;
}

export async function closeSharedBrowser(): Promise<void> {
  if (sharedBrowserLaunching) {
    try {
      await sharedBrowserLaunching;
    } catch {
      // Ignore launch errors during shutdown
    }
  }
  if (sharedBrowser) {
    const b = sharedBrowser;
    sharedBrowser = null;
    await b.close().catch(() => {});
  }
}

const BALANCE_MUTATING_PERSONAS = new Set<PersonaName>(['subway-tunnel', 'race-auth']);
const VITALS_SENSITIVE_PERSONAS = new Set<PersonaName>(['visual-stability']);

export function partitionPersonasForExecution(requested: PersonaName[]): {
  isolated: PersonaName[];
  mutating: PersonaName[];
  vitalsSensitive: PersonaName[];
} {
  const mutating = requested.filter((p) => BALANCE_MUTATING_PERSONAS.has(p));
  const vitalsSensitive = requested.filter(
    (p) => !BALANCE_MUTATING_PERSONAS.has(p) && VITALS_SENSITIVE_PERSONAS.has(p),
  );
  const isolated = requested.filter(
    (p) => !BALANCE_MUTATING_PERSONAS.has(p) && !VITALS_SENSITIVE_PERSONAS.has(p),
  );
  return { isolated, mutating, vitalsSensitive };
}

export async function executePersonasRun(
  req: RunRequest,
  opts: { reuseBrowser?: boolean } = {},
): Promise<RunResponse> {
  const startMs = Date.now();
  const rootTrace = parseOrCreateTraceContext(req.traceparent ?? req.replay_manifest?.traceparent);
  const artifactsDir = req.artifacts_dir || process.env.ARTIFACTS_DIR || '/data/artifacts';
  const requested: PersonaName[] =
    req.personas && req.personas.length > 0 ? req.personas : [...ALL_PERSONAS];

  const ownBrowser = !opts.reuseBrowser;
  const browser = ownBrowser ? await launchBrowser() : await getOrLaunchSharedBrowser();
  const resultByPersona = new Map<PersonaName, PersonaRunResult>();
  const spanPromises: Promise<void>[] = [];

  const runSinglePersona = async (persona: PersonaName): Promise<void> => {
    const pStart = Date.now();
    const replayForPersona =
      req.replay_manifest && req.replay_manifest.persona === persona
        ? req.replay_manifest
        : undefined;
    const commonOpts = {
      browser,
      runId: req.run_id,
      targetUrl: req.target_url,
      artifactsDir,
      parentTraceparent: rootTrace.traceparent,
      seed: req.seed ?? replayForPersona?.random_seed,
      recordReplay: req.record_replay,
      replayManifest: replayForPersona,
    };
    let res: PersonaRunResult;
    switch (persona) {
      case 'subway-tunnel':
        res = await runSubwayTunnelPersona({
          ...commonOpts,
          mode: req.mode ?? replayForPersona?.environment.mode,
        });
        break;
      case 'keyboard-a11y':
        res = await runKeyboardA11yPersona(commonOpts);
        break;
      case 'boundary-safety':
        res = await runBoundarySafetyPersona(commonOpts);
        break;
      case 'race-auth':
        res = await runRaceAuthPersona(commonOpts);
        break;
      case 'visual-stability':
        res = await runVisualStabilityPersona(commonOpts);
        break;
      default: {
        const _exhaustive: never = persona;
        throw new Error(`Unsupported persona: ${String(_exhaustive)}`);
      }
    }
    resultByPersona.set(persona, res);

    const personaTrace = parseTraceparentExact(res.traceparent) ?? rootTrace;
    spanPromises.push(
      emitOtlpSpan({
        name: `persona.${persona}`,
        traceCtx: personaTrace,
        parentSpanId: personaTrace.spanId !== rootTrace.spanId ? rootTrace.spanId : undefined,
        startTimeMs: pStart,
        endTimeMs: Date.now(),
        statusOk: res.status === 'passed',
        attributes: {
          'ghostuser.run_id': req.run_id,
          'ghostuser.persona': persona,
          'ghostuser.defects_count': res.defects.length,
        },
      }),
    );
  };

  try {
    const { isolated, mutating, vitalsSensitive } = partitionPersonasForExecution(requested);

    const runMutatingLane = async () => {
      for (const persona of mutating) {
        await runSinglePersona(persona);
      }
    };

    const runIsolatedLane = async () => {
      const concurrency = Math.min(3, isolated.length);
      let nextIdx = 0;
      const workers = Array.from({ length: concurrency }, async () => {
        while (nextIdx < isolated.length) {
          const persona = isolated[nextIdx];
          nextIdx += 1;
          await runSinglePersona(persona);
        }
      });
      await Promise.all(workers);
    };

    await Promise.all([runMutatingLane(), runIsolatedLane()]);

    for (const persona of vitalsSensitive) {
      await runSinglePersona(persona);
    }
  } finally {
    await Promise.allSettled(spanPromises);
    if (ownBrowser) {
      await browser.close();
    }
  }

  const results = requested
    .map((p) => resultByPersona.get(p))
    .filter((r): r is PersonaRunResult => r !== undefined);
  const anyFailed = results.some((r) => r.status === 'failed');
  return {
    run_id: req.run_id,
    target_url: req.target_url,
    status: anyFailed ? 'failed' : 'passed',
    duration_ms: Date.now() - startMs,
    trace_id: rootTrace.traceId,
    results,
  };
}
