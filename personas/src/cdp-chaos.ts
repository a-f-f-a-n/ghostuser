import type { BrowserContext, Page, Route } from 'playwright';
import type { FaultScheduleEntry } from './types';

export interface PacketLossConfig {
  lossProbability: number; // e.g., 0.15
  maxJitterMs: number; // up to 2000ms
  seed?: number;
  recordedSchedule?: FaultScheduleEntry[];
  replaySchedule?: FaultScheduleEntry[];
  startTimeMs?: number;
}

export function createSeededRng(seed = 20261208): () => number {
  let state = seed >>> 0;
  return () => {
    state = (1664525 * state + 1013904223) >>> 0;
    return state / 0x100000000;
  };
}

export function computeFaultDecision(
  rng: () => number,
  config: PacketLossConfig,
): { drop: boolean; delayMs: number } {
  const drop = rng() < config.lossProbability;
  const delayMs = Math.floor(rng() * config.maxJitterMs);
  return { drop, delayMs };
}

export async function enableCdpNetworkAndCpuChaos(
  context: BrowserContext,
  page: Page,
  opts: { latencyMs?: number; cpuRate?: number } = {},
): Promise<void> {
  try {
    const client = await context.newCDPSession(page);
    await client.send('Network.enable');
    await client.send('Network.emulateNetworkConditions', {
      offline: false,
      latency: opts.latencyMs ?? 120,
      downloadThroughput: (750 * 1024) / 8,
      uploadThroughput: (250 * 1024) / 8,
      connectionType: 'cellular3g',
    });
    if (opts.cpuRate && opts.cpuRate > 1) {
      await client.send('Emulation.setCPUThrottlingRate', { rate: opts.cpuRate });
    }
  } catch {
    // Ignore if browser context does not support CDP (e.g., non-Chromium fallback)
  }
}

function sameUrlPath(a: string, b: string): boolean {
  try {
    return new URL(a).pathname === new URL(b).pathname;
  } catch {
    return a === b;
  }
}

export async function attachPacketLossRoute(
  page: Page,
  targetOrigin: string,
  config: PacketLossConfig,
  onDrop?: (url: string) => void,
): Promise<() => void> {
  const rng = createSeededRng(config.seed ?? 20261208);
  const startMs = config.startTimeMs ?? Date.now();
  let normalizedOrigin = targetOrigin.replace(/\/$/, '');
  try {
    normalizedOrigin = new URL(targetOrigin).origin;
  } catch {
    // Fallback to trimmed string when non-URL passed in unit contexts
  }
  const routePattern = `${normalizedOrigin}/**`;
  let active = true;
  let seq = 0;
  const pendingTimers = new Set<{ timer: ReturnType<typeof setTimeout>; resolve: () => void }>();

  const handler = async (route: Route) => {
    if (!active) {
      await route.fallback().catch(() => {});
      return;
    }
    const req = route.request();
    const url = req.url();
    const rType = req.resourceType();
    // Apply packet loss & jitter selectively on background XHR/fetch mutations or secondary GETs
    if ((url === normalizedOrigin || url.startsWith(`${normalizedOrigin}/`)) && (rType === 'fetch' || rType === 'xhr')) {
      const idx = seq++;
      const rngDecision = computeFaultDecision(rng, config);
      const replayEntry = config.replaySchedule?.[idx];
      const matchesReplay = Boolean(
        replayEntry && replayEntry.method === req.method() && sameUrlPath(replayEntry.url, url),
      );
      const safeReplayDelay =
        replayEntry && Number.isFinite(replayEntry.delay_ms)
          ? Math.min(10_000, Math.max(0, replayEntry.delay_ms))
          : 0;
      const decision = matchesReplay && replayEntry
        ? { drop: Boolean(replayEntry.drop), delayMs: safeReplayDelay }
        : rngDecision;

      config.recordedSchedule?.push({
        seq: idx,
        url,
        method: req.method(),
        resource_type: rType,
        drop: decision.drop,
        delay_ms: decision.delayMs,
        offset_ms: Date.now() - startMs,
      });

      if (decision.delayMs > 0) {
        await new Promise<void>((resolve) => {
          const entry = {
            timer: null as unknown as ReturnType<typeof setTimeout>,
            resolve: () => {
              pendingTimers.delete(entry);
              resolve();
            },
          };
          entry.timer = setTimeout(entry.resolve, decision.delayMs);
          pendingTimers.add(entry);
        });
      }
      if (!active) {
        await route.fallback().catch(() => {});
        return;
      }
      if (decision.drop) {
        onDrop?.(url);
        await route.abort('connectionreset').catch(() => {});
        return;
      }
    }
    await route.fallback().catch(() => {});
  };

  await page.route(routePattern, handler);
  return () => {
    active = false;
    for (const entry of Array.from(pendingTimers)) {
      clearTimeout(entry.timer);
      entry.resolve();
    }
    pendingTimers.clear();
    void page.unroute(routePattern, handler).catch(() => {});
  };
}
