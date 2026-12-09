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
    return state / 0xffffffff;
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

export async function attachPacketLossRoute(
  page: Page,
  targetOrigin: string,
  config: PacketLossConfig,
  onDrop?: (url: string) => void,
): Promise<() => void> {
  const rng = createSeededRng(config.seed ?? 20261208);
  const startMs = config.startTimeMs ?? Date.now();
  let active = true;
  let seq = 0;

  const handler = async (route: Route) => {
    if (!active) {
      await route.continue();
      return;
    }
    const req = route.request();
    const url = req.url();
    const rType = req.resourceType();
    // Apply packet loss & jitter selectively on background XHR/fetch mutations or secondary GETs
    if (url.startsWith(targetOrigin) && (rType === 'fetch' || rType === 'xhr')) {
      const idx = seq++;
      const replayEntry = config.replaySchedule?.[idx];
      const decision = replayEntry
        ? { drop: replayEntry.drop, delayMs: replayEntry.delay_ms }
        : computeFaultDecision(rng, config);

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
        await new Promise((r) => setTimeout(r, decision.delayMs));
      }
      if (decision.drop) {
        onDrop?.(url);
        await route.abort('connectionreset');
        return;
      }
    }
    await route.continue();
  };

  await page.route(`${targetOrigin}/**`, handler);
  return () => {
    active = false;
  };
}
