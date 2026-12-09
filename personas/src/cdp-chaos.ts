import type { BrowserContext, Page, Route } from 'playwright';

export interface PacketLossConfig {
  lossProbability: number; // e.g., 0.15
  maxJitterMs: number; // up to 2000ms
  seed?: number;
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
  let active = true;

  const handler = async (route: Route) => {
    if (!active) {
      await route.continue();
      return;
    }
    const req = route.request();
    const url = req.url();
    // Apply packet loss & jitter selectively on background XHR/fetch mutations or secondary GETs
    if (url.startsWith(targetOrigin) && (req.resourceType() === 'fetch' || req.resourceType() === 'xhr')) {
      const { drop, delayMs } = computeFaultDecision(rng, config);
      if (delayMs > 0) {
        await new Promise((r) => setTimeout(r, delayMs));
      }
      if (drop) {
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
