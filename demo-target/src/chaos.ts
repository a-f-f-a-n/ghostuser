export interface ChaosFlags {
  idempotency_broken: boolean;
  race_condition: boolean;
  idor_bypass: boolean;
  a11y_breaks: boolean;
  layout_shift_and_broken_assets: boolean;
  slow_queries: boolean;
  schema_drift: boolean;
  intermittent_500: boolean;
  xss_and_csrf_bypass: boolean;
}

export const DEFAULT_CHAOS_FLAGS: ChaosFlags = {
  idempotency_broken: false,
  race_condition: false,
  idor_bypass: false,
  a11y_breaks: false,
  layout_shift_and_broken_assets: false,
  slow_queries: false,
  schema_drift: false,
  intermittent_500: false,
  xss_and_csrf_bypass: false,
};

let currentFlags: ChaosFlags = { ...DEFAULT_CHAOS_FLAGS };
let intermittentCounter = 0;

export function getChaosFlags(): ChaosFlags {
  return { ...currentFlags };
}

export function setChaosFlags(partial: Partial<ChaosFlags>): ChaosFlags {
  const next: ChaosFlags = { ...currentFlags };
  for (const key of Object.keys(DEFAULT_CHAOS_FLAGS) as Array<keyof ChaosFlags>) {
    if (typeof partial[key] === 'boolean') {
      next[key] = partial[key] as boolean;
    }
  }
  currentFlags = next;
  intermittentCounter = 0;
  return { ...currentFlags };
}

export function resetChaosFlags(): ChaosFlags {
  currentFlags = { ...DEFAULT_CHAOS_FLAGS };
  intermittentCounter = 0;
  return { ...currentFlags };
}

export function activeChaosNames(): string[] {
  return (Object.keys(currentFlags) as Array<keyof ChaosFlags>).filter((k) => currentFlags[k]);
}

export function shouldTriggerIntermittent500(): boolean {
  if (!currentFlags.intermittent_500) {
    return false;
  }
  intermittentCounter += 1;
  return intermittentCounter % 2 === 1;
}

export async function maybeSlowQuery(): Promise<void> {
  if (currentFlags.slow_queries) {
    await new Promise((resolve) => setTimeout(resolve, 280));
  }
}
