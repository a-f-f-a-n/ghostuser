import fs from 'node:fs';

export interface TargetProfile {
  routes: {
    login: string;
    dashboard: string;
    orders: string;
    transfers: string;
    profile: string;
    apiLogin: string;
    apiOrders: string;
    apiTransfers: string;
    openapi: string;
  };
  auth: {
    email: string;
    password: string;
  };
  idor: {
    crossTenantOrderId: string;
    ownOrderId: string;
  };
  locale: {
    currency: string;
    timezone: string;
  };
  selectors: {
    loginEmail: string;
    loginPassword: string;
    loginSubmit: string;
    transferForm: string;
    transferRecipient: string;
    transferAmount: string;
    transferSubmit: string;
    transferStatus: string;
    currentBalance: string;
    searchEcho: string;
  };
  testData: {
    transferRecipient: string;
    transferAmountCents: number;
  };
}

export const DEFAULT_TARGET_PROFILE: TargetProfile = {
  routes: {
    login: '/login',
    dashboard: '/dashboard',
    orders: '/orders',
    transfers: '/transfers',
    profile: '/profile',
    apiLogin: '/api/auth/login',
    apiOrders: '/api/orders',
    apiTransfers: '/api/transfers',
    openapi: '/openapi.json',
  },
  auth: {
    email: 'alice@acme.test',
    password: 'Password123!',
  },
  idor: {
    crossTenantOrderId: 'ord-globex-1',
    ownOrderId: 'ord-acme-1',
  },
  locale: {
    currency: 'CAD',
    timezone: 'America/Toronto',
  },
  selectors: {
    loginEmail: '#email',
    loginPassword: '#password',
    loginSubmit: '#login-submit',
    transferForm: '#transfer-form',
    transferRecipient: '#tx-recipient',
    transferAmount: '#tx-amount',
    transferSubmit: '#transfer-submit',
    transferStatus: '#transfer-status',
    currentBalance: '#current-balance',
    searchEcho: '#search-echo',
  },
  testData: {
    transferRecipient: 'Metro Clearing Ltd',
    transferAmountCents: 1000,
  },
};

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function mergeStringSection<T extends Record<string, string>>(defaults: T, raw: unknown, sectionName: string): T {
  if (raw === undefined) return { ...defaults };
  if (!isPlainObject(raw)) {
    throw new Error(`Invalid TargetProfile.${sectionName}: expected JSON object`);
  }
  const out = { ...defaults };
  for (const key of Object.keys(defaults) as Array<keyof T>) {
    const val = raw[key as string];
    if (val !== undefined && val !== null) {
      if (typeof val !== 'string') {
        throw new Error(`Invalid TargetProfile.${sectionName}.${String(key)}: expected string`);
      }
      out[key] = val as T[keyof T];
    }
  }
  return out;
}

export function loadTargetProfile(profilePath?: string): TargetProfile {
  const pathToLoad = profilePath ?? process.env.GHOSTUSER_TARGET_PROFILE?.trim();
  if (!pathToLoad) {
    return structuredClone(DEFAULT_TARGET_PROFILE);
  }
  const raw = fs.readFileSync(pathToLoad, 'utf8');
  const parsed: unknown = JSON.parse(raw);
  if (!isPlainObject(parsed)) {
    throw new Error('Invalid TargetProfile: root must be a JSON object');
  }
  let transferAmountCents = DEFAULT_TARGET_PROFILE.testData.transferAmountCents;
  let transferRecipient = DEFAULT_TARGET_PROFILE.testData.transferRecipient;
  if (parsed.testData !== undefined) {
    if (!isPlainObject(parsed.testData)) {
      throw new Error('Invalid TargetProfile.testData: expected JSON object');
    }
    if (parsed.testData.transferRecipient !== undefined && parsed.testData.transferRecipient !== null) {
      if (typeof parsed.testData.transferRecipient !== 'string' || !parsed.testData.transferRecipient.trim()) {
        throw new Error('Invalid TargetProfile.testData.transferRecipient: expected non-empty string');
      }
      transferRecipient = parsed.testData.transferRecipient;
    }
    if (parsed.testData.transferAmountCents !== undefined && parsed.testData.transferAmountCents !== null) {
      const amt = parsed.testData.transferAmountCents;
      if (typeof amt !== 'number' || !Number.isInteger(amt) || amt <= 0) {
        throw new Error('Invalid TargetProfile.testData.transferAmountCents: expected positive integer');
      }
      transferAmountCents = amt;
    }
  }
  return {
    routes: mergeStringSection(DEFAULT_TARGET_PROFILE.routes, parsed.routes, 'routes'),
    auth: mergeStringSection(DEFAULT_TARGET_PROFILE.auth, parsed.auth, 'auth'),
    idor: mergeStringSection(DEFAULT_TARGET_PROFILE.idor, parsed.idor, 'idor'),
    locale: mergeStringSection(DEFAULT_TARGET_PROFILE.locale, parsed.locale, 'locale'),
    selectors: mergeStringSection(DEFAULT_TARGET_PROFILE.selectors, parsed.selectors, 'selectors'),
    testData: { transferRecipient, transferAmountCents },
  };
}
