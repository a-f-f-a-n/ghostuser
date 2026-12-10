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

export function loadTargetProfile(profilePath?: string): TargetProfile {
  const pathToLoad = profilePath ?? process.env.GHOSTUSER_TARGET_PROFILE?.trim();
  if (!pathToLoad) {
    return structuredClone(DEFAULT_TARGET_PROFILE);
  }
  const raw = fs.readFileSync(pathToLoad, 'utf8');
  const parsed = JSON.parse(raw) as Partial<TargetProfile>;
  return {
    routes: { ...DEFAULT_TARGET_PROFILE.routes, ...(parsed.routes ?? {}) },
    auth: { ...DEFAULT_TARGET_PROFILE.auth, ...(parsed.auth ?? {}) },
    idor: { ...DEFAULT_TARGET_PROFILE.idor, ...(parsed.idor ?? {}) },
    locale: { ...DEFAULT_TARGET_PROFILE.locale, ...(parsed.locale ?? {}) },
    selectors: { ...DEFAULT_TARGET_PROFILE.selectors, ...(parsed.selectors ?? {}) },
    testData: { ...DEFAULT_TARGET_PROFILE.testData, ...(parsed.testData ?? {}) },
  };
}
