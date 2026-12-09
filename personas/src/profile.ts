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
  selectors: {
    loginEmail: string;
    loginPassword: string;
    loginSubmit: string;
    transferSubmit: string;
    searchEcho: string;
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
  selectors: {
    loginEmail: '#email',
    loginPassword: '#password',
    loginSubmit: '#login-submit',
    transferSubmit: '#transfer-submit',
    searchEcho: '#search-echo',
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
    selectors: { ...DEFAULT_TARGET_PROFILE.selectors, ...(parsed.selectors ?? {}) },
  };
}
