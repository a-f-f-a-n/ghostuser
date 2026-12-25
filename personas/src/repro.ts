function shellQuote(val: string): string {
  return `'${val.replace(/'/g, `'\\''`)}'`;
}

function jsSingleQuote(val: string): string {
  return `'${val.replace(/\\/g, '\\\\').replace(/'/g, "\\'").replace(/\r/g, '\\r').replace(/\n/g, '\\n')}'`;
}

function isSafeCookieHeader(value: string): boolean {
  const segments = value
    .split(';')
    .map((s) => s.trim())
    .filter(Boolean);
  if (segments.length === 0) {
    return false;
  }
  return segments.every(
    (seg) =>
      /^<[^>]+>$/.test(seg) ||
      /^[^=;\s]+=(<[^>]+>|expired_invalid_token[a-zA-Z0-9_-]*)$/i.test(seg),
  );
}

function redactHeaderValue(key: string, value: string): string {
  const lower = key.toLowerCase();
  if (lower === 'authorization' && !/^Bearer\s+<[^>]+>$/i.test(value.trim())) {
    return 'Bearer <TOKEN>';
  }
  if (
    (lower === 'x-api-key' ||
      lower === 'x-auth-token' ||
      lower === 'x-csrf-token' ||
      lower === 'proxy-authorization') &&
    !/^<[^>]+>$/.test(value.trim())
  ) {
    return '<REDACTED>';
  }
  if (lower === 'cookie' && !isSafeCookieHeader(value)) {
    return '<COOKIE>';
  }
  return value;
}

export function buildCurlRepro(opts: {
  method: string;
  url: string;
  headers?: Record<string, string>;
  body?: unknown;
  form?: Record<string, string>;
}): string {
  const method = opts.method.toUpperCase().replace(/[^A-Z]/g, '') || 'GET';
  const parts = [`curl -i -X ${method} ${shellQuote(opts.url)}`];
  for (const [k, v] of Object.entries(opts.headers ?? {})) {
    const cleanKey = k.replace(/[\r\n:]/g, '');
    parts.push(`-H ${shellQuote(`${cleanKey}: ${redactHeaderValue(cleanKey, v)}`)}`);
  }
  if (opts.form !== undefined) {
    const encoded = new URLSearchParams(opts.form).toString();
    parts.push(`-H 'Content-Type: application/x-www-form-urlencoded'`);
    parts.push(`-d ${shellQuote(encoded)}`);
  } else if (opts.body !== undefined) {
    parts.push(`-H 'Content-Type: application/json'`);
    parts.push(`-d ${shellQuote(JSON.stringify(opts.body))}`);
  }
  return parts.join(' \\\n  ');
}

export function buildPlaywrightRepro(opts: {
  targetUrl: string;
  path: string;
  actionNote: string;
  selector?: string;
}): string {
  const fullUrl = `${opts.targetUrl.replace(/\/$/, '')}${opts.path}`;
  const safeNote = opts.actionNote.replace(/[\r\n]+/g, ' ');
  return [
    `import { chromium } from 'playwright';`,
    `const browser = await chromium.launch();`,
    `const page = await browser.newPage();`,
    `await page.goto(${jsSingleQuote(fullUrl)});`,
    opts.selector ? `await page.locator(${jsSingleQuote(opts.selector)}).waitFor();` : `// ${safeNote}`,
    `// Verify failure: ${safeNote}`,
    `await browser.close();`,
  ].join('\n');
}
