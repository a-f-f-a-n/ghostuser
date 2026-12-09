export function buildCurlRepro(opts: {
  method: string;
  url: string;
  headers?: Record<string, string>;
  body?: unknown;
}): string {
  const parts = [`curl -i -X ${opts.method.toUpperCase()} '${opts.url}'`];
  for (const [k, v] of Object.entries(opts.headers ?? {})) {
    parts.push(`-H '${k}: ${v}'`);
  }
  if (opts.body !== undefined) {
    parts.push(`-H 'Content-Type: application/json'`);
    parts.push(`-d '${JSON.stringify(opts.body)}'`);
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
  return [
    `import { chromium } from 'playwright';`,
    `const browser = await chromium.launch();`,
    `const page = await browser.newPage();`,
    `await page.goto('${fullUrl}');`,
    opts.selector ? `await page.locator('${opts.selector}').waitFor();` : `// ${opts.actionNote}`,
    `// Verify failure: ${opts.actionNote}`,
    `await browser.close();`,
  ].join('\n');
}
