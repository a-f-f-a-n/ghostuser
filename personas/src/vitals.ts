import type { Page } from 'playwright';
import type { WebVitals } from './types';

export const WEB_VITALS_INIT_SCRIPT = `
(() => {
  window.__ghostuserVitals = { lcp_ms: 0, cls: 0, inp_ms: 0 };
  try {
    new PerformanceObserver((list) => {
      const entries = list.getEntries();
      const last = entries[entries.length - 1];
      if (last) {
        window.__ghostuserVitals.lcp_ms = Math.round(last.startTime);
      }
    }).observe({ type: 'largest-contentful-paint', buffered: true });
  } catch {}
  try {
    new PerformanceObserver((list) => {
      for (const entry of list.getEntries()) {
        if (!entry.hadRecentInput) {
          window.__ghostuserVitals.cls = Number((window.__ghostuserVitals.cls + entry.value).toFixed(4));
        }
      }
    }).observe({ type: 'layout-shift', buffered: true });
  } catch {}
  try {
    new PerformanceObserver((list) => {
      for (const entry of list.getEntries()) {
        if (entry.duration > window.__ghostuserVitals.inp_ms) {
          window.__ghostuserVitals.inp_ms = Math.round(entry.duration);
        }
      }
    }).observe({ type: 'event', buffered: true, durationThreshold: 16 });
  } catch {}
})();
`;

export async function collectWebVitals(page: Page): Promise<WebVitals> {
  const vitals = await page.evaluate(() => {
    const v = (window as unknown as { __ghostuserVitals?: WebVitals }).__ghostuserVitals;
    const nav = performance.getEntriesByType('navigation')[0] as PerformanceNavigationTiming | undefined;
    const fallbackLcp = nav ? Math.round(nav.domContentLoadedEventEnd) : 0;
    return {
      lcp_ms: v && v.lcp_ms > 0 ? v.lcp_ms : fallbackLcp,
      cls: v ? v.cls : 0,
      inp_ms: v ? v.inp_ms : 0,
    };
  });
  return vitals;
}

export async function inspectLayoutAndImages(page: Page): Promise<{
  overflowPx: number;
  brokenImages: string[];
}> {
  return page.evaluate(() => {
    const overflowPx = Math.max(
      0,
      document.documentElement.scrollWidth - document.documentElement.clientWidth,
    );
    const brokenImages: string[] = [];
    for (const img of Array.from(document.querySelectorAll('img'))) {
      if (!img.complete || img.naturalWidth === 0) {
        brokenImages.push(img.getAttribute('src') || img.alt || 'img');
      }
    }
    return { overflowPx, brokenImages };
  });
}
