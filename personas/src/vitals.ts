import type { Page } from 'playwright';
import type { WebVitals } from './types';

export const WEB_VITALS_INIT_SCRIPT = `
(() => {
  window.__ghostuserVitals = {
    lcp_ms: 0,
    cls: 0,
    inp_ms: 0,
    lcp_observed: false,
    cls_observed: false,
    inp_observed: false,
  };
  try {
    new PerformanceObserver((list) => {
      const entries = list.getEntries();
      const last = entries[entries.length - 1];
      if (last) {
        window.__ghostuserVitals.lcp_ms = Math.round(last.startTime);
        window.__ghostuserVitals.lcp_observed = true;
      }
    }).observe({ type: 'largest-contentful-paint', buffered: true });
  } catch {}
  try {
    let sessionVal = 0;
    let sessionStart = 0;
    let prevTime = 0;
    let maxCls = 0;
    new PerformanceObserver((list) => {
      for (const entry of list.getEntries()) {
        if (!entry.hadRecentInput) {
          window.__ghostuserVitals.cls_observed = true;
          if (sessionVal > 0 && entry.startTime - prevTime < 1000 && entry.startTime - sessionStart < 5000) {
            sessionVal += entry.value;
          } else {
            sessionStart = entry.startTime;
            sessionVal = entry.value;
          }
          prevTime = entry.startTime;
          if (sessionVal > maxCls) {
            maxCls = sessionVal;
          }
          window.__ghostuserVitals.cls = Number(maxCls.toFixed(4));
        }
      }
    }).observe({ type: 'layout-shift', buffered: true });
  } catch {}
  try {
    new PerformanceObserver((list) => {
      for (const entry of list.getEntries()) {
        if (entry.interactionId && entry.interactionId > 0) {
          window.__ghostuserVitals.inp_observed = true;
          if (entry.duration > window.__ghostuserVitals.inp_ms) {
            window.__ghostuserVitals.inp_ms = Math.round(entry.duration);
          }
        }
      }
    }).observe({ type: 'event', buffered: true, durationThreshold: 16 });
  } catch {}
})();
`;

export async function collectWebVitals(page: Page): Promise<WebVitals> {
  const vitals = await page.evaluate(() => {
    const v = (window as unknown as { __ghostuserVitals?: WebVitals }).__ghostuserVitals;
    return {
      lcp_ms: v && v.lcp_observed ? Math.round(v.lcp_ms) : 0,
      cls: v && v.cls_observed ? v.cls : 0,
      inp_ms: v && v.inp_observed ? Math.round(v.inp_ms) : 0,
      lcp_observed: Boolean(v?.lcp_observed),
      cls_observed: Boolean(v?.cls_observed),
      inp_observed: Boolean(v?.inp_observed),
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
      if (img.loading === 'lazy') {
        const rect = img.getBoundingClientRect();
        const style = window.getComputedStyle(img);
        if (
          style.display === 'none' ||
          (rect.width === 0 && rect.height === 0) ||
          rect.top > window.innerHeight
        ) {
          continue;
        }
      }
      if (!img.complete || img.naturalWidth === 0) {
        brokenImages.push(img.getAttribute('src') || img.alt || 'img');
      }
    }
    return { overflowPx, brokenImages };
  });
}
