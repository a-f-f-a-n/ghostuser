import fs from 'node:fs/promises';
import path from 'node:path';
import type { Page } from 'playwright';

export interface ConsoleRecord {
  ts: string;
  type: 'console.error' | 'pageerror';
  text: string;
}

export interface PersonaArtifactPaths {
  runDir: string;
  traceZipAbs: string;
  traceZipRel: string;
  harAbs: string;
  harRel: string;
  screenshotAbs: string;
  screenshotRel: string;
  consoleAbs: string;
  consoleRel: string;
  replayAbs: string;
  replayRel: string;
}

export async function preparePersonaArtifacts(
  artifactsRoot: string,
  runId: string,
  persona: string,
): Promise<PersonaArtifactPaths> {
  const safeRunId = runId.replace(/[^a-zA-Z0-9_-]/g, '_');
  const safePersona = persona.replace(/[^a-zA-Z0-9_-]/g, '_');
  const runDir = path.join(artifactsRoot, safeRunId);
  await fs.mkdir(runDir, { recursive: true });

  const traceFile = `${safePersona}_trace.zip`;
  const harFile = `${safePersona}.har`;
  const screenshotFile = `${safePersona}_failure.png`;
  const consoleFile = `${safePersona}_console.json`;
  const replayFile = `${safePersona}_replay.json`;

  return {
    runDir,
    traceZipAbs: path.join(runDir, traceFile),
    traceZipRel: `${safeRunId}/${traceFile}`,
    harAbs: path.join(runDir, harFile),
    harRel: `${safeRunId}/${harFile}`,
    screenshotAbs: path.join(runDir, screenshotFile),
    screenshotRel: `${safeRunId}/${screenshotFile}`,
    consoleAbs: path.join(runDir, consoleFile),
    consoleRel: `${safeRunId}/${consoleFile}`,
    replayAbs: path.join(runDir, replayFile),
    replayRel: `${safeRunId}/${replayFile}`,
  };
}

export function screenshotPathForIndex(
  artifacts: PersonaArtifactPaths,
  index: number,
): { abs: string; rel: string } {
  if (index <= 0) {
    return { abs: artifacts.screenshotAbs, rel: artifacts.screenshotRel };
  }
  const suffix = `_failure_${index + 1}.png`;
  return {
    abs: artifacts.screenshotAbs.replace(/_failure\.png$/, suffix),
    rel: artifacts.screenshotRel.replace(/_failure\.png$/, suffix),
  };
}

export async function captureAnnotatedScreenshot(
  page: Page,
  screenshotAbs: string,
  opts: { selector?: string; title: string; traceId: string },
): Promise<boolean> {
  try {
    await page.evaluate(
      ({ selector, title, traceId }) => {
        const banner = document.createElement('div');
        banner.id = '__ghostuser_annotation_banner';
        banner.style.cssText =
          'position:fixed;top:8px;left:8px;right:8px;z-index:2147483647;background:#991B1B;color:#FFFFFF;padding:10px 14px;border-radius:8px;font-family:monospace;font-size:12px;box-shadow:0 4px 12px rgba(0,0,0,0.25);';
        banner.textContent = `[GhostUser Failure] ${title} | trace_id=${traceId}`;
        document.body.appendChild(banner);

        if (selector) {
          try {
            const target = document.querySelector(selector) as HTMLElement | null;
            if (target) {
              target.dataset.ghostuserPrevOutline = target.style.outline || '';
              target.style.outline = '3px solid #EF4444';
              target.scrollIntoView({ block: 'center', behavior: 'instant' as ScrollBehavior });
            }
          } catch {
            // Ignore invalid selector when annotating screenshot
          }
        }
      },
      { selector: opts.selector ?? '', title: opts.title, traceId: opts.traceId },
    );
    await page.screenshot({ path: screenshotAbs, fullPage: true });
    return true;
  } catch {
    return false;
  } finally {
    await page
      .evaluate((selector) => {
        document.getElementById('__ghostuser_annotation_banner')?.remove();
        if (selector) {
          try {
            const target = document.querySelector(selector) as HTMLElement | null;
            if (target) {
              target.style.outline = target.dataset.ghostuserPrevOutline || '';
            }
          } catch {
            // Ignore invalid selector on cleanup
          }
        }
      }, opts.selector ?? '')
      .catch(() => {});
  }
}

export async function writeConsoleLog(
  consoleAbs: string,
  records: ConsoleRecord[],
): Promise<void> {
  await fs.writeFile(consoleAbs, JSON.stringify(records, null, 2), 'utf8');
}

export async function writeReplayManifest(replayAbs: string, manifest: unknown): Promise<void> {
  await fs.writeFile(replayAbs, JSON.stringify(manifest, null, 2), 'utf8');
}
