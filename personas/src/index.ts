import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import http from 'node:http';
import path from 'node:path';
import { closeSharedBrowser, executePersonasRun } from './runner';
import { ALL_PERSONAS, type PersonaName, type ReplayManifest, type RunRequest } from './types';

function parseArg(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx !== -1 && idx + 1 < args.length) {
    return args[idx + 1];
  }
  return undefined;
}

function validateHttpUrl(raw: string): string {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    throw new Error(`Invalid target_url: ${raw}`);
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') {
    throw new Error(`Unsupported target_url protocol: ${u.protocol} (expected http: or https:)`);
  }
  return u.toString().replace(/\/$/, '');
}

function confineArtifactsDir(requested: string | undefined, baseDir: string): string {
  const baseResolved = path.resolve(baseDir);
  if (!requested || !requested.trim()) {
    return baseResolved;
  }
  const resolved = path.resolve(baseResolved, requested);
  if (resolved !== baseResolved && !resolved.startsWith(`${baseResolved}${path.sep}`)) {
    throw new Error(`artifacts_dir must reside within ${baseResolved}`);
  }
  return resolved;
}

async function runCli(args: string[]): Promise<void> {
  const targetUrl = validateHttpUrl(parseArg(args, '--target') || process.env.TARGET_URL || 'http://localhost:3000');
  const runId = parseArg(args, '--run-id') || `cli-${Date.now()}`;
  const outPath = parseArg(args, '--out') || 'personas-report.json';
  const artifactsDir = parseArg(args, '--artifacts-dir') || process.env.ARTIFACTS_DIR || './artifacts';
  const rawPersonas = parseArg(args, '--personas') || 'all';
  const traceparent = parseArg(args, '--traceparent');
  const modeArg = parseArg(args, '--mode');
  if (modeArg && modeArg !== 'full' && modeArg !== 'canary' && modeArg !== 'pr_gate') {
    throw new Error(`Invalid --mode ${modeArg} (expected full, canary, or pr_gate)`);
  }
  const mode = (modeArg === 'canary' ? 'canary' : 'full') as 'full' | 'canary';
  const seedArg = parseArg(args, '--seed');
  let seed: number | undefined;
  if (seedArg !== undefined) {
    const parsedSeed = Number(seedArg);
    if (!Number.isFinite(parsedSeed)) {
      throw new Error(`Invalid --seed value: ${seedArg}`);
    }
    seed = parsedSeed >>> 0;
  }

  let personas: PersonaName[];
  if (rawPersonas === 'all') {
    personas = [...ALL_PERSONAS];
  } else {
    const tokens = rawPersonas.split(',').map((s) => s.trim()).filter(Boolean);
    const invalid = tokens.filter((s) => !(ALL_PERSONAS as string[]).includes(s));
    if (invalid.length > 0 || tokens.length === 0) {
      throw new Error(`Invalid --personas value: ${rawPersonas}`);
    }
    personas = tokens as PersonaName[];
  }

  const result = await executePersonasRun({
    run_id: runId,
    target_url: targetUrl,
    personas,
    traceparent,
    mode,
    artifacts_dir: artifactsDir,
    seed,
    record_replay: args.includes('--record-replay'),
  });

  await fs.mkdir(path.dirname(path.resolve(outPath)), { recursive: true });
  await fs.writeFile(outPath, JSON.stringify(result, null, 2), 'utf8');
  console.log(
    JSON.stringify({
      run_id: result.run_id,
      status: result.status,
      duration_ms: result.duration_ms,
      personas: result.results.map((r) => ({
        persona: r.persona,
        status: r.status,
        defects: r.defects.length,
        replay_path: r.replay_path,
      })),
    }),
  );
  if (result.status !== 'passed' && args.includes('--fail-on-error')) {
    process.exitCode = 1;
  }
}

async function replayCli(args: string[]): Promise<void> {
  const manifestPath = parseArg(args, '--manifest');
  if (!manifestPath) {
    throw new Error('--manifest <path-to-replay.json> is required');
  }
  const raw = await fs.readFile(manifestPath, 'utf8');
  const manifest = JSON.parse(raw) as Partial<ReplayManifest>;
  if (
    !manifest ||
    typeof manifest !== 'object' ||
    typeof manifest.persona !== 'string' ||
    !(ALL_PERSONAS as string[]).includes(manifest.persona) ||
    typeof manifest.target_url !== 'string' ||
    !manifest.environment ||
    (manifest.environment.mode !== 'full' && manifest.environment.mode !== 'canary')
  ) {
    throw new Error('Malformed replay manifest: missing valid persona, target_url, or environment.mode');
  }

  const targetUrl = validateHttpUrl(parseArg(args, '--target') || manifest.target_url);
  const artifactsDir = parseArg(args, '--artifacts-dir') || process.env.ARTIFACTS_DIR || './artifacts';
  const replayRunId = parseArg(args, '--run-id') || `replay-${manifest.run_id || 'manual'}-${Date.now()}`;

  const result = await executePersonasRun({
    run_id: replayRunId,
    target_url: targetUrl,
    personas: [manifest.persona],
    traceparent: manifest.traceparent,
    mode: manifest.environment.mode,
    artifacts_dir: artifactsDir,
    seed: typeof manifest.random_seed === 'number' ? manifest.random_seed : undefined,
    record_replay: true,
    replay_manifest: manifest as ReplayManifest,
  });

  console.log(JSON.stringify(result, null, 2));
}

const MAX_BODY_BYTES = 1024 * 1024;
const MAX_QUEUE_DEPTH = 16;

function sendJson(res: http.ServerResponse, status: number, body: unknown): void {
  if (res.writableEnded || res.destroyed) return;
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(body));
}

export function validateAndNormalizeHttpRunRequest(rawPayload: unknown, headerTraceparent: unknown): RunRequest {
  if (typeof rawPayload !== 'object' || rawPayload === null || Array.isArray(rawPayload)) {
    throw new Error('Request body must be a JSON object');
  }
  const payload = rawPayload as Record<string, unknown>;
  const baseArtifactsDir = process.env.ARTIFACTS_DIR || '/data/artifacts';

  let runId = `run-${Date.now()}`;
  if (payload.run_id !== undefined) {
    if (typeof payload.run_id !== 'string' || !payload.run_id.trim()) {
      throw new Error('run_id must be a non-empty string');
    }
    runId = payload.run_id;
  }

  const rawTarget =
    payload.target_url !== undefined
      ? payload.target_url
      : process.env.TARGET_URL || 'http://demo-target:3000';
  if (typeof rawTarget !== 'string' || !rawTarget.trim()) {
    throw new Error('target_url must be a non-empty string');
  }
  const targetUrl = validateHttpUrl(rawTarget);

  let personas: PersonaName[] | undefined;
  if (payload.personas !== undefined) {
    if (!Array.isArray(payload.personas) || payload.personas.length === 0) {
      throw new Error('personas must be a non-empty array of valid persona names');
    }
    for (const p of payload.personas) {
      if (typeof p !== 'string' || !(ALL_PERSONAS as string[]).includes(p)) {
        throw new Error(`Invalid persona: ${String(p)}`);
      }
    }
    personas = payload.personas as PersonaName[];
  }

  const rawManifest = payload.replay_manifest as Partial<ReplayManifest> | undefined;
  const manifestMode = rawManifest?.environment?.mode;
  let mode: 'full' | 'canary' = manifestMode === 'canary' ? 'canary' : 'full';
  if (payload.mode !== undefined) {
    if (payload.mode !== 'full' && payload.mode !== 'canary' && payload.mode !== 'pr_gate') {
      throw new Error('mode must be full, canary, or pr_gate');
    }
    mode = payload.mode === 'canary' ? 'canary' : 'full';
  }

  let seed: number | undefined;
  if (payload.seed !== undefined && payload.seed !== null) {
    if (typeof payload.seed !== 'number' || !Number.isFinite(payload.seed)) {
      throw new Error('seed must be a finite number');
    }
    seed = payload.seed >>> 0;
  }

  let traceparent: string | undefined;
  if (payload.traceparent !== undefined && payload.traceparent !== null) {
    if (typeof payload.traceparent !== 'string') {
      throw new Error('traceparent must be a string');
    }
    traceparent = payload.traceparent;
  } else if (typeof headerTraceparent === 'string') {
    traceparent = headerTraceparent;
  }

  if (payload.artifacts_dir !== undefined && typeof payload.artifacts_dir !== 'string') {
    throw new Error('artifacts_dir must be a string');
  }
  const artifactsDir = confineArtifactsDir(
    typeof payload.artifacts_dir === 'string' ? payload.artifacts_dir : undefined,
    baseArtifactsDir,
  );

  return {
    run_id: runId,
    target_url: targetUrl,
    personas,
    traceparent,
    mode,
    artifacts_dir: artifactsDir,
    seed,
    record_replay: Boolean(payload.record_replay),
    replay_manifest: payload.replay_manifest as ReplayManifest | undefined,
  };
}

function sha256Equal(a: string, b: string): boolean {
  const ha = crypto.createHash('sha256').update(a).digest();
  const hb = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(ha, hb);
}

export function isAuthorizedWorkerRequest(
  headers: http.IncomingHttpHeaders,
  env: NodeJS.ProcessEnv = process.env,
): boolean {
  const expected = (env.RUNNER_API_KEY || env.CONTROL_PLANE_API_KEY || '').trim();
  if (!expected) {
    return true;
  }
  const rawApiKey = headers['x-api-key'];
  let provided = typeof rawApiKey === 'string' ? rawApiKey.trim() : '';
  if (!provided) {
    const rawAuth = headers.authorization;
    if (typeof rawAuth === 'string' && rawAuth.trim().toLowerCase().startsWith('bearer ')) {
      provided = rawAuth.trim().slice(7).trim();
    }
  }
  if (!provided) {
    return false;
  }
  return sha256Equal(provided, expected);
}

export function isAllowedTargetOrigin(
  targetUrl: string,
  env: NodeJS.ProcessEnv = process.env,
): boolean {
  let targetOrigin: string;
  try {
    const u = new URL(targetUrl);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') {
      return false;
    }
    targetOrigin = u.origin;
  } catch {
    return false;
  }
  const rawList = (env.ALLOWED_TARGET_ORIGINS || '').trim();
  if (rawList) {
    const entries = rawList
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    if (entries.includes('*')) {
      return true;
    }
    for (const entry of entries) {
      try {
        if (new URL(entry).origin === targetOrigin) {
          return true;
        }
      } catch {
        // Ignore invalid entry in allowlist
      }
    }
    return false;
  }
  const defaultTarget = (env.TARGET_URL || 'http://demo-target:3000').trim();
  try {
    return new URL(defaultTarget).origin === targetOrigin;
  } catch {
    return false;
  }
}

function startHttpServer(port: number): void {
  let runQueue: Promise<void> = Promise.resolve();
  let queuedCount = 0;

  const enqueueRun = <T>(fn: () => Promise<T>): Promise<T> => {
    queuedCount += 1;
    const next = runQueue.then(fn, fn);
    runQueue = next.then(
      () => undefined,
      () => undefined,
    );
    return next.finally(() => {
      queuedCount = Math.max(0, queuedCount - 1);
    });
  };

  const server = http.createServer((req, res) => {
    const url = req.url || '/';
    if (req.method === 'GET' && url === '/health') {
      sendJson(res, 200, { status: 'ok', service: 'ghostuser-personas', personas: ALL_PERSONAS });
      return;
    }

    if (req.method === 'POST' && url === '/run') {
      if (!isAuthorizedWorkerRequest(req.headers)) {
        sendJson(res, 401, { error: 'unauthorized', message: 'Valid worker API key required' });
        req.resume();
        return;
      }
      const chunks: Buffer[] = [];
      let totalBytes = 0;
      let aborted = false;

      req.on('error', () => {
        aborted = true;
      });

      req.on('data', (chunk: Buffer) => {
        if (aborted) return;
        totalBytes += chunk.length;
        if (totalBytes > MAX_BODY_BYTES) {
          aborted = true;
          sendJson(res, 413, { error: 'payload_too_large', message: 'Request body exceeds 1 MiB limit' });
          req.destroy();
          return;
        }
        chunks.push(chunk);
      });

      req.on('end', async () => {
        if (aborted) return;
        let parsed: unknown;
        try {
          const bodyStr = Buffer.concat(chunks).toString('utf8');
          parsed = bodyStr ? JSON.parse(bodyStr) : {};
        } catch {
          sendJson(res, 400, { error: 'bad_request', message: 'Invalid JSON payload' });
          return;
        }

        let runReq: RunRequest;
        try {
          runReq = validateAndNormalizeHttpRunRequest(parsed, req.headers.traceparent);
        } catch (err) {
          sendJson(res, 400, {
            error: 'bad_request',
            message: err instanceof Error ? err.message : String(err),
          });
          return;
        }

        if (!isAllowedTargetOrigin(runReq.target_url)) {
          sendJson(res, 403, {
            error: 'forbidden_target_url',
            message: 'target_url origin is not allowed',
          });
          return;
        }

        if (queuedCount >= MAX_QUEUE_DEPTH) {
          sendJson(res, 429, { error: 'queue_full', message: 'Too many queued persona runs' });
          return;
        }

        try {
          const result = await enqueueRun(() => executePersonasRun(runReq, { reuseBrowser: true }));
          sendJson(res, 200, result);
        } catch (err) {
          sendJson(res, 500, {
            error: 'runner_error',
            message: err instanceof Error ? err.message : String(err),
          });
        }
      });
      return;
    }

    sendJson(res, 404, { error: 'not_found' });
  });

  server.headersTimeout = 10_000;
  server.keepAliveTimeout = 30_000;

  server.listen(port, '0.0.0.0', () => {
    console.log(`ghostuser-personas HTTP daemon listening on http://0.0.0.0:${port}`);
  });

  let shuttingDown = false;
  const finishShutdown = async () => {
    if (shuttingDown) return;
    shuttingDown = true;
    await closeSharedBrowser();
    process.exit(0);
  };

  const shutdown = (sig: string): void => {
    console.log(`ghostuser-personas shutting down on ${sig}`);
    server.close(() => {
      void finishShutdown();
    });
    server.closeIdleConnections?.();
    setTimeout(() => {
      void finishShutdown();
    }, 5000).unref();
  };

  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const cmd = args[0] || 'serve';
  if (cmd === 'run') {
    await runCli(args.slice(1));
  } else if (cmd === 'replay') {
    await replayCli(args.slice(1));
  } else {
    const port = Number(parseArg(args, '--port') || process.env.PORT || 8091);
    startHttpServer(port);
  }
}

if (typeof require !== 'undefined' && require.main === module) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
