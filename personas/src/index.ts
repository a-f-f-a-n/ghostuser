import fs from 'node:fs/promises';
import http from 'node:http';
import path from 'node:path';
import { closeSharedBrowser, executePersonasRun } from './runner';
import { ALL_PERSONAS, type PersonaName, type RunRequest } from './types';

function parseArg(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx !== -1 && idx + 1 < args.length) {
    return args[idx + 1];
  }
  return undefined;
}

async function runCli(args: string[]): Promise<void> {
  const targetUrl = parseArg(args, '--target') || process.env.TARGET_URL || 'http://localhost:3000';
  const runId = parseArg(args, '--run-id') || `cli-${Date.now()}`;
  const outPath = parseArg(args, '--out') || 'personas-report.json';
  const artifactsDir = parseArg(args, '--artifacts-dir') || process.env.ARTIFACTS_DIR || './artifacts';
  const rawPersonas = parseArg(args, '--personas') || 'all';
  const traceparent = parseArg(args, '--traceparent');
  const mode = (parseArg(args, '--mode') === 'canary' ? 'canary' : 'full') as 'full' | 'canary';

  const personas: PersonaName[] =
    rawPersonas === 'all'
      ? [...ALL_PERSONAS]
      : (rawPersonas
          .split(',')
          .map((s) => s.trim())
          .filter((s) => (ALL_PERSONAS as string[]).includes(s)) as PersonaName[]);

  const result = await executePersonasRun({
    run_id: runId,
    target_url: targetUrl,
    personas,
    traceparent,
    mode,
    artifacts_dir: artifactsDir,
  });

  await fs.mkdir(path.dirname(path.resolve(outPath)), { recursive: true });
  await fs.writeFile(outPath, JSON.stringify(result, null, 2), 'utf8');
  console.log(
    JSON.stringify({
      run_id: result.run_id,
      status: result.status,
      duration_ms: result.duration_ms,
      personas: result.results.map((r) => ({ persona: r.persona, status: r.status, defects: r.defects.length })),
    }),
  );
  if (result.status !== 'passed' && args.includes('--fail-on-error')) {
    process.exitCode = 1;
  }
}

const MAX_BODY_BYTES = 1024 * 1024;

function startHttpServer(port: number): void {
  let runQueue: Promise<void> = Promise.resolve();

  const enqueueRun = <T>(fn: () => Promise<T>): Promise<T> => {
    const next = runQueue.then(fn, fn);
    runQueue = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  };

  const server = http.createServer((req, res) => {
    const url = req.url || '/';
    if (req.method === 'GET' && url === '/health') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'ok', service: 'ghostuser-personas', personas: ALL_PERSONAS }));
      return;
    }

    if (req.method === 'POST' && url === '/run') {
      const chunks: Buffer[] = [];
      let totalBytes = 0;
      let aborted = false;

      req.on('data', (chunk: Buffer) => {
        if (aborted) return;
        totalBytes += chunk.length;
        if (totalBytes > MAX_BODY_BYTES) {
          aborted = true;
          res.writeHead(413, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'payload_too_large', message: 'Request body exceeds 1 MiB limit' }));
          req.destroy();
          return;
        }
        chunks.push(chunk);
      });

      req.on('end', async () => {
        if (aborted) return;
        let payload: Partial<RunRequest>;
        try {
          const bodyStr = Buffer.concat(chunks).toString('utf8');
          payload = (bodyStr ? JSON.parse(bodyStr) : {}) as Partial<RunRequest>;
        } catch {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'bad_request', message: 'Invalid JSON payload' }));
          return;
        }

        try {
          const runReq: RunRequest = {
            run_id: payload.run_id || `run-${Date.now()}`,
            target_url: payload.target_url || process.env.TARGET_URL || 'http://demo-target:3000',
            personas: payload.personas,
            traceparent:
              payload.traceparent ||
              (typeof req.headers.traceparent === 'string' ? req.headers.traceparent : undefined),
            mode: payload.mode || 'full',
            artifacts_dir: payload.artifacts_dir || process.env.ARTIFACTS_DIR || '/data/artifacts',
          };
          const result = await enqueueRun(() => executePersonasRun(runReq, { reuseBrowser: true }));
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(result));
        } catch (err) {
          res.writeHead(500, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              error: 'runner_error',
              message: err instanceof Error ? err.message : String(err),
            }),
          );
        }
      });
      return;
    }

    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'not_found' }));
  });

  server.headersTimeout = 10_000;
  server.keepAliveTimeout = 30_000;

  server.listen(port, '0.0.0.0', () => {
    console.log(`ghostuser-personas HTTP daemon listening on http://0.0.0.0:${port}`);
  });

  const shutdown = (sig: string): void => {
    console.log(`ghostuser-personas shutting down on ${sig}`);
    server.close(async () => {
      await closeSharedBrowser();
      process.exit(0);
    });
    setTimeout(() => process.exit(0), 5000).unref();
  };

  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const cmd = args[0] || 'serve';
  if (cmd === 'run') {
    await runCli(args.slice(1));
  } else {
    const port = Number(parseArg(args, '--port') || process.env.PORT || 8091);
    startHttpServer(port);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
