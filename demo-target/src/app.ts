import path from 'node:path';
import cookieParser from 'cookie-parser';
import express, { type NextFunction, type Request, type Response } from 'express';
import { metricsMiddleware, renderPrometheusMetrics } from './metrics';
import { buildOpenApiSpec } from './openapi';
import { buildApiRouter } from './routes/api';
import { buildWebRouter } from './routes/web';
import { initTracing, tracingMiddleware } from './tracing';

export function createApp(): express.Express {
  initTracing();
  const app = express();

  app.use(tracingMiddleware);
  app.use(metricsMiddleware);
  app.use(cookieParser());
  app.use(express.json({ limit: '16kb' }));
  app.use(express.urlencoded({ extended: false, limit: '16kb' }));

  app.use('/assets', express.static(path.join(__dirname, 'public', 'assets')));

  app.get('/openapi.json', (req, res) => {
    const host = req.get('host') || 'localhost:3000';
    const proto = req.protocol || 'http';
    res.json(buildOpenApiSpec(`${proto}://${host}`));
  });

  app.get('/metrics', (_req, res) => {
    res.setHeader('Content-Type', 'text/plain; version=0.0.4; charset=utf-8');
    res.send(renderPrometheusMetrics());
  });

  app.use('/api', buildApiRouter());
  app.use('/', buildWebRouter());

  // Map body-parser / malformed JSON errors to clean 4xx responses instead of 500
  app.use((err: Error & { status?: number; type?: string }, _req: Request, res: Response, _next: NextFunction) => {
    if (err.type === 'entity.too.large' || err.status === 413) {
      res.status(413).json({ error: 'payload_too_large', message: 'Request payload exceeds 16KB limit' });
      return;
    }
    if (err instanceof SyntaxError || err.status === 400) {
      res.status(400).json({ error: 'malformed_request', message: 'Invalid JSON or form payload' });
      return;
    }
    res.status(500).json({ error: 'internal_error', message: err.message || 'Unhandled server error' });
  });

  return app;
}
