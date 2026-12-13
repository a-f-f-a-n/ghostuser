import { context, propagation, SpanKind, SpanStatusCode, trace } from '@opentelemetry/api';
import { W3CTraceContextPropagator } from '@opentelemetry/core';
import { OTLPTraceExporter } from '@opentelemetry/exporter-trace-otlp-http';
import { Resource } from '@opentelemetry/resources';
import { BatchSpanProcessor } from '@opentelemetry/sdk-trace-base';
import { NodeTracerProvider } from '@opentelemetry/sdk-trace-node';
import { ATTR_SERVICE_NAME } from '@opentelemetry/semantic-conventions';
import type { NextFunction, Request, Response } from 'express';
import { activeChaosNames } from './chaos';

let initialized = false;
let tracerProvider: NodeTracerProvider | null = null;

export function initTracing(): void {
  if (initialized) return;
  initialized = true;

  propagation.setGlobalPropagator(new W3CTraceContextPropagator());

  const otlpEndpoint = process.env.OTEL_EXPORTER_OTLP_ENDPOINT?.trim();
  const resource = new Resource({
    [ATTR_SERVICE_NAME]: process.env.OTEL_SERVICE_NAME || 'demo-target',
  });

  if (otlpEndpoint) {
    const tracesUrl = otlpEndpoint.endsWith('/v1/traces')
      ? otlpEndpoint
      : `${otlpEndpoint.replace(/\/$/, '')}/v1/traces`;
    const exporter = new OTLPTraceExporter({ url: tracesUrl });
    tracerProvider = new NodeTracerProvider({
      resource,
      spanProcessors: [new BatchSpanProcessor(exporter)],
    });
    tracerProvider.register();
  } else {
    tracerProvider = new NodeTracerProvider({ resource });
    tracerProvider.register();
  }
}

export async function shutdownTracing(): Promise<void> {
  if (!tracerProvider) return;
  try {
    await tracerProvider.shutdown();
  } catch {
    // Ignore shutdown errors if exporter endpoint is unreachable
  }
}

export function tracingMiddleware(req: Request, res: Response, next: NextFunction): void {
  const tracer = trace.getTracer('northstar-demo-target');
  const extractedCtx = propagation.extract(context.active(), req.headers);

  const span = tracer.startSpan(
    `${req.method} ${req.path}`,
    {
      kind: SpanKind.SERVER,
      attributes: {
        'http.method': req.method,
        'http.route': req.path,
        'http.target': req.originalUrl,
        'ghostuser.chaos_flags': activeChaosNames().join(',') || 'none',
      },
    },
    extractedCtx,
  );

  const spanCtx = span.spanContext();
  if (spanCtx.traceId && !/^0+$/.test(spanCtx.traceId)) {
    res.setHeader('X-Trace-Id', spanCtx.traceId);
  }

  let ended = false;
  const finalizeSpan = (aborted: boolean) => {
    if (ended) return;
    ended = true;
    const matchedRoute = req.route?.path ? `${req.baseUrl || ''}${String(req.route.path)}` : 'unmatched';
    span.updateName(`${req.method} ${matchedRoute}`);
    span.setAttribute('http.route', matchedRoute);
    if (aborted) {
      span.setAttribute('http.aborted', true);
    }
    span.setAttribute('http.status_code', res.statusCode);
    const tenantId = (req as Request & { authUser?: { tenantId?: string } }).authUser?.tenantId;
    if (tenantId) {
      span.setAttribute('tenant.id', tenantId);
    }
    if (aborted || res.statusCode >= 500) {
      span.setStatus({
        code: SpanStatusCode.ERROR,
        message: aborted ? 'Client connection closed' : `HTTP ${res.statusCode}`,
      });
    } else {
      span.setStatus({ code: SpanStatusCode.OK });
    }
    span.end();
  };

  res.on('finish', () => finalizeSpan(false));
  res.on('close', () => {
    if (!res.writableEnded) {
      finalizeSpan(true);
    }
  });

  context.with(trace.setSpan(extractedCtx, span), () => {
    next();
  });
}
