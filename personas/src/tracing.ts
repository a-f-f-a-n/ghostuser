import crypto from 'node:crypto';

export interface TraceContext {
  traceparent: string;
  traceId: string;
  spanId: string;
}

const TRACEPARENT_RE = /^00-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}$/;

export function parseOrCreateTraceContext(existingTraceparent?: string): TraceContext {
  const newSpanId = crypto.randomBytes(8).toString('hex');
  if (existingTraceparent) {
    const match = TRACEPARENT_RE.exec(existingTraceparent.trim().toLowerCase());
    if (match && match[1] !== '00000000000000000000000000000000') {
      const traceId = match[1];
      return {
        traceId,
        spanId: newSpanId,
        traceparent: `00-${traceId}-${newSpanId}-01`,
      };
    }
  }
  const traceId = crypto.randomBytes(16).toString('hex');
  return {
    traceId,
    spanId: newSpanId,
    traceparent: `00-${traceId}-${newSpanId}-01`,
  };
}

export async function emitOtlpSpan(opts: {
  endpoint?: string;
  serviceName?: string;
  name: string;
  traceCtx: TraceContext;
  startTimeMs: number;
  endTimeMs: number;
  statusOk: boolean;
  attributes?: Record<string, string | number | boolean>;
}): Promise<void> {
  const rawEndpoint = (opts.endpoint ?? process.env.OTEL_EXPORTER_OTLP_ENDPOINT ?? '').trim();
  if (!rawEndpoint) return;

  const url = rawEndpoint.endsWith('/v1/traces')
    ? rawEndpoint
    : `${rawEndpoint.replace(/\/$/, '')}/v1/traces`;

  const attrs = Object.entries(opts.attributes ?? {}).map(([key, val]) => {
    if (typeof val === 'number') {
      return { key, value: Number.isInteger(val) ? { intValue: String(val) } : { doubleValue: val } };
    }
    if (typeof val === 'boolean') {
      return { key, value: { boolValue: val } };
    }
    return { key, value: { stringValue: String(val) } };
  });

  const payload = {
    resourceSpans: [
      {
        resource: {
          attributes: [
            { key: 'service.name', value: { stringValue: opts.serviceName ?? 'ghostuser-personas' } },
          ],
        },
        scopeSpans: [
          {
            scope: { name: 'ghostuser.personas', version: '1.0.0' },
            spans: [
              {
                traceId: opts.traceCtx.traceId,
                spanId: opts.traceCtx.spanId,
                name: opts.name,
                kind: 3, // CLIENT
                startTimeUnixNano: String(Math.floor(opts.startTimeMs * 1e6)),
                endTimeUnixNano: String(Math.floor(opts.endTimeMs * 1e6)),
                attributes: attrs,
                status: { code: opts.statusOk ? 1 : 2 },
              },
            ],
          },
        ],
      },
    ],
  };

  try {
    await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(2000),
    });
  } catch {
    // Non-fatal if collector is unreachable during standalone CLI/unit runs
  }
}
