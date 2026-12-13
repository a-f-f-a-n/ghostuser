import crypto from 'node:crypto';

export interface TraceContext {
  traceparent: string;
  traceId: string;
  spanId: string;
  parentSpanId?: string;
}

const TRACEPARENT_RE = /^00-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}$/;
const ZERO_TRACE_ID = '00000000000000000000000000000000';
const ZERO_SPAN_ID = '0000000000000000';

export function parseTraceparentExact(tp?: string): TraceContext | null {
  if (!tp) return null;
  const match = TRACEPARENT_RE.exec(tp.trim().toLowerCase());
  if (!match || match[1] === ZERO_TRACE_ID || match[2] === ZERO_SPAN_ID) {
    return null;
  }
  return {
    traceId: match[1],
    spanId: match[2],
    traceparent: `00-${match[1]}-${match[2]}-01`,
  };
}

export function parseOrCreateTraceContext(existingTraceparent?: string): TraceContext {
  const newSpanId = crypto.randomBytes(8).toString('hex');
  const parsed = parseTraceparentExact(existingTraceparent);
  if (parsed) {
    return {
      traceId: parsed.traceId,
      spanId: newSpanId,
      parentSpanId: parsed.spanId,
      traceparent: `00-${parsed.traceId}-${newSpanId}-01`,
    };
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
  parentSpanId?: string;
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

  const parentSpanId = opts.parentSpanId ?? opts.traceCtx.parentSpanId;
  const startNano = (BigInt(Math.round(opts.startTimeMs)) * 1_000_000n).toString();
  const endNano = (BigInt(Math.round(opts.endTimeMs)) * 1_000_000n).toString();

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
                ...(parentSpanId ? { parentSpanId } : {}),
                name: opts.name,
                kind: 3, // CLIENT
                startTimeUnixNano: startNano,
                endTimeUnixNano: endNano,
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
