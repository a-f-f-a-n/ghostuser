import type { NextFunction, Request, Response } from 'express';

const requestCounts = new Map<string, number>();
const errorCounts = new Map<string, number>();
let totalDurationSeconds = 0;
let totalObserved = 0;

export function metricsMiddleware(req: Request, res: Response, next: NextFunction): void {
  const start = process.hrtime.bigint();
  res.on('finish', () => {
    const durationNs = Number(process.hrtime.bigint() - start);
    const durationSec = durationNs / 1e9;
    totalDurationSeconds += durationSec;
    totalObserved += 1;

    const matched = req.route?.path ? `${req.baseUrl || ''}${String(req.route.path)}` : 'unmatched';
    const route = matched.replace(/"/g, '\\"');
    const key = `${req.method}|${route}|${res.statusCode}`;
    requestCounts.set(key, (requestCounts.get(key) ?? 0) + 1);
    if (res.statusCode >= 500) {
      const errKey = `${req.method}|${route}`;
      errorCounts.set(errKey, (errorCounts.get(errKey) ?? 0) + 1);
    }
  });
  next();
}

export function renderPrometheusMetrics(): string {
  const lines: string[] = [
    '# HELP northstar_http_requests_total Total HTTP requests handled by demo-target',
    '# TYPE northstar_http_requests_total counter',
  ];
  for (const [key, count] of requestCounts.entries()) {
    const [method, route, status] = key.split('|');
    lines.push(
      `northstar_http_requests_total{method="${method}",route="${route}",status="${status}"} ${count}`,
    );
  }
  lines.push('# HELP northstar_http_5xx_total Total 5xx server errors emitted by demo-target');
  lines.push('# TYPE northstar_http_5xx_total counter');
  for (const [key, count] of errorCounts.entries()) {
    const [method, route] = key.split('|');
    lines.push(`northstar_http_5xx_total{method="${method}",route="${route}"} ${count}`);
  }
  lines.push('# HELP northstar_http_request_duration_seconds_sum Cumulative HTTP request duration in seconds');
  lines.push('# TYPE northstar_http_request_duration_seconds_sum counter');
  lines.push(`northstar_http_request_duration_seconds_sum ${totalDurationSeconds.toFixed(6)}`);
  lines.push('# HELP northstar_http_request_duration_seconds_count Total timed HTTP requests');
  lines.push('# TYPE northstar_http_request_duration_seconds_count counter');
  lines.push(`northstar_http_request_duration_seconds_count ${totalObserved}`);
  return lines.join('\n') + '\n';
}
