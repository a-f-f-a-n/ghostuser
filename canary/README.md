# GhostUser Synthetic SRE Canary Daemon

The `ghostuser canary` subcommand runs a continuous, lightweight synthetic SRE probe daemon inside Linux or Docker containers.

## What It Does Every 60 Seconds
1. Generates a root OpenTelemetry span and W3C `traceparent` header (`00-<trace_id>-<span_id>-01`).
2. Triggers the Control Plane canary endpoint (or runs directly against `personas-runner` + `api-fuzzer` when running standalone), propagating `traceparent` into all browser and API requests.
3. Updates Prometheus telemetry (`ghostuser_probe_success`, `ghostuser_step_duration_seconds`, `ghostuser_cls_score`, `ghostuser_console_errors_total`, `ghostuser_api_schema_drift_total`, `ghostuser_canary_consecutive_failures`).
4. Tracks consecutive failures against `CANARY_FAILURE_THRESHOLD` (default `3`) and fires HMAC-SHA256 signed webhook alerts (`X-GhostUser-Signature: sha256=<hex>`) on threshold breach and subsequent recovery.

## Running Standalone
```bash
ghostuser canary
```
Or via Docker Compose (`canary` service under the `canary` profile in `docker-compose.yml`; run `make up-canary` or pass `--profile canary`). Do not enable `CANARY_ENABLED=true` on the Control Plane at the same time as the `canary` sidecar; the daemon checks `/api/v1/canary/status` on startup and exits cleanly if the embedded scheduler is already enabled. When `CONTROL_PLANE_API_KEY` is configured on the Control Plane, set the same `CONTROL_PLANE_API_KEY` env var on the canary daemon so probe triggers include the `X-API-Key` header.
