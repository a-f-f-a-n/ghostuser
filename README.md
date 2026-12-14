# GhostUser

GhostUser is a multi-service regression-gating, contract-fuzzing, and synthetic SRE reliability system. It pairs Playwright browser fault-injection workers (`personas/`) and a stateful OpenAPI 3.0.3 fuzzer (`api-suite/`) with a Go control plane (`control-plane/`) that computes stable defect fingerprints, evaluates fail-closed regression gates against PostgreSQL 17 baselines, correlates requests via W3C `traceparent` / OTLP spans, and orchestrates container remediation through a persistent circuit breaker.

## Architecture

```mermaid
flowchart LR
    UI["Web UI (:8080)<br/>Go + Templ + HTMX + SSE"] <--> CP["Control Plane & Gate Engine<br/>(ghostuser · SHA-256 · Diff Gate)"]
    CAN["Canary Daemon<br/>(ghostuser canary · 60s)"] --> CP
    CP --> PG[("PostgreSQL 17<br/>Runs · Baselines · Defects · Breakers")]
    CP --> PR["Playwright Personas (:8091)<br/>(.zip traces · HAR · PNG)"]
    CP --> API["API Suite & Fuzzer (:8092)<br/>(Schemathesis · Contract · Races)"]
    PR -- "W3C traceparent" --> TGT["Target App (:3000)<br/>(NorthStar Ledger)"]
    API -- "W3C traceparent" --> TGT
    CP -- "OTLP/HTTP" --> OTEL["OTel Collector (:4317/:4318)"]
    PR -- "OTLP/HTTP" --> OTEL
    TGT -- "OTLP/HTTP" --> OTEL
    OTEL --> JAE["Jaeger (:16686)"]
    PROM["Prometheus (:9090)"] -- "scrape /metrics" --> CP
    PROM -- "scrape /metrics" --> TGT
    GRAF["Grafana (:3001)"] --> PROM
    GRAF --> JAE
    RB["Remediation CLI & Wrapper<br/>(ghostuser remediate · Diagnostics)"] --> CP
    RB --> TGT
```

### Services & Default Endpoints

All Compose host bindings default to `127.0.0.1` via `GHOSTUSER_BIND_ADDR` ([`.env.example`](.env.example)), and `ALLOW_TARGET_RESET_DATA` defaults to `false`. Include [`docker-compose.demo.yml`](docker-compose.demo.yml) (`make up-demo`) when running against the NorthStar Ledger demo fixture so pre-probe `POST /api/reset-data` resets remain opt-in:

```bash
docker compose -f docker-compose.yml -f docker-compose.demo.yml up --build -d
```

| Service | Port / URL | Role / Default Credentials |
| --- | --- | --- |
| `control-plane` | `http://localhost:8080` | Go HTTP server, REST API (`/api/v1/*`), SSE stream (`/events`), HTMX UI, Prometheus `/metrics` |
| `demo-target` | `http://localhost:3000` | NorthStar Ledger target (`alice@acme.test` / `Password123!`) exposing 9 runtime chaos flags |
| `personas-runner` | `http://localhost:8091` | Playwright worker HTTP service |
| `api-fuzzer` | `http://localhost:8092` | Python `schemathesis` and `httpx` worker service |
| `grafana` | `http://localhost:3001` | `admin` / `ghostuser-local-dev` (`GF_AUTH_ANONYMOUS_ENABLED=false`; provisions `GhostUser Synthetic SRE` dashboard) |
| `jaeger` | `http://localhost:16686` | Distributed trace viewer correlated by `traceparent` trace ID |
| `prometheus` | `http://localhost:9090` | Scrapes `control-plane` and `demo-target` `/metrics` |

Baseline verification workflow on `http://localhost:8080`:
1. With all Demo Bug Switchboard flags off, click **Run Full Suite** and confirm all 5 personas and the API suite report `PASS`.
2. Click **Promote main** to persist that run as the `main` reference baseline in PostgreSQL 17.
3. Toggle any subset of the 9 chaos flags (`idempotency_broken`, `race_condition`, `idor_bypass`, `a11y_breaks`, `layout_shift_and_broken_assets`, `slow_queries`, `schema_drift`, `intermittent_500`, `xss_and_csrf_bypass`).
4. Run the suite again to inspect `BLOCKED` gate reasons, deduplicated defects, screenshots, HAR waterfalls, `.zip` Playwright traces, generated `curl`/Playwright repros, and Jaeger span trees.

## Fault Execution Engines

### Behavioral Browser Personas ([`personas/`](personas/))

| Persona | Environment / Fault Profile | Assertions |
| --- | --- | --- |
| `subway-tunnel` | `390x844` mobile, CDP `120ms` RTT, `2x` CPU throttling, seeded `0.15` packet loss, `2000ms` max jitter (`400ms` in canary mode), offline/online drops | Double-clicks transfer submit and exercises Back/Refresh mid-flight; asserts `Idempotency-Key` enforces single debit and zero `500` responses |
| `keyboard-a11y` | Strict `Tab` / `Shift+Tab` / `Enter` / `Escape` traversal | Checks focus reachability (`WCAG 2.1.1`), focus trap detection (`WCAG 2.1.2`), and `@axe-core/playwright` (`wcag2a`, `wcag2aa`, `wcag21aa`) rules |
| `boundary-safety` | `America/Toronto` timezone | Multi-byte Unicode/emoji/RTL (`مرحبا 🚀 こんにちは 👨‍👩‍👧‍👦`), DST transition inputs, 20 KB payloads, expired sessions, stale CSRF tokens (`403`), and non-destructive XSS/SQLi probes |
| `race-auth` | Isolated parallel browser contexts | Concurrent transfers checking lost balance updates, conflicting `PATCH /api/orders/:id` optimistic lock (`200` + `409`), and cross-tenant IDOR (`ord-globex-1` -> `403`/`404`) |
| `visual-stability` | `1440x900` desktop & `360x800` mobile viewports | Captures Core Web Vitals (LCP, CLS, INP), HTTP `>= 400` asset failures, horizontal layout overflow, and uncaught `console.error` / `pageerror` events |

### API Contract, Security & Concurrency Suite ([`api-suite/`](api-suite/))

- **OpenAPI 3.0.3 contract & fuzzing:** validates spec metadata (`201` CRUD links `GetCreatedOrder`/`PatchCreatedOrder`/`DeleteCreatedOrder`, `Order.required`, `Transfer.properties.idempotency_key` `nullable: true`), executes deterministic `POST -> GET -> PATCH -> DELETE` lifecycle validation via `jsonschema`, and runs stateful property-based fuzzing with `schemathesis`.
- **Auth, tracing & boundary checks:** verifies unauthenticated `401` enforcement, W3C `traceparent` to `X-Trace-Id` response propagation, cross-tenant IDOR (`403`/`404`), pagination/SQLi boundary validation (`400` and zero cross-tenant leakage), and `429` burst rate limiting.
- **Concurrency & idempotency:** sends parallel `Idempotency-Key` transfer replays (single debit + single transfer ID), mismatched-payload `Idempotency-Key` reuse (`409 Conflict`), concurrent non-idempotent transfer atomicity, and parallel `PATCH` optimistic version locking.

## Fingerprinting & PR Regression Gate

### Defect Identity vs. Evidence ([`fingerprint.go`](control-plane/internal/triage/fingerprint.go))

`ComputeFingerprint` isolates stable defect identity from noisy run measurements so fluctuating pixel deltas, timings, or HTTP status arrays do not fracture defect history across runs:

- When a finding provides a semantic `code` (all current persona and API checks emit one, e.g. `VISUAL_HORIZONTAL_OVERFLOW` or `IDEMPOTENCY_CONFLICT_NOT_ENFORCED`), the fingerprint is `fp_` + first 8 bytes (16 hex chars) of:
  ```text
  SHA-256(lowercase(category) | UPPERCASE(code) | norm_endpoint | norm_selector)
  ```
- Volatile measurements (`overflow_px`, `cls`, `lcp_ms`, deducted cents, status lists) remain in `DefectFinding.evidence` (`jsonb` column in PostgreSQL `defects`) for triage inspection and replay diagnostics.
- Legacy findings without `code` hash `category|norm_endpoint|norm_selector|norm_stack_trace|norm_title`, normalizing UUIDs, ISO-8601 timestamps, `/(ord|tx)-...` IDs, `:\d+:\d+` locations, 16-64 char hex tokens, and 4+ digit integers (`\b\d{4,}\b`) while preserving short HTTP status codes (`401`, `403`, `409`, `500`).

### Gate Predicates ([`diff.go`](control-plane/internal/triage/diff.go))

`EvaluateGate` (`ghostuser gate`) blocks (`exit 1`) fail-closed when any condition holds:

| Check | Blocking Condition |
| --- | --- |
| Integrity & malformed input | Empty, incomplete, or mismatched runner reports (`ValidatePersonasReport`/`ValidateAPISuiteReport`: missing `run_id`, `target_url`, or zero executed steps/results); missing/`nil` run; unrecognized statuses; invalid baselines or baseline DB lookup failure; `NaN`, `±Inf`, or negative durations, vitals, `console_errors`, or `schema_drift_count`; any failed component status or step (cannot be concealed by known defects) |
| Novel & critical defects | Any normalized fingerprint absent from the `main` baseline (`known_fingerprints`), OR any `critical`-severity defect (severity floor blocks known criticals) |
| Schema & accessibility | `schema_drift_count > 0`, or any new `critical` / `high` accessibility violation |
| P95 step latency | `cur_p95 > 1.25 * base_p95 && (cur_p95 - base_p95) > 200ms` (`suite:api-fuzzer` filters out the aggregate `schemathesis_stateful_fuzz` loop via `ComputeEndpointP95Ms`) |
| LCP | `LCP > 2500ms || (base_LCP > 0 && LCP > 1.25 * base_LCP && (LCP - base_LCP) > 150ms && LCP > 500ms)` |
| CLS | `CLS > 0.10 || (base_CLS == 0 && CLS > 0.05) || (base_CLS > 0 && CLS > 1.25 * base_CLS && (CLS - base_CLS) > 0.02 && CLS > 0.05)` |
| INP | `INP > 200ms` |
| Console errors | `console_errors > base_console_errors` (or `> 0` when unbaselined) |

Monotonicity, defect order invariance, determinism, invalid-metric rejection, and fingerprint stability invariants are property-tested in [`property_test.go`](control-plane/internal/triage/property_test.go).

## Deterministic Failure Replay (`ghostuser replay`)

Persona failures write a schema `v2.0` manifest (`<artifacts>/<run_id>/<persona>_replay.json`) containing `random_seed`, `network_fault_schedule`, `browser_actions`, `initial_state_hash`, `config_hash`, and `expected_defects`.

Run multi-iteration verification inside the Docker stack (where `/data/artifacts` and internal service DNS names resolve directly):

```bash
docker compose exec -T control-plane /usr/local/bin/ghostuser replay \
  --run-id <run-id> \
  --persona visual-stability \
  --personas-url http://personas-runner:8091 \
  --artifacts-dir /data/artifacts \
  --verify \
  --iterations 3 \
  --min-success-rate 1.0
```

Outputs `exact_fingerprint_rate`, `behavioral_match_rate`, `action_sequence_rate`, `environment_match_rate`, and `replay_success_rate`, exiting non-zero if `replay_success_rate < --min-success-rate`.

## Fault-Detection Benchmarks ([`benchmarks/`](benchmarks/))

[`benchmarks/runner.py`](benchmarks/runner.py) bootstraps a clean `main` baseline, toggles each scenario in [`benchmarks/scenarios/`](benchmarks/scenarios/) (`healthy` plus all 9 chaos flags), executes the full suite, resets target state, and computes recall, precision, FPR, FNR, and MTTD:

```bash
make benchmark
```

Measured live Docker Compose run (`commit 2505b7c`, 1 iteration per scenario across 10 scenarios):

| Metric | Measured Value | Detail |
| --- | ---: | --- |
| Detection Recall | 100.0% | 9/9 fault scenarios detected |
| Precision | 100.0% | 9 TP / 0 FP |
| False-Positive Rate (FPR) | 0.0% | 0/1 healthy runs flagged |
| False-Negative Rate (FNR) | 0.0% | 0/9 injected faults missed |
| Mean Time to Detect (MTTD) | 13296 ms | Mean duration across fault runs (`12238 ms` healthy baseline run) |

## SRE Canary & Auto-Remediation

The `canary` container runs `ghostuser canary` every `CANARY_INTERVAL` (`60s` default; see [`canary/README.md`](canary/README.md)) and signs threshold-breach/recovery webhooks with HMAC-SHA256 (`X-GhostUser-Signature: sha256=<hex>`).

Remediation and circuit breaker orchestration run in Go via `ghostuser remediate` (or the thin wrapper [`runbooks/auto_remediate.sh`](runbooks/auto_remediate.sh)):

```bash
./runbooks/auto_remediate.sh             # finds or compiles ghostuser and delegates
ghostuser remediate --target demo-target
ghostuser remediate --dry-run            # prints circuit status and signed alert payload without container changes
ghostuser remediate --status             # reads PostgreSQL circuit breaker state
ghostuser remediate --reset-breaker      # resets breaker to closed
```

Exit codes: `0` recovered or below `FAILURE_THRESHOLD` (`noop`), `1` escalated/runtime error, `2` invalid CLI flags/policy bounds, `3` suppressed because circuit breaker is open (bypass intentionally with `--force`).

Remediation lifecycle:
1. Queries `GET /api/v1/canary/status` to verify `consecutive_failures >= FAILURE_THRESHOLD`.
2. Calls `POST /api/v1/remediations/circuit-breaker/check` (`closed -> open -> half_open` state machine backed by PostgreSQL table `remediation_circuit_breakers` or an atomic `0600` JSON file via `--state-file`). Open state includes a sliding failure window and single-probe half-open cooldown guard; if blocked (`HTTP 429`), emits a signed `sre_remediation_circuit_open` webhook, writes an audit event, and exits `3`.
3. Runs [`runbooks/capture_diagnostics.sh`](runbooks/capture_diagnostics.sh) to capture `/api/health`, `/api/chaos/flags`, canary status, recent defects, `docker logs`, and `docker stats` under a `0700` bundle directory.
4. Sends a signed `sre_remediation_triggered` alert and executes `docker restart` or rolls back to `--rollback-image` / `ROLLBACK_IMAGE` (preserving attached Docker networks).
5. Waits for `/api/health`, optionally resets demo chaos (`--reset-demo-chaos`), polls `POST /api/v1/canary/probe` (requiring `status == "passed"`, `gate_passed == true`, and `canary.healthy == true`), records `success`/`failure` on `/api/v1/remediations/circuit-breaker/record`, appends to `/api/v1/remediations`, and fires `sre_remediation_recovered` or `sre_remediation_escalated`.

Circuit breaker REST endpoints exposed under `/api/v1/remediations/circuit-breaker`: `GET` (status), `POST /check`, `POST /record`, and `POST /reset`.

## Configuration & Portability

- **Application profile:** Supply a custom `TargetProfile` JSON file via `GHOSTUSER_TARGET_PROFILE` to adapt routes, selectors, login credentials, IDOR probe IDs, currency, and timezone without editing engine code. See [`target-profile.example.json`](target-profile.example.json).
- **Environment & hardening:** Reference [`.env.example`](.env.example). Before any non-local deployment, override default secrets (`POSTGRES_PASSWORD`, `WEBHOOK_SECRET`, `GRAFANA_ADMIN_PASSWORD`), set `CONTROL_PLANE_API_KEY` (enforced via `X-API-Key` or `Authorization: Bearer` on `/api/v1/*` and mutating `/partials/*` routes), keep `ALLOW_TARGET_RESET_DATA=false` (set to `true` only via [`docker-compose.demo.yml`](docker-compose.demo.yml) for demo fixtures), and configure `GHOSTUSER_BIND_ADDR` intentionally.

## Repository Layout & Local Verification

| Path | Stack | Scope |
| --- | --- | --- |
| [`demo-target/`](demo-target/) | TypeScript + Express + OTel | Target web/REST app (OpenAPI 3.0.3, 9 runtime chaos flags) |
| [`personas/`](personas/) | TypeScript + Playwright `1.65.2` + `@axe-core/playwright` `4.14.1` | 5 behavioral browser personas, CDP fault injection, artifact & `v2.0` replay capture |
| [`api-suite/`](api-suite/) | Python `>=3.12` (3.13 in Docker/CI) + `uv` + `schemathesis` 4.x + `httpx` | OpenAPI metadata & stateful fuzzing, security, `traceparent`, and concurrency probes |
| [`control-plane/`](control-plane/) | Go 1.26 + Templ + HTMX + Tailwind CSS v4 + PostgreSQL 17 | `ghostuser` binary (`serve`, `canary`, `gate`, `replay`, `remediate`), triage engine, dashboard |
| [`canary/`](canary/) | Docs & config | Setup guide and env template (`canary.env.example`) for `ghostuser canary` |
| [`runbooks/`](runbooks/) | Bash | `auto_remediate.sh` CLI wrapper and `capture_diagnostics.sh` |
| [`benchmarks/`](benchmarks/) | Python `>=3.12` | Chaos scenario suite, evaluator, and Markdown/JSON report generator |
| [`baselines/`](baselines/) | JSON | Committed `main` baseline (`main-baseline.json`) for CI regression gating |
| [`observability/`](observability/) | OTel Collector + Jaeger + Prometheus + Grafana | Collector pipeline, Prometheus alert rules, and Grafana provisioning |
| [`.github/workflows/ci.yml`](.github/workflows/ci.yml) | GitHub Actions | Unit/lint/race workflow + live PR gate job with PR comment upsert |

Run all local checks via [`Makefile`](Makefile):

```bash
make test
```

Individual targets:
- `make test-ts` — `tsc --noEmit` and Vitest in `demo-target/` and `personas/`
- `make test-py` — `ruff check .` and `pytest -v` in `api-suite/`
- `make test-runbooks` — `bash -n runbooks/*.sh` and `pytest -v runbooks/tests`
- `make test-benchmarks` — `ruff check benchmarks/ runbooks/` and `pytest -v benchmarks/tests`
- `make test-go` — Tailwind CSS v4 build, `templ generate`, `go vet ./...`, and `go test -race ./...` in `control-plane/`

Build the CLI binary locally:

```bash
go build -C control-plane -o ghostuser ./cmd/ghostuser
```

## Sample PR Triage Report

<details>
<summary>Sample Markdown output from GET /api/v1/runs/{id}/report.md and ghostuser gate</summary>

````markdown
<!-- ghostuser-pr-gate -->
## GhostUser Autonomous QA & Reliability Report — **FAILED (Regression Gate Blocked)**

- **Run ID:** `run-1796802471016` | **Branch:** `feat/chaos-pr` | **Mode:** `pr_gate` | **Duration:** `74691ms`
- **Trace ID:** [`6f9c2b77c306ed416c3b1041f5ce5bd8`](http://localhost:16686/trace/6f9c2b77c306ed416c3b1041f5ce5bd8)
- **Summary:** P95 Step Latency `8476.0ms` · LCP `1016ms` · CLS `0.1872` · Console Errors `64` · Schema Drift `6`

### Baseline vs Current Diff
| Subject | Metric | Baseline | Current | Delta | Rule | Status |
| --- | --- | ---: | ---: | ---: | --- | --- |
| `persona:subway-tunnel` | `p95_latency_ms` | 3964.00 | 6579.00 | +66.0% | <= +25% (and >200ms delta) | **REGRESSED** |
| `persona:boundary-safety` | `p95_latency_ms` | 295.00 | 1795.00 | +508.5% | <= +25% (and >200ms delta) | **REGRESSED** |
| `persona:race-auth` | `p95_latency_ms` | 48.00 | 1766.00 | +3579.2% | <= +25% (and >200ms delta) | **REGRESSED** |
| `persona:visual-stability` | `cls` | 0.00 | 0.19 | +100.0% | <= +25% (or <= 0.05 from 0) & <= 0.10 | **REGRESSED** |
| `suite:api-fuzzer` | `p95_latency_ms` | 622.00 | 30226.00 | +4759.5% | <= +25% (and >200ms delta) | **REGRESSED** |

### Deduplicated Defect Triage (7 unique)
| Fingerprint | Severity | Category | Persona | Endpoint | Title | Hits |
| --- | --- | --- | --- | --- | --- | ---: |
| `fp_57e30b51c2c6e202` | **CRITICAL** | `idempotency` | `subway-tunnel` | `/api/transfers` | Duplicate balance deduction on double-clicked transfer with Idempotency-Key | 1 |
| `fp_7bd5daee785b7935` | **CRITICAL** | `accessibility` | `keyboard-a11y` | `/dashboard` | Keyboard focus trap prevents Tab navigation on /dashboard | 1 |
| `fp_64d36c556d7bba4f` | **CRITICAL** | `security` | `boundary-safety` | `/orders` | Reflected XSS vulnerability in /orders?q= search echo | 1 |
| `fp_1944d8d3e6e9d63c` | **CRITICAL** | `concurrency` | `race-auth` | `/api/transfers` | Concurrent multi-tab transfer race condition causes lost update / double-spend | 1 |
| `fp_f82ab274b1d58d5a` | **CRITICAL** | `security` | `race-auth` | `/api/orders/:id` | Cross-tenant IDOR vulnerability exposes Globex order to Acme user | 1 |
| `fp_870af600d1caf2d2` | **HIGH** | `visual_stability` | `visual-stability` | `/dashboard` | Cumulative Layout Shift exceeds 0.10 budget | 1 |
| `fp_cc21a0a35c0ad33b` | **CRITICAL** | `schema_drift` | `api-fuzzer` | `/api/orders` | OpenAPI schema drift on POST /api/orders response | 1 |

<details>
<summary>Minimal Reproduction Snippets (curl & Playwright)</summary>

#### `fp_57e30b51c2c6e202` — Duplicate balance deduction on double-clicked transfer with Idempotency-Key
- **Trace:** `6f9c2b77c306ed416c3b1041f5ce5bd8` (`traceparent`: `00-6f9c2b77c306ed416c3b1041f5ce5bd8-2cd8d67012816d1d-01`)
```bash
curl -i -X POST 'http://demo-target:3000/api/transfers' \
  -H 'Authorization: Bearer <TOKEN>' \
  -H 'Idempotency-Key: repro-idem-doubleclick' \
  -H 'traceparent: 00-6f9c2b77c306ed416c3b1041f5ce5bd8-2cd8d67012816d1d-01' \
  -H 'Content-Type: application/json' \
  -d '{"recipient":"Metro Clearing Ltd","amount_cents":1000,"currency":"CAD"}'
```

</details>

### Generated QA Test Plan
- [ ] **[P0] Mobile Resilience & Idempotency** (`/api/transfers`): Double-click transfer under 15% packet loss & mid-flight offline/online drop — _Verify single debit matching Idempotency-Key and zero 5xx responses_
- [ ] **[P0] Keyboard & WCAG 2.1 AA Accessibility** (`/dashboard, /orders`): Tab/Shift+Tab/Enter/Escape navigation without keyboard focus traps + Axe audit — _Verify 0 critical/serious Axe violations and continuous focus movement_
- [ ] **[P0] Multi-Tenant Security, CSRF & Boundaries** (`/api/orders/:id, /profile`): Cross-tenant IDOR, stale CSRF, expired cookie, Unicode/RTL, Canadian DST & XSS/SQLi probes — _Verify 403 IDOR rejection, 403 CSRF rejection, escaped HTML, and clean 400 DST handling_
- [ ] **[P1] Concurrency & OpenAPI Contract** (`/openapi.json, /api/orders`): Parallel multi-context writes + Schemathesis stateful POST->GET->PATCH->DELETE fuzzing — _Verify 409 optimistic lock conflict, atomic balance math, and zero schema drift_
- [ ] **[P1] Visual Stability & Asset Health** (`/dashboard`): Core Web Vitals (LCP/CLS/INP), 360px/1440px overflow, 404 assets, and console/promise errors — _Verify CLS <= 0.10, LCP <= 2500ms, 0px overflow, 0 broken images, 0 console errors_
- [ ] **[P0] Regression Guard [schema_drift]** (`/api/orders`): OpenAPI schema drift on POST /api/orders response — _Repro & verify fix for fingerprint fp_cc21a0a35c0ad33b (trace_id=6f9c2b77c306ed416c3b1041f5ce5bd8)_
````

</details>
