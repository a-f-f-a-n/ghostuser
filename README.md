# GhostUser

**GhostUser** is an autonomous **Chaos Persona QA**, **OpenAPI contract/security fuzzing**, **CI/CD PR-gating**, and **Dockerized synthetic SRE canary** platform.

Instead of brittle selector click-scripts, GhostUser launches autonomous behavioral **User Personas** (emulating packet loss, offline/online drops, keyboard-only navigation, Unicode/Canadian DST edge cases, multi-tab race conditions, and Core Web Vitals regressions) alongside stateful **Schemathesis OpenAPI fuzzers** and deterministic contract checks in **Python**, stitching browser failures directly to backend OpenTelemetry traces via W3C `traceparent` headers.

---

## Architecture

```mermaid
flowchart LR
    UI["HTMX + Templ + Tailwind v4 + SSE UI<br/>(:8080)"] <--> CP["Go Control Plane & Triage Engine<br/>(Fingerprint · Baseline Diff · Gate)"]
    CAN["Synthetic SRE Canary Daemon<br/>(60s Interval)"] --> CP
    CP --> PG[("PostgreSQL 17<br/>Runs · Baselines · Defects")]
    CP --> PR["Playwright Chaos Personas<br/>(:8091 · .zip traces · HAR · PNG)"]
    CP --> API["Python Schemathesis Fuzzer<br/>(:8092 · Security · Concurrency)"]
    PR -- "W3C traceparent" --> TGT["NorthStar Ledger Demo Target<br/>(:3000 · Chaos Switchboard)"]
    API -- "W3C traceparent" --> TGT
    CP -- "OTLP HTTP" --> OTEL["OpenTelemetry Collector<br/>(:4317 / :4318)"]
    PR -- "OTLP HTTP" --> OTEL
    TGT -- "OTLP HTTP" --> OTEL
    OTEL --> JAE["Jaeger Traces UI<br/>(:16686)"]
    PROM["Prometheus (:9090)"] -- "scrape /metrics" --> CP
    PROM -- "scrape /metrics" --> TGT
    GRAF["Grafana (:3001)"] --> PROM
    GRAF --> JAE
    RB["Go Remediation CLI + Diagnostics Wrapper<br/>(ghostuser remediate · Diagnostics · Restart)"] --> CP
    RB --> TGT
```

---

## Tech Stack & Components

| Directory | Stack | Purpose |
| --- | --- | --- |
| [`demo-target/`](demo-target/) | TypeScript + Express + OpenAPI 3.0.3 + OTel | **NorthStar Ledger** multi-tenant web + REST API target with 9 runtime toggleable chaos flags |
| [`personas/`](personas/) | TypeScript + Playwright `1.65.2` + `@axe-core/playwright` | 5 autonomous behavioral chaos personas capturing `.zip` traces, `.har` logs, console JSON, and annotated screenshots |
| [`api-suite/`](api-suite/) | Python 3.13 + `uv` + `schemathesis` 4.x + `httpx` | Stateful OpenAPI property-based fuzzing + OpenAPI metadata/`traceparent` contract checks + `401/403/429` security + parallel `Idempotency-Key` (`409` conflict) & race checks |
| [`control-plane/`](control-plane/) | Go + Templ + HTMX + Alpine.js + Tailwind CSS v4 + SSE + PostgreSQL 17 | Single `ghostuser` binary (`serve`, `canary`, `gate`, `replay`, `remediate`) with SHA-256 fingerprinting, fail-closed property-tested gate validation, Postgres circuit breaker, and live triage UI |
| [`canary/`](canary/) | Go `ghostuser canary` | Scheduled synthetic SRE canary daemon triggering 60s probes and HMAC-SHA256 webhook alerts |
| [`runbooks/`](runbooks/) | Bash (`auto_remediate.sh` + `capture_diagnostics.sh`) | Thin shell wrapper around `ghostuser remediate` plus incident diagnostics bundle capture |
| [`benchmarks/`](benchmarks/) | Python 3.12 | Automated chaos fault-detection benchmark suite measuring recall, precision, FPR/FNR, and MTTD across clean and faulted runs |
| [`observability/`](observability/) | OpenTelemetry Collector + Jaeger + Prometheus + Grafana | Pre-wired distributed tracing, alert rules, and auto-provisioned `GhostUser Synthetic SRE` dashboard |
| [`.github/workflows/ci.yml`](.github/workflows/ci.yml) | GitHub Actions | Multi-language CI + PR preview gate posting deduplicated Markdown triage comments |

---

## Quickstart (Single-Command Full Stack)

```bash
docker compose up --build -d
```

Once healthy (`docker compose ps`), open:
- **GhostUser Live Triage Dashboard & Demo Bug Switchboard:** `http://localhost:8080`
- **NorthStar Ledger Demo Target App:** `http://localhost:3000` (Demo user: `alice@acme.test` / `Password123!`)
- **Grafana (`GhostUser Synthetic SRE` dashboard):** `http://localhost:3001`
- **Prometheus:** `http://localhost:9090`
- **Jaeger Distributed Tracing UI:** `http://localhost:16686`

### Live Demo Workflow
1. On `http://localhost:8080`, click **Run Full Suite** while all chaos flags are `OFF` -> verify all 5 personas + Python API fuzzer pass cleanly (`GATE PASS`).
2. Click **Promote main** on that green run to store the golden `main` baseline in PostgreSQL 17.
3. Toggle any chaos flags in the **Demo Bug Switchboard** (for example: `Idempotency Broken`, `Race Condition`, `Cross-Tenant IDOR`, `A11y Violations & Focus Trap`, `CLS + 404 + Console Errors`, `OpenAPI Schema Drift`, `Slow DB Queries`, `Reflected XSS & CSRF Bypass`).
4. Click **Run Full Suite** -> watch SSE stream live updates, inspect the blocked PR gate reasons, click into the Run ID to view **Annotated Screenshots**, the parsed **HAR Network Waterfall**, downloadable **Playwright `.zip` traces**, minimal **`curl` / Playwright repro snippets**, and click **Jaeger Traces** to inspect backend spans sharing the exact `traceparent` ID.

---

## 5 Autonomous Behavioral Chaos Personas

1. **`subway-tunnel`**: 390x844 mobile viewport + CDP 3G throttling + seeded 15% packet loss & up to 2s latency jitter + mid-flight offline/online drops + double-click on transfer submit + browser Back/Refresh mid-mutation. Verifies `Idempotency-Key` protection and zero `500` errors.
2. **`keyboard-a11y`**: Navigates strictly via `Tab`/`Shift+Tab`/`Enter`/`Escape`, detects keyboard focus traps (`WCAG 2.1.2`), and runs `@axe-core/playwright` (`wcag2a`, `wcag2aa`, `wcag21aa`) checks.
3. **`boundary-safety`**: Tests multi-byte Unicode/emoji/RTL (`مرحبا 🚀 こんにちは 👨‍👩‍👧‍👦`), Canadian DST edge cases (`America/Toronto`), 20KB oversized payloads, expired session cookies, stale CSRF tokens (`403`), and safe non-destructive XSS/SQLi probes.
4. **`race-auth`**: Launches parallel isolated browser contexts executing simultaneous conflicting writes (`POST /api/transfers` double-spend + conflicting `PATCH /api/orders/:id` optimistic lock checks) and cross-tenant IDOR access (`ord-globex-1` as Acme user -> expects `403`/`404`).
5. **`visual-stability`**: Measures Core Web Vitals (**LCP, CLS, INP**), detects broken `<img>` / `404` assets, checks horizontal layout overflow at `360px` and `1440px`, and flags uncaught `console.error` & unhandled promise rejections.

---

## PR Regression Gate Rules (`ghostuser gate`)

A PR run is compared against the golden `main` baseline and **blocked (`exit 1`)** if any of the following occur:
- Missing/empty execution results (`nil` run or zero persona & API results) or non-finite/negative measurements (`NaN`, `±Inf`, negative durations/vitals/console counts).
- Any new functional, security, idempotency, concurrency, or reliability defect fingerprint not present in baseline, or any failed persona/API step even without attached defects.
- Any OpenAPI `schema_drift` violation (`ghostuser_api_schema_drift_total > 0`).
- Any new `critical` or `high` accessibility violation.
- `> 25%` **and** `> 200ms` p95 step latency regression compared to `main` baseline.
- `> 25%` Core Web Vitals regression or threshold breach (`CLS > 0.10`, zero-baseline `CLS > 0.05`, `LCP > 2500ms`, or `INP > 200ms`).
- Any browser console errors regression (`console_errors > 0` when baseline is 0 or increased over baseline).

Gate monotonicity, order invariance, determinism, invalid-metric rejection, and defect deduplication are property-tested in [`control-plane/internal/triage/property_test.go`](control-plane/internal/triage/property_test.go).

---

## Deterministic Failure Replay & Verification (`ghostuser replay`)

Persona failures automatically record a `v2.0` replay manifest (`<artifacts>/<run_id>/<persona>_replay.json`) capturing the PRNG seed, CDP fault schedule, browser actions, `initial_state_hash`, `config_hash`, and `expected_defects`. Verify multi-iteration reproduction fidelity via:

```bash
ghostuser replay --run-id <run-id> --persona subway-tunnel --verify --iterations 5 --min-success-rate 1.0
```

Outputs `exact_fingerprint_rate`, `behavioral_match_rate`, `action_sequence_rate`, `environment_match_rate`, and `replay_success_rate`, exiting non-zero if verification falls below `--min-success-rate`.

---

## Fault-Detection Benchmarks (`benchmarks/`)

[`benchmarks/runner.py`](benchmarks/runner.py) activates each defect scenario in `benchmarks/scenarios/` against the live stack (bootstrapping a clean `main` baseline first), runs the full GhostUser suite, and measures detection recall, precision, false-positive rate, false-negative rate, and mean time to detect:

```bash
make benchmark
```

---

## SRE Auto-Remediation (`ghostuser remediate` & `runbooks/`)

When consecutive canary failures cross `CANARY_FAILURE_THRESHOLD` (`3` by default), run the Go remediation CLI (or the thin [`runbooks/auto_remediate.sh`](runbooks/auto_remediate.sh) wrapper):

```bash
ghostuser remediate --target demo-target
# or via thin shell wrapper / dry-run / status:
./runbooks/auto_remediate.sh
ghostuser remediate --dry-run
ghostuser remediate --status
```

What `ghostuser remediate` automates:
1. Queries `GET /api/v1/canary/status` to confirm `consecutive_failures >= FAILURE_THRESHOLD`.
2. Checks the PostgreSQL-backed circuit breaker via `POST /api/v1/remediations/circuit-breaker/check` (`closed` -> `open` -> `half_open` with sliding failure window and cooldown); if open, emits `sre_remediation_circuit_open`, logs `outcome="circuit_open"`, and exits `3` to prevent restart loops (override intentionally with `--force`).
3. Invokes [`runbooks/capture_diagnostics.sh`](runbooks/capture_diagnostics.sh) to snapshot target `/api/health`, `/api/chaos/flags`, recent defects/traces, `docker logs`, and `docker stats`.
4. Sends an **HMAC-SHA256 signed** (`X-GhostUser-Signature: sha256=<hex>`) incident alert to the configured webhook receiver.
5. Restarts the target container (`docker restart`) or rolls back to `--rollback-image` / `ROLLBACK_IMAGE` if specified (supports `--reset-demo-chaos` for live demo verification).
6. Polls `POST /api/v1/canary/probe` to verify healthy recovery, updates the PostgreSQL circuit breaker via `POST /api/v1/remediations/circuit-breaker/record`, records the event via `POST /api/v1/remediations`, and sends a signed recovery (or escalation) alert.

---

## Local Test Suites

```bash
make test
```

Runs all unit, property, lint & contract test suites:
- `demo-target`: `npm run typecheck && npm test`
- `personas`: `npm run typecheck && npm test`
- `api-suite`: `uv run --extra dev ruff check . && uv run --extra dev pytest -v`
- `runbooks`: `bash -n runbooks/*.sh && uv run --project api-suite --extra dev pytest -v runbooks/tests`
- `benchmarks`: `uv run --project api-suite --extra dev ruff check benchmarks/ runbooks/ && uv run --project api-suite --extra dev pytest -v benchmarks/tests`
- `control-plane`: `npm run css && templ generate && go vet ./... && go test -race ./...`

---

## Sample Defect Triage Report & QA Test Plan (Live Output)

Below is a real excerpt generated by `GET /api/v1/runs/{id}/report.md` and `ghostuser gate` after injecting chaos flags into `demo-target`:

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
| `persona:visual-stability` | `cls` | 0.00 | 0.19 | +0.0% | <= +25% & <= 0.10 | **REGRESSED** |
| `suite:api-fuzzer` | `p95_latency_ms` | 622.00 | 30226.00 | +4759.5% | <= +25% (and >200ms delta) | **REGRESSED** |

### Deduplicated Defect Triage (Sample Findings)
| Fingerprint | Severity | Category | Persona | Endpoint | Title | Hits |
| --- | --- | --- | --- | --- | --- | ---: |
| `fp_57e30b51c2c6e202` | **CRITICAL** | `idempotency` | `subway-tunnel` | `/api/transfers` | Duplicate balance deduction on double-clicked transfer with Idempotency-Key | 1 |
| `fp_7bd5daee785b7935` | **CRITICAL** | `accessibility` | `keyboard-a11y` | `/dashboard` | Keyboard focus trap prevents Tab navigation on /dashboard | 1 |
| `fp_64d36c556d7bba4f` | **CRITICAL** | `security` | `boundary-safety` | `/orders` | Reflected XSS vulnerability in /orders?q= search echo | 1 |
| `fp_1944d8d3e6e9d63c` | **CRITICAL** | `concurrency` | `race-auth` | `/api/transfers` | Concurrent multi-tab transfer race condition causes lost update / double-spend | 1 |
| `fp_f82ab274b1d58d5a` | **CRITICAL** | `security` | `race-auth` | `/api/orders/:id` | Cross-tenant IDOR vulnerability exposes Globex order to Acme user | 1 |
| `fp_870af600d1caf2d2` | **HIGH** | `visual_stability` | `visual-stability` | `/dashboard` | Cumulative Layout Shift (CLS=0.1872) exceeds 0.10 budget | 1 |
| `fp_cc21a0a35c0ad33b` | **CRITICAL** | `schema_drift` | `api-fuzzer` | `/api/orders` | OpenAPI schema drift on POST /api/orders response | 1 |

#### Minimal Repro Snippet (`fp_57e30b51c2c6e202`)
```bash
curl -i -X POST 'http://demo-target:3000/api/transfers' \
  -H 'Authorization: Bearer <TOKEN>' \
  -H 'Idempotency-Key: repro-idem-doubleclick' \
  -H 'traceparent: 00-6f9c2b77c306ed416c3b1041f5ce5bd8-2cd8d67012816d1d-01' \
  -H 'Content-Type: application/json' \
  -d '{"recipient":"Metro Clearing Ltd","amount_cents":1000,"currency":"CAD"}'
```

### Generated QA Test Plan
- [ ] **[P0] Mobile Resilience & Idempotency** (`/api/transfers`): Double-click transfer under 15% packet loss & mid-flight offline/online drop — _Verify single debit matching Idempotency-Key and zero 5xx responses_
- [ ] **[P0] Keyboard & WCAG 2.1 AA Accessibility** (`/dashboard, /orders`): Tab/Shift+Tab/Enter/Escape navigation without keyboard focus traps + Axe audit — _Verify 0 critical/serious Axe violations and continuous focus movement_
- [ ] **[P0] Multi-Tenant Security, CSRF & Boundaries** (`/api/orders/:id, /profile`): Cross-tenant IDOR, stale CSRF, expired cookie, Unicode/RTL, Canadian DST & XSS/SQLi probes — _Verify 403 IDOR rejection, 403 CSRF rejection, escaped HTML, and clean 400 DST handling_
- [ ] **[P1] Concurrency & OpenAPI Contract** (`/openapi.json, /api/orders`): Parallel multi-context writes + Schemathesis stateful POST->GET->PATCH->DELETE fuzzing — _Verify 409 optimistic lock conflict, atomic balance math, and zero schema drift_
- [ ] **[P1] Visual Stability & Asset Health** (`/dashboard`): Core Web Vitals (LCP/CLS/INP), 360px/1440px overflow, 404 assets, and console/promise errors — _Verify CLS <= 0.10, LCP <= 2500ms, 0px overflow, 0 broken images, 0 console errors_
- [ ] **[P0] Regression Guard [schema_drift]** (`/api/orders`): OpenAPI schema drift on POST /api/orders response — _Repro & verify fix for fingerprint fp_cc21a0a35c0ad33b (trace_id=6f9c2b77c306ed416c3b1041f5ce5bd8)_
````

