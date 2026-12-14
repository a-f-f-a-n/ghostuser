CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY,
    branch TEXT NOT NULL DEFAULT 'main',
    mode TEXT NOT NULL,
    target_url TEXT NOT NULL,
    status TEXT NOT NULL,
    gate_passed BOOLEAN NOT NULL DEFAULT FALSE,
    trace_id TEXT NOT NULL DEFAULT '',
    traceparent TEXT NOT NULL DEFAULT '',
    duration_ms BIGINT NOT NULL DEFAULT 0,
    p95_latency_ms DOUBLE PRECISION NOT NULL DEFAULT 0,
    lcp_ms DOUBLE PRECISION NOT NULL DEFAULT 0,
    cls DOUBLE PRECISION NOT NULL DEFAULT 0,
    inp_ms DOUBLE PRECISION NOT NULL DEFAULT 0,
    console_errors INTEGER NOT NULL DEFAULT 0,
    schema_drift INTEGER NOT NULL DEFAULT 0,
    payload JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_runs_created_at ON runs (created_at DESC);

CREATE TABLE IF NOT EXISTS defects (
    fingerprint TEXT PRIMARY KEY,
    last_run_id TEXT NOT NULL,
    persona TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    selector TEXT NOT NULL DEFAULT '',
    stack_trace TEXT NOT NULL DEFAULT '',
    trace_id TEXT NOT NULL DEFAULT '',
    traceparent TEXT NOT NULL DEFAULT '',
    repro_curl TEXT NOT NULL DEFAULT '',
    repro_playwright TEXT NOT NULL DEFAULT '',
    screenshot_path TEXT NOT NULL DEFAULT '',
    trace_zip_path TEXT NOT NULL DEFAULT '',
    har_path TEXT NOT NULL DEFAULT '',
    console_log_path TEXT NOT NULL DEFAULT '',
    occurrences INTEGER NOT NULL DEFAULT 1,
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS baselines (
    baseline_key TEXT PRIMARY KEY,
    branch TEXT NOT NULL DEFAULT 'main',
    source_run_id TEXT NOT NULL,
    p95_latency_ms DOUBLE PRECISION NOT NULL DEFAULT 0,
    lcp_ms DOUBLE PRECISION NOT NULL DEFAULT 0,
    cls DOUBLE PRECISION NOT NULL DEFAULT 0,
    inp_ms DOUBLE PRECISION NOT NULL DEFAULT 0,
    console_errors INTEGER NOT NULL DEFAULT 0,
    a11y_critical_high INTEGER NOT NULL DEFAULT 0,
    schema_drift_count INTEGER NOT NULL DEFAULT 0,
    known_fingerprints JSONB NOT NULL DEFAULT '[]'::jsonb,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS remediations (
    id TEXT PRIMARY KEY,
    trigger_name TEXT NOT NULL,
    action TEXT NOT NULL,
    outcome TEXT NOT NULL,
    detail TEXT NOT NULL,
    trace_id TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_remediations_created_at ON remediations (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_defects_last_seen_at ON defects (last_seen_at DESC);
CREATE INDEX IF NOT EXISTS idx_baselines_branch ON baselines (branch);

ALTER TABLE defects ADD COLUMN IF NOT EXISTS code TEXT NOT NULL DEFAULT '';
ALTER TABLE defects ADD COLUMN IF NOT EXISTS evidence JSONB NOT NULL DEFAULT '{}'::jsonb;

CREATE TABLE IF NOT EXISTS remediation_circuit_breakers (
    target TEXT PRIMARY KEY,
    state TEXT NOT NULL DEFAULT 'closed',
    failure_timestamps JSONB NOT NULL DEFAULT '[]'::jsonb,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    total_remediations INTEGER NOT NULL DEFAULT 0,
    total_blocked INTEGER NOT NULL DEFAULT 0,
    opened_at TIMESTAMPTZ,
    half_open_since TIMESTAMPTZ,
    last_outcome TEXT NOT NULL DEFAULT '',
    last_updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
