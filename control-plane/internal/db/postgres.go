package db

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/ghostuser/control-plane/internal/models"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/001_init.sql
var initMigrationSQL string

type PostgresStore struct {
	pool *pgxpool.Pool
}

func OpenPostgres(ctx context.Context, dsn string) (*PostgresStore, error) {
	poolCfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse postgres dsn: %w", err)
	}
	poolCfg.MaxConns = 15
	poolCfg.MinConns = 2
	poolCfg.MaxConnLifetime = 30 * time.Minute
	poolCfg.MaxConnIdleTime = 5 * time.Minute

	var pool *pgxpool.Pool
	for attempt := 0; attempt < 15; attempt++ {
		pool, err = pgxpool.NewWithConfig(ctx, poolCfg)
		if err == nil {
			if pingErr := pool.Ping(ctx); pingErr == nil {
				break
			} else {
				err = pingErr
				pool.Close()
			}
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(1 * time.Second):
		}
	}
	if err != nil {
		return nil, fmt.Errorf("connect postgres: %w", err)
	}

	tx, err := pool.Begin(ctx)
	if err != nil {
		pool.Close()
		return nil, fmt.Errorf("begin migration tx: %w", err)
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('ghostuser:migrations:001', 0))`); err != nil {
		_ = tx.Rollback(ctx)
		pool.Close()
		return nil, fmt.Errorf("acquire migration advisory lock: %w", err)
	}
	if _, err := tx.Exec(ctx, initMigrationSQL); err != nil {
		_ = tx.Rollback(ctx)
		pool.Close()
		return nil, fmt.Errorf("run migration 001_init.sql: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		_ = tx.Rollback(ctx)
		pool.Close()
		return nil, fmt.Errorf("commit migration 001_init.sql: %w", err)
	}
	return &PostgresStore{pool: pool}, nil
}

func (p *PostgresStore) Close() {
	if p.pool != nil {
		p.pool.Close()
	}
}

func (p *PostgresStore) SaveRun(ctx context.Context, run models.RunRecord) error {
	payload, err := json.Marshal(run)
	if err != nil {
		return err
	}
	_, err = p.pool.Exec(ctx, `
		INSERT INTO runs (
			id, branch, mode, target_url, status, gate_passed, trace_id, traceparent,
			duration_ms, p95_latency_ms, lcp_ms, cls, inp_ms, console_errors, schema_drift,
			payload, created_at, completed_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)
		ON CONFLICT (id) DO UPDATE SET
			status = EXCLUDED.status,
			gate_passed = EXCLUDED.gate_passed,
			duration_ms = EXCLUDED.duration_ms,
			p95_latency_ms = EXCLUDED.p95_latency_ms,
			lcp_ms = EXCLUDED.lcp_ms,
			cls = EXCLUDED.cls,
			inp_ms = EXCLUDED.inp_ms,
			console_errors = EXCLUDED.console_errors,
			schema_drift = EXCLUDED.schema_drift,
			payload = EXCLUDED.payload,
			completed_at = EXCLUDED.completed_at
	`,
		run.ID, run.Branch, string(run.Mode), run.TargetURL, run.Status, run.GatePassed,
		run.TraceID, run.Traceparent, run.DurationMs, run.P95LatencyMs, run.LCPMs, run.CLS,
		run.INPMs, run.ConsoleErrors, run.SchemaDrift, payload, run.CreatedAt, run.CompletedAt,
	)
	return err
}

func (p *PostgresStore) GetRun(ctx context.Context, id string) (models.RunRecord, error) {
	var raw []byte
	err := p.pool.QueryRow(ctx, `SELECT payload FROM runs WHERE id = $1`, id).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return models.RunRecord{}, ErrNotFound
	}
	if err != nil {
		return models.RunRecord{}, err
	}
	var rec models.RunRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return models.RunRecord{}, err
	}
	return rec, nil
}

func (p *PostgresStore) ListRuns(ctx context.Context, limit int) ([]models.RunRecord, error) {
	if limit <= 0 {
		limit = 30
	}
	rows, err := p.pool.Query(ctx, `SELECT payload FROM runs ORDER BY created_at DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]models.RunRecord, 0, limit)
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var rec models.RunRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (p *PostgresStore) CountRuns(ctx context.Context) (int, error) {
	var count int
	err := p.pool.QueryRow(ctx, `SELECT COUNT(*) FROM runs`).Scan(&count)
	return count, err
}

func (p *PostgresStore) ReapStaleRuns(ctx context.Context, olderThan time.Duration, reason string) (int, error) {
	if reason == "" {
		reason = "interrupted by control-plane restart"
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	now := time.Now().UTC()
	var rows pgx.Rows
	if olderThan > 0 {
		cutoff := now.Add(-olderThan)
		rows, err = tx.Query(ctx, `SELECT id, payload FROM runs WHERE status = 'running' AND created_at <= $1 FOR UPDATE`, cutoff)
	} else {
		rows, err = tx.Query(ctx, `SELECT id, payload FROM runs WHERE status = 'running' FOR UPDATE`)
	}
	if err != nil {
		return 0, err
	}
	type staleRow struct {
		id  string
		raw []byte
	}
	var stale []staleRow
	for rows.Next() {
		var r staleRow
		if err := rows.Scan(&r.id, &r.raw); err != nil {
			rows.Close()
			return 0, err
		}
		stale = append(stale, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()

	if len(stale) == 0 {
		if err := tx.Commit(ctx); err != nil {
			return 0, err
		}
		return 0, nil
	}

	for _, item := range stale {
		var rec models.RunRecord
		if uErr := json.Unmarshal(item.raw, &rec); uErr != nil {
			log.Printf("warning: run %s has corrupt payload during reap; preserving raw payload: %v", item.id, uErr)
			if _, err := tx.Exec(
				ctx,
				`UPDATE runs SET status = 'failed', gate_passed = FALSE, completed_at = $2 WHERE id = $1`,
				item.id, now,
			); err != nil {
				return 0, err
			}
			continue
		}
		rec.Status = "failed"
		rec.GatePassed = false
		rec.CompletedAt = &now
		rec.GateReport.Passed = false
		rec.GateReport.Reasons = append(rec.GateReport.Reasons, reason)
		payload, mErr := json.Marshal(rec)
		if mErr != nil {
			return 0, mErr
		}
		if _, err := tx.Exec(
			ctx,
			`UPDATE runs SET status = 'failed', gate_passed = FALSE, completed_at = $2, payload = $3 WHERE id = $1`,
			item.id, now, payload,
		); err != nil {
			return 0, err
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return len(stale), nil
}

func (p *PostgresStore) UpsertDefect(ctx context.Context, d models.DefectFinding) (models.DefectFinding, error) {
	now := time.Now().UTC()
	inc := d.Occurrences
	if inc <= 0 {
		inc = 1
	}
	evMap := d.Evidence
	if evMap == nil {
		evMap = map[string]any{}
	}
	evJSON, err := json.Marshal(evMap)
	if err != nil {
		return models.DefectFinding{}, err
	}
	var out models.DefectFinding
	var outEvRaw []byte
	err = p.pool.QueryRow(ctx, `
		INSERT INTO defects (
			fingerprint, code, last_run_id, persona, category, severity, title, description,
			endpoint, selector, stack_trace, evidence, trace_id, traceparent, repro_curl, repro_playwright,
			screenshot_path, trace_zip_path, har_path, console_log_path,
			occurrences, first_seen_at, last_seen_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$22)
		ON CONFLICT (fingerprint) DO UPDATE SET
			code = CASE WHEN EXCLUDED.code <> '' THEN EXCLUDED.code ELSE defects.code END,
			last_run_id = EXCLUDED.last_run_id,
			severity = EXCLUDED.severity,
			title = EXCLUDED.title,
			description = EXCLUDED.description,
			evidence = CASE WHEN EXCLUDED.evidence <> '{}'::jsonb THEN EXCLUDED.evidence ELSE defects.evidence END,
			trace_id = EXCLUDED.trace_id,
			traceparent = EXCLUDED.traceparent,
			repro_curl = CASE WHEN EXCLUDED.repro_curl <> '' THEN EXCLUDED.repro_curl ELSE defects.repro_curl END,
			repro_playwright = CASE WHEN EXCLUDED.repro_playwright <> '' THEN EXCLUDED.repro_playwright ELSE defects.repro_playwright END,
			screenshot_path = CASE WHEN EXCLUDED.screenshot_path <> '' THEN EXCLUDED.screenshot_path ELSE defects.screenshot_path END,
			trace_zip_path = CASE WHEN EXCLUDED.trace_zip_path <> '' THEN EXCLUDED.trace_zip_path ELSE defects.trace_zip_path END,
			har_path = CASE WHEN EXCLUDED.har_path <> '' THEN EXCLUDED.har_path ELSE defects.har_path END,
			console_log_path = CASE WHEN EXCLUDED.console_log_path <> '' THEN EXCLUDED.console_log_path ELSE defects.console_log_path END,
			occurrences = defects.occurrences + EXCLUDED.occurrences,
			last_seen_at = EXCLUDED.last_seen_at
		RETURNING fingerprint, code, last_run_id, persona, category, severity, title, description,
			endpoint, selector, stack_trace, evidence, trace_id, traceparent, repro_curl, repro_playwright,
			screenshot_path, trace_zip_path, har_path, console_log_path,
			occurrences, first_seen_at, last_seen_at
	`,
		d.Fingerprint, d.Code, d.RunID, d.Persona, d.Category, d.Severity, d.Title, d.Description,
		d.Endpoint, d.Selector, d.StackTrace, evJSON, d.TraceID, d.Traceparent, d.ReproCurl, d.ReproPlaywright,
		d.ScreenshotPath, d.TraceZipPath, d.HarPath, d.ConsoleLogPath, inc, now,
	).Scan(
		&out.Fingerprint, &out.Code, &out.RunID, &out.Persona, &out.Category, &out.Severity, &out.Title, &out.Description,
		&out.Endpoint, &out.Selector, &out.StackTrace, &outEvRaw, &out.TraceID, &out.Traceparent, &out.ReproCurl, &out.ReproPlaywright,
		&out.ScreenshotPath, &out.TraceZipPath, &out.HarPath, &out.ConsoleLogPath,
		&out.Occurrences, &out.FirstSeenAt, &out.LastSeenAt,
	)
	if err == nil && len(outEvRaw) > 0 {
		var parsed map[string]any
		if json.Unmarshal(outEvRaw, &parsed) == nil && len(parsed) > 0 {
			out.Evidence = parsed
		}
	}
	return out, err
}

func (p *PostgresStore) ListDefects(ctx context.Context, limit int) ([]models.DefectFinding, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := p.pool.Query(ctx, `
		SELECT fingerprint, code, last_run_id, persona, category, severity, title, description,
			endpoint, selector, stack_trace, evidence, trace_id, traceparent, repro_curl, repro_playwright,
			screenshot_path, trace_zip_path, har_path, console_log_path,
			occurrences, first_seen_at, last_seen_at
		FROM defects
		ORDER BY last_seen_at DESC
		LIMIT $1
	`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]models.DefectFinding, 0, limit)
	for rows.Next() {
		var d models.DefectFinding
		var evRaw []byte
		if err := rows.Scan(
			&d.Fingerprint, &d.Code, &d.RunID, &d.Persona, &d.Category, &d.Severity, &d.Title, &d.Description,
			&d.Endpoint, &d.Selector, &d.StackTrace, &evRaw, &d.TraceID, &d.Traceparent, &d.ReproCurl, &d.ReproPlaywright,
			&d.ScreenshotPath, &d.TraceZipPath, &d.HarPath, &d.ConsoleLogPath,
			&d.Occurrences, &d.FirstSeenAt, &d.LastSeenAt,
		); err != nil {
			return nil, err
		}
		if len(evRaw) > 0 {
			var parsed map[string]any
			if json.Unmarshal(evRaw, &parsed) == nil && len(parsed) > 0 {
				d.Evidence = parsed
			}
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (p *PostgresStore) CountDefects(ctx context.Context) (int, error) {
	var count int
	err := p.pool.QueryRow(ctx, `SELECT COUNT(*) FROM defects`).Scan(&count)
	return count, err
}

func (p *PostgresStore) SaveBaseline(ctx context.Context, b models.BaselineMetric) error {
	fpsInput := b.KnownFingerprints
	if fpsInput == nil {
		fpsInput = make([]string, 0)
	}
	fps, err := json.Marshal(fpsInput)
	if err != nil {
		return err
	}
	_, err = p.pool.Exec(ctx, `
		INSERT INTO baselines (
			baseline_key, branch, source_run_id, p95_latency_ms, lcp_ms, cls, inp_ms,
			console_errors, a11y_critical_high, schema_drift_count, known_fingerprints, updated_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,NOW())
		ON CONFLICT (baseline_key) DO UPDATE SET
			branch = EXCLUDED.branch,
			source_run_id = EXCLUDED.source_run_id,
			p95_latency_ms = EXCLUDED.p95_latency_ms,
			lcp_ms = EXCLUDED.lcp_ms,
			cls = EXCLUDED.cls,
			inp_ms = EXCLUDED.inp_ms,
			console_errors = EXCLUDED.console_errors,
			a11y_critical_high = EXCLUDED.a11y_critical_high,
			schema_drift_count = EXCLUDED.schema_drift_count,
			known_fingerprints = EXCLUDED.known_fingerprints,
			updated_at = NOW()
	`,
		b.Branch+":"+b.Key, b.Branch, b.SourceRunID, b.P95LatencyMs, b.LCPMs, b.CLS, b.INPMs,
		b.ConsoleErrors, b.A11yCriticalHigh, b.SchemaDriftCount, fps,
	)
	return err
}

func upsertBaselineTx(ctx context.Context, tx pgx.Tx, branch string, now time.Time, b models.BaselineMetric) error {
	b.Branch = branch
	updatedAt := b.UpdatedAt
	if updatedAt.IsZero() {
		updatedAt = now
	}
	fpsInput := b.KnownFingerprints
	if fpsInput == nil {
		fpsInput = make([]string, 0)
	}
	fps, err := json.Marshal(fpsInput)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO baselines (
			baseline_key, branch, source_run_id, p95_latency_ms, lcp_ms, cls, inp_ms,
			console_errors, a11y_critical_high, schema_drift_count, known_fingerprints, updated_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
		ON CONFLICT (baseline_key) DO UPDATE SET
			branch = EXCLUDED.branch,
			source_run_id = EXCLUDED.source_run_id,
			p95_latency_ms = EXCLUDED.p95_latency_ms,
			lcp_ms = EXCLUDED.lcp_ms,
			cls = EXCLUDED.cls,
			inp_ms = EXCLUDED.inp_ms,
			console_errors = EXCLUDED.console_errors,
			a11y_critical_high = EXCLUDED.a11y_critical_high,
			schema_drift_count = EXCLUDED.schema_drift_count,
			known_fingerprints = EXCLUDED.known_fingerprints,
			updated_at = EXCLUDED.updated_at
	`,
		b.Branch+":"+b.Key, b.Branch, b.SourceRunID, b.P95LatencyMs, b.LCPMs, b.CLS, b.INPMs,
		b.ConsoleErrors, b.A11yCriticalHigh, b.SchemaDriftCount, fps, updatedAt,
	)
	return err
}

func (p *PostgresStore) ReplaceBaselines(ctx context.Context, branch string, baselines []models.BaselineMetric) error {
	if len(baselines) == 0 {
		return errors.New("replace baselines requires at least one metric")
	}
	if branch == "" {
		branch = "main"
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `DELETE FROM baselines WHERE branch = $1`, branch); err != nil {
		return err
	}

	now := time.Now().UTC()
	for _, b := range baselines {
		if err := upsertBaselineTx(ctx, tx, branch, now, b); err != nil {
			return err
		}
	}

	return tx.Commit(ctx)
}

func (p *PostgresStore) UpsertBaselines(ctx context.Context, branch string, baselines []models.BaselineMetric) error {
	if len(baselines) == 0 {
		return errors.New("upsert baselines requires at least one metric")
	}
	if branch == "" {
		branch = "main"
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	now := time.Now().UTC()
	for _, b := range baselines {
		if err := upsertBaselineTx(ctx, tx, branch, now, b); err != nil {
			return err
		}
	}

	return tx.Commit(ctx)
}

func (p *PostgresStore) ListBaselines(ctx context.Context, branch string) ([]models.BaselineMetric, error) {
	query := `SELECT baseline_key, branch, source_run_id, p95_latency_ms, lcp_ms, cls, inp_ms,
		console_errors, a11y_critical_high, schema_drift_count, known_fingerprints, updated_at
		FROM baselines`
	var rows pgx.Rows
	var err error
	if branch != "" {
		rows, err = p.pool.Query(ctx, query+` WHERE branch = $1 ORDER BY baseline_key`, branch)
	} else {
		rows, err = p.pool.Query(ctx, query+` ORDER BY baseline_key`)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]models.BaselineMetric, 0)
	for rows.Next() {
		var b models.BaselineMetric
		var rawKey string
		var fpsRaw []byte
		if err := rows.Scan(
			&rawKey, &b.Branch, &b.SourceRunID, &b.P95LatencyMs, &b.LCPMs, &b.CLS, &b.INPMs,
			&b.ConsoleErrors, &b.A11yCriticalHigh, &b.SchemaDriftCount, &fpsRaw, &b.UpdatedAt,
		); err != nil {
			return nil, err
		}
		prefix := b.Branch + ":"
		if len(rawKey) > len(prefix) && rawKey[:len(prefix)] == prefix {
			b.Key = rawKey[len(prefix):]
		} else {
			b.Key = rawKey
		}
		b.KnownFingerprints = make([]string, 0)
		_ = json.Unmarshal(fpsRaw, &b.KnownFingerprints)
		out = append(out, b)
	}
	return out, rows.Err()
}

func (p *PostgresStore) SaveRemediation(ctx context.Context, e models.RemediationEvent) error {
	if e.CreatedAt.IsZero() {
		e.CreatedAt = time.Now().UTC()
	}
	_, err := p.pool.Exec(ctx, `
		INSERT INTO remediations (id, trigger_name, action, outcome, detail, trace_id, created_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7)
		ON CONFLICT (id) DO UPDATE SET outcome = EXCLUDED.outcome, detail = EXCLUDED.detail
	`, e.ID, e.Trigger, e.Action, e.Outcome, e.Detail, e.TraceID, e.CreatedAt)
	return err
}

func (p *PostgresStore) ListRemediations(ctx context.Context, limit int) ([]models.RemediationEvent, error) {
	if limit <= 0 {
		limit = 25
	}
	rows, err := p.pool.Query(ctx, `
		SELECT id, trigger_name, action, outcome, detail, trace_id, created_at
		FROM remediations ORDER BY created_at DESC LIMIT $1
	`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]models.RemediationEvent, 0, limit)
	for rows.Next() {
		var e models.RemediationEvent
		if err := rows.Scan(&e.ID, &e.Trigger, &e.Action, &e.Outcome, &e.Detail, &e.TraceID, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (p *PostgresStore) GetCircuitBreaker(ctx context.Context, target string) (models.CircuitBreakerRecord, error) {
	var rec models.CircuitBreakerRecord
	var tsRaw []byte
	var openedAt *time.Time
	var halfOpenSince *time.Time
	err := p.pool.QueryRow(ctx, `
		SELECT target, state, failure_timestamps, consecutive_failures, total_remediations,
			total_blocked, opened_at, half_open_since, last_outcome, last_updated_at
		FROM remediation_circuit_breakers
		WHERE target = $1
	`, target).Scan(
		&rec.Target, &rec.State, &tsRaw, &rec.ConsecutiveFailures, &rec.TotalRemediations,
		&rec.TotalBlocked, &openedAt, &halfOpenSince, &rec.LastOutcome, &rec.LastUpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return models.CircuitBreakerRecord{}, ErrNotFound
	}
	if err != nil {
		return models.CircuitBreakerRecord{}, err
	}
	rec.FailureTimestamps = make([]time.Time, 0)
	if len(tsRaw) > 0 {
		_ = json.Unmarshal(tsRaw, &rec.FailureTimestamps)
	}
	rec.OpenedAt = openedAt
	rec.HalfOpenSince = halfOpenSince
	return rec, nil
}

func upsertCircuitBreakerExec(ctx context.Context, execFn func(context.Context, string, ...any) (any, error), rec models.CircuitBreakerRecord) (models.CircuitBreakerRecord, error) {
	if rec.LastUpdatedAt.IsZero() {
		rec.LastUpdatedAt = time.Now().UTC()
	}
	tsSlice := rec.FailureTimestamps
	if tsSlice == nil {
		tsSlice = make([]time.Time, 0)
	}
	tsRaw, err := json.Marshal(tsSlice)
	if err != nil {
		return models.CircuitBreakerRecord{}, err
	}
	_, err = execFn(ctx, `
		INSERT INTO remediation_circuit_breakers (
			target, state, failure_timestamps, consecutive_failures, total_remediations,
			total_blocked, opened_at, half_open_since, last_outcome, last_updated_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
		ON CONFLICT (target) DO UPDATE SET
			state = EXCLUDED.state,
			failure_timestamps = EXCLUDED.failure_timestamps,
			consecutive_failures = EXCLUDED.consecutive_failures,
			total_remediations = EXCLUDED.total_remediations,
			total_blocked = EXCLUDED.total_blocked,
			opened_at = EXCLUDED.opened_at,
			half_open_since = EXCLUDED.half_open_since,
			last_outcome = EXCLUDED.last_outcome,
			last_updated_at = EXCLUDED.last_updated_at
	`,
		rec.Target, rec.State, tsRaw, rec.ConsecutiveFailures, rec.TotalRemediations,
		rec.TotalBlocked, rec.OpenedAt, rec.HalfOpenSince, rec.LastOutcome, rec.LastUpdatedAt,
	)
	if err != nil {
		return models.CircuitBreakerRecord{}, err
	}
	return rec, nil
}

func (p *PostgresStore) SaveCircuitBreaker(ctx context.Context, rec models.CircuitBreakerRecord) error {
	_, err := upsertCircuitBreakerExec(ctx, func(ctx context.Context, sql string, args ...any) (any, error) {
		return p.pool.Exec(ctx, sql, args...)
	}, rec)
	return err
}

func (p *PostgresStore) UpdateCircuitBreaker(
	ctx context.Context,
	target string,
	fn func(rec models.CircuitBreakerRecord, exists bool) (next models.CircuitBreakerRecord, save bool, err error),
) (models.CircuitBreakerRecord, error) {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return models.CircuitBreakerRecord{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Serialize concurrent first-time initialization and state transitions per target across processes.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "remediation_circuit_breaker:"+target); err != nil {
		return models.CircuitBreakerRecord{}, err
	}

	var rec models.CircuitBreakerRecord
	var tsRaw []byte
	var openedAt *time.Time
	var halfOpenSince *time.Time
	exists := true
	err = tx.QueryRow(ctx, `
		SELECT target, state, failure_timestamps, consecutive_failures, total_remediations,
			total_blocked, opened_at, half_open_since, last_outcome, last_updated_at
		FROM remediation_circuit_breakers
		WHERE target = $1
		FOR UPDATE
	`, target).Scan(
		&rec.Target, &rec.State, &tsRaw, &rec.ConsecutiveFailures, &rec.TotalRemediations,
		&rec.TotalBlocked, &openedAt, &halfOpenSince, &rec.LastOutcome, &rec.LastUpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		exists = false
		rec = models.CircuitBreakerRecord{}
	} else if err != nil {
		return models.CircuitBreakerRecord{}, err
	} else {
		rec.FailureTimestamps = make([]time.Time, 0)
		if len(tsRaw) > 0 {
			_ = json.Unmarshal(tsRaw, &rec.FailureTimestamps)
		}
		rec.OpenedAt = openedAt
		rec.HalfOpenSince = halfOpenSince
	}

	next, save, err := fn(rec, exists)
	if err != nil {
		return models.CircuitBreakerRecord{}, err
	}
	if save {
		next.Target = target
		saved, err := upsertCircuitBreakerExec(ctx, func(ctx context.Context, sql string, args ...any) (any, error) {
			return tx.Exec(ctx, sql, args...)
		}, next)
		if err != nil {
			return models.CircuitBreakerRecord{}, err
		}
		next = saved
	}

	if err := tx.Commit(ctx); err != nil {
		return models.CircuitBreakerRecord{}, err
	}
	return next, nil
}
