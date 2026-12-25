package db

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ghostuser/control-plane/internal/models"
)

func TestPostgresStoreIntegration(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("TEST_DATABASE_URL"))
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL unset; skipping PostgresStore integration test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	pg, err := OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatalf("OpenPostgres: %v", err)
	}
	defer pg.Close()

	if _, err := pg.pool.Exec(ctx, `TRUNCATE TABLE runs, defects, baselines, remediations, remediation_circuit_breakers`); err != nil {
		t.Fatalf("truncate tables: %v", err)
	}

	now := time.Date(2026, 12, 14, 7, 0, 0, 0, time.UTC)
	passedRun := models.RunRecord{
		ID:          "pg-run-passed",
		Branch:      "main",
		Mode:        models.ModeFull,
		TargetURL:   "http://demo-target:3000",
		Status:      "passed",
		GatePassed:  true,
		TraceID:     "0123456789abcdef0123456789abcdef",
		Traceparent: "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01",
		DurationMs:  120,
		CreatedAt:   now,
		CompletedAt: &now,
		GateReport:  models.GateReport{Passed: true, Reasons: []string{}},
	}
	runningRun := models.RunRecord{
		ID:         "pg-run-stale",
		Branch:     "main",
		Mode:       models.ModeCanary,
		TargetURL:  "http://demo-target:3000",
		Status:     "running",
		GatePassed: false,
		TraceID:    "fedcba9876543210fedcba9876543210",
		CreatedAt:  now.Add(time.Minute),
		GateReport: models.GateReport{Passed: true},
	}

	if err := pg.SaveRun(ctx, passedRun); err != nil {
		t.Fatalf("SaveRun passed: %v", err)
	}
	if err := pg.SaveRun(ctx, runningRun); err != nil {
		t.Fatalf("SaveRun running: %v", err)
	}

	cnt, err := pg.CountRuns(ctx)
	if err != nil || cnt != 2 {
		t.Fatalf("CountRuns expected 2, got %d err=%v", cnt, err)
	}
	runs, err := pg.ListRuns(ctx, 10)
	if err != nil || len(runs) != 2 || runs[0].ID != "pg-run-stale" {
		t.Fatalf("ListRuns mismatch: %+v err=%v", runs, err)
	}

	freshRun := models.RunRecord{
		ID:        "pg-run-fresh",
		Branch:    "main",
		Mode:      models.ModeCanary,
		TargetURL: "http://demo-target:3000",
		Status:    "running",
		CreatedAt: time.Now().UTC(),
	}
	if err := pg.SaveRun(ctx, freshRun); err != nil {
		t.Fatalf("SaveRun fresh: %v", err)
	}
	if _, err := pg.pool.Exec(ctx, `
		INSERT INTO runs (id, branch, mode, target_url, status, gate_passed, payload, created_at)
		VALUES ('pg-run-corrupt', 'main', 'full', 'http://demo-target:3000', 'running', FALSE, '{"corrupt": true'::jsonb || '{}'::jsonb, $1)
	`, now); err != nil {
		// Valid jsonb that fails RunRecord unmarshal (string instead of int duration_ms)
		if _, err2 := pg.pool.Exec(ctx, `
			INSERT INTO runs (id, branch, mode, target_url, status, gate_passed, payload, created_at)
			VALUES ('pg-run-corrupt', 'main', 'full', 'http://demo-target:3000', 'running', FALSE, '{"id":"pg-run-corrupt","duration_ms":"bad-type","keep_me":123}'::jsonb, $1)
		`, now); err2 != nil {
			t.Fatalf("insert corrupt run: %v", err2)
		}
	}

	reaped, err := pg.ReapStaleRuns(ctx, time.Minute, "interrupted by restart")
	if err != nil || reaped != 2 {
		t.Fatalf("ReapStaleRuns(1m) expected 2 (stale + corrupt, fresh spared), got %d err=%v", reaped, err)
	}
	freshAfter, err := pg.GetRun(ctx, "pg-run-fresh")
	if err != nil || freshAfter.Status != "running" {
		t.Fatalf("expected fresh running run spared, got %+v err=%v", freshAfter, err)
	}
	var corruptStatus string
	var corruptPayload string
	if err := pg.pool.QueryRow(ctx, `SELECT status, payload::text FROM runs WHERE id = 'pg-run-corrupt'`).Scan(&corruptStatus, &corruptPayload); err != nil {
		t.Fatalf("query corrupt run: %v", err)
	}
	if corruptStatus != "failed" || !strings.Contains(corruptPayload, "keep_me") {
		t.Fatalf("expected corrupt run failed with raw payload preserved, status=%q payload=%s", corruptStatus, corruptPayload)
	}
	if _, err := pg.pool.Exec(ctx, `DELETE FROM runs WHERE id IN ('pg-run-fresh', 'pg-run-corrupt')`); err != nil {
		t.Fatalf("cleanup extra runs: %v", err)
	}

	staleAfter, err := pg.GetRun(ctx, "pg-run-stale")
	if err != nil || staleAfter.Status != "failed" || staleAfter.GatePassed || staleAfter.CompletedAt == nil {
		t.Fatalf("expected reaped run failed with CompletedAt, got %+v err=%v", staleAfter, err)
	}
	if len(staleAfter.GateReport.Reasons) == 0 || staleAfter.GateReport.Reasons[0] != "interrupted by restart" {
		t.Fatalf("expected reap reason preserved, got %+v", staleAfter.GateReport.Reasons)
	}
	if _, err := pg.GetRun(ctx, "does-not-exist"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing run, got %v", err)
	}

	defect := models.DefectFinding{
		Fingerprint: "fp_pg_idem",
		Code:        "IDEMPOTENCY_DUPLICATE_DEBIT",
		RunID:       "pg-run-stale",
		Persona:     "subway-tunnel",
		Category:    "idempotency",
		Severity:    "critical",
		Title:       "Duplicate debit",
		Endpoint:    "/api/transfers",
		Evidence:    map[string]any{"txCount": 2},
	}
	saved1, err := pg.UpsertDefect(ctx, defect)
	if err != nil || saved1.Occurrences != 1 || saved1.Code != "IDEMPOTENCY_DUPLICATE_DEBIT" {
		t.Fatalf("first UpsertDefect mismatch: %+v err=%v", saved1, err)
	}
	defect.RunID = "pg-run-passed"
	saved2, err := pg.UpsertDefect(ctx, defect)
	if err != nil || saved2.Occurrences != 2 {
		t.Fatalf("second UpsertDefect expected occurrences=2, got %+v err=%v", saved2, err)
	}
	defCnt, err := pg.CountDefects(ctx)
	if err != nil || defCnt != 1 {
		t.Fatalf("CountDefects expected 1, got %d err=%v", defCnt, err)
	}
	defList, err := pg.ListDefects(ctx, 10)
	if err != nil || len(defList) != 1 || defList[0].Evidence["txCount"] == nil {
		t.Fatalf("ListDefects mismatch: %+v err=%v", defList, err)
	}

	if err := pg.SaveBaseline(ctx, models.BaselineMetric{
		Key:               "persona:subway-tunnel",
		Branch:            "main",
		SourceRunID:       "pg-run-passed",
		P95LatencyMs:      110,
		KnownFingerprints: []string{"fp_pg_idem"},
	}); err != nil {
		t.Fatalf("SaveBaseline: %v", err)
	}
	baselines, err := pg.ListBaselines(ctx, "main")
	if err != nil || len(baselines) != 1 || len(baselines[0].KnownFingerprints) != 1 {
		t.Fatalf("ListBaselines mismatch: %+v err=%v", baselines, err)
	}

	if err := pg.ReplaceBaselines(ctx, "main", nil); err == nil {
		t.Fatal("expected ReplaceBaselines to reject empty slice")
	}
	if err := pg.SaveBaseline(ctx, models.BaselineMetric{
		Key:         "persona:keep-staging",
		Branch:      "staging",
		SourceRunID: "pg-run-stage",
	}); err != nil {
		t.Fatalf("SaveBaseline staging: %v", err)
	}
	if err := pg.ReplaceBaselines(ctx, "main", []models.BaselineMetric{
		{Key: "persona:visual-stability", SourceRunID: "pg-run-new", P95LatencyMs: 90, KnownFingerprints: []string{"fp_new"}},
		{Key: "suite:api-fuzzer", SourceRunID: "pg-run-new", P95LatencyMs: 30},
	}); err != nil {
		t.Fatalf("ReplaceBaselines main: %v", err)
	}
	replacedMain, err := pg.ListBaselines(ctx, "main")
	if err != nil || len(replacedMain) != 2 || replacedMain[0].Key != "persona:visual-stability" {
		t.Fatalf("expected atomic main baseline replacement, got %+v err=%v", replacedMain, err)
	}
	if err := pg.UpsertBaselines(ctx, "main", []models.BaselineMetric{
		{Key: "suite:api-fuzzer", SourceRunID: "pg-run-partial", P95LatencyMs: 44},
	}); err != nil {
		t.Fatalf("UpsertBaselines main: %v", err)
	}
	upsertedMain, err := pg.ListBaselines(ctx, "main")
	if err != nil || len(upsertedMain) != 2 || upsertedMain[0].SourceRunID != "pg-run-new" || upsertedMain[1].SourceRunID != "pg-run-partial" || upsertedMain[1].P95LatencyMs != 44 {
		t.Fatalf("expected UpsertBaselines to preserve visual-stability and update api-fuzzer, got %+v err=%v", upsertedMain, err)
	}
	stagingBase, err := pg.ListBaselines(ctx, "staging")
	if err != nil || len(stagingBase) != 1 || stagingBase[0].Key != "persona:keep-staging" {
		t.Fatalf("expected staging branch untouched, got %+v err=%v", stagingBase, err)
	}

	if err := pg.SaveRemediation(ctx, models.RemediationEvent{
		ID:        "rem-pg-1",
		Trigger:   "canary_3",
		Action:    "container_restart",
		Outcome:   "recovered",
		Detail:    "ok",
		TraceID:   "trace-pg-1",
		CreatedAt: now,
	}); err != nil {
		t.Fatalf("SaveRemediation: %v", err)
	}
	rems, err := pg.ListRemediations(ctx, 10)
	if err != nil || len(rems) != 1 || rems[0].ID != "rem-pg-1" {
		t.Fatalf("ListRemediations mismatch: %+v err=%v", rems, err)
	}

	if _, err := pg.GetCircuitBreaker(ctx, "demo-target"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for initial circuit breaker, got %v", err)
	}
	openedAt := now
	if err := pg.SaveCircuitBreaker(ctx, models.CircuitBreakerRecord{
		Target:              "demo-target",
		State:               "open",
		FailureTimestamps:   []time.Time{now.Add(-30 * time.Second), now},
		ConsecutiveFailures: 2,
		TotalRemediations:   2,
		OpenedAt:            &openedAt,
		LastOutcome:         "failure",
		LastUpdatedAt:       now,
	}); err != nil {
		t.Fatalf("SaveCircuitBreaker: %v", err)
	}
	cb, err := pg.GetCircuitBreaker(ctx, "demo-target")
	if err != nil || cb.State != "open" || cb.ConsecutiveFailures != 2 || len(cb.FailureTimestamps) != 2 {
		t.Fatalf("GetCircuitBreaker mismatch: %+v err=%v", cb, err)
	}
}

func TestPostgresStoreCircuitBreakerConcurrentMultiInstance(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("TEST_DATABASE_URL"))
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL unset; skipping PostgresStore concurrency integration test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	pg1, err := OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatalf("OpenPostgres pg1: %v", err)
	}
	defer pg1.Close()

	pg2, err := OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatalf("OpenPostgres pg2: %v", err)
	}
	defer pg2.Close()

	if _, err := pg1.pool.Exec(ctx, `TRUNCATE TABLE remediation_circuit_breakers`); err != nil {
		t.Fatalf("truncate remediation_circuit_breakers: %v", err)
	}

	now := time.Date(2026, 12, 24, 15, 0, 0, 0, time.UTC)

	// Case A: expired-open -> half_open single-probe race across two independent pools.
	openedAt := now.Add(-60 * time.Second)
	if err := pg1.SaveCircuitBreaker(ctx, models.CircuitBreakerRecord{
		Target:            "demo-target",
		State:             "open",
		FailureTimestamps: []time.Time{openedAt},
		OpenedAt:          &openedAt,
		LastUpdatedAt:     openedAt,
	}); err != nil {
		t.Fatalf("seed open breaker: %v", err)
	}

	const callers = 20
	var winners atomic.Int32
	var errCount atomic.Int32
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		pool := pg1
		if i%2 == 1 {
			pool = pg2
		}
		go func(store *PostgresStore) {
			defer wg.Done()
			<-start
			won := false
			_, uErr := store.UpdateCircuitBreaker(ctx, "demo-target", func(rec models.CircuitBreakerRecord, exists bool) (models.CircuitBreakerRecord, bool, error) {
				if !exists {
					return rec, false, errors.New("expected seeded breaker row to exist")
				}
				if rec.State == "open" && rec.OpenedAt != nil && now.Sub(*rec.OpenedAt) >= 30*time.Second {
					rec.State = "half_open"
					tHalf := now
					rec.HalfOpenSince = &tHalf
					rec.LastUpdatedAt = now
					won = true
					return rec, true, nil
				}
				rec.TotalBlocked++
				rec.LastUpdatedAt = now
				return rec, true, nil
			})
			if uErr != nil {
				errCount.Add(1)
				return
			}
			if won {
				winners.Add(1)
			}
		}(pool)
	}
	close(start)
	wg.Wait()

	if errCount.Load() != 0 {
		t.Fatalf("Case A: expected 0 errors across concurrent UpdateCircuitBreaker calls, got %d", errCount.Load())
	}
	if winners.Load() != 1 {
		t.Fatalf("Case A: expected exactly 1 half_open probe winner across two Postgres pools, got %d", winners.Load())
	}
	gotA, err := pg2.GetCircuitBreaker(ctx, "demo-target")
	if err != nil {
		t.Fatalf("Case A: GetCircuitBreaker: %v", err)
	}
	if gotA.State != "half_open" || gotA.TotalBlocked != callers-1 {
		t.Fatalf("Case A: expected state=half_open total_blocked=%d, got %+v", callers-1, gotA)
	}

	// Case B: first-row creation + concurrent failure increments on a brand-new target.
	const increments = 20
	var recErrs atomic.Int32
	startB := make(chan struct{})
	for i := 0; i < increments; i++ {
		wg.Add(1)
		pool := pg1
		if i%2 == 1 {
			pool = pg2
		}
		go func(store *PostgresStore) {
			defer wg.Done()
			<-startB
			_, uErr := store.UpdateCircuitBreaker(ctx, "brand-new-target", func(rec models.CircuitBreakerRecord, exists bool) (models.CircuitBreakerRecord, bool, error) {
				if !exists {
					rec = models.CircuitBreakerRecord{
						Target:            "brand-new-target",
						State:             "closed",
						FailureTimestamps: make([]time.Time, 0),
					}
				}
				rec.FailureTimestamps = append(rec.FailureTimestamps, now)
				rec.ConsecutiveFailures++
				rec.TotalRemediations++
				rec.LastOutcome = "failure"
				rec.LastUpdatedAt = now
				return rec, true, nil
			})
			if uErr != nil {
				recErrs.Add(1)
			}
		}(pool)
	}
	close(startB)
	wg.Wait()

	if recErrs.Load() != 0 {
		t.Fatalf("Case B: expected 0 errors across concurrent failure increments, got %d", recErrs.Load())
	}
	gotB, err := pg1.GetCircuitBreaker(ctx, "brand-new-target")
	if err != nil {
		t.Fatalf("Case B: GetCircuitBreaker: %v", err)
	}
	if gotB.ConsecutiveFailures != increments || gotB.TotalRemediations != increments || len(gotB.FailureTimestamps) != increments {
		t.Fatalf("Case B: expected %d consecutive/total/timestamps (zero lost updates), got %+v", increments, gotB)
	}
}

