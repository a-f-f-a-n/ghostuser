package db

import (
	"context"
	"errors"
	"os"
	"strings"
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

	reaped, err := pg.ReapStaleRuns(ctx, "interrupted by restart")
	if err != nil || reaped != 1 {
		t.Fatalf("ReapStaleRuns expected 1, got %d err=%v", reaped, err)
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
