package db

import (
	"context"
	"testing"
	"time"

	"github.com/ghostuser/control-plane/internal/models"
)

func TestMemoryStoreDefectUpsertAndBaselines(t *testing.T) {
	ctx := context.Background()
	st := NewMemoryStore()
	defer st.Close()

	d1, err := st.UpsertDefect(ctx, models.DefectFinding{
		Fingerprint: "fp_1234",
		RunID:       "r1",
		Persona:     "race-auth",
		Category:    "security",
		Severity:    "critical",
		Title:       "IDOR",
		Endpoint:    "/api/orders/:id",
	})
	if err != nil || d1.Occurrences != 1 {
		t.Fatalf("unexpected first upsert: %+v err=%v", d1, err)
	}

	d2, err := st.UpsertDefect(ctx, models.DefectFinding{
		Fingerprint:    "fp_1234",
		RunID:          "r2",
		Persona:        "race-auth",
		Category:       "security",
		Severity:       "critical",
		Title:          "IDOR Updated",
		Endpoint:       "/api/orders/:id",
		Occurrences:    3,
		ScreenshotPath: "r2/race-auth_failure.png",
	})
	if err != nil || d2.Occurrences != 4 || d2.Title != "IDOR Updated" || d2.ScreenshotPath != "r2/race-auth_failure.png" {
		t.Fatalf("unexpected second upsert: %+v err=%v", d2, err)
	}

	if cntDefects, err := st.CountDefects(ctx); err != nil || cntDefects != 1 {
		t.Fatalf("CountDefects got=%d err=%v", cntDefects, err)
	}

	_ = st.SaveRun(ctx, models.RunRecord{ID: "r1", Status: "passed"})
	_ = st.SaveRun(ctx, models.RunRecord{ID: "r2", Status: "failed"})
	if cntRuns, err := st.CountRuns(ctx); err != nil || cntRuns != 2 {
		t.Fatalf("CountRuns got=%d err=%v", cntRuns, err)
	}

	if err := st.SaveBaseline(ctx, models.BaselineMetric{
		Key:          "persona:race-auth",
		Branch:       "main",
		SourceRunID:  "r1",
		P95LatencyMs: 95.5,
	}); err != nil {
		t.Fatalf("SaveBaseline: %v", err)
	}
	bases, err := st.ListBaselines(ctx, "main")
	if err != nil || len(bases) != 1 || bases[0].P95LatencyMs != 95.5 {
		t.Fatalf("ListBaselines unexpected: %+v err=%v", bases, err)
	}
}

func TestMemoryStoreTopKHeapAndRemediations(t *testing.T) {
	ctx := context.Background()
	st := NewMemoryStore()
	defer st.Close()

	baseTime := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	for _, offset := range []int{5, 1, 9, 3, 10, 2, 8, 4, 7, 6} {
		id := "run-" + string(rune('0'+offset))
		if offset == 10 {
			id = "run-10"
		}
		ts := baseTime.Add(time.Duration(offset) * time.Minute)
		_ = st.SaveRun(ctx, models.RunRecord{
			ID:        id,
			CreatedAt: ts,
		})
		_ = st.SaveRemediation(ctx, models.RemediationEvent{
			ID:        id,
			CreatedAt: ts,
		})
	}

	top1, err := st.ListRuns(ctx, 1)
	if err != nil || len(top1) != 1 || top1[0].ID != "run-10" {
		t.Fatalf("expected top1=run-10, got %+v err=%v", top1, err)
	}

	top3, err := st.ListRuns(ctx, 3)
	if err != nil || len(top3) != 3 || top3[0].ID != "run-10" || top3[1].ID != "run-9" || top3[2].ID != "run-8" {
		t.Fatalf("expected top3=[run-10, run-9, run-8], got %+v err=%v", top3, err)
	}

	rems, err := st.ListRemediations(ctx, 3)
	if err != nil || len(rems) != 3 || rems[0].ID != "run-10" || rems[1].ID != "run-9" || rems[2].ID != "run-8" {
		t.Fatalf("expected CreatedAt DESC order [run-10, run-9, run-8], got %+v err=%v", rems, err)
	}
}

func TestMemoryStoreBoundedRunsAndDefects(t *testing.T) {
	ctx := context.Background()
	st := NewMemoryStore()
	defer st.Close()

	baseTime := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	for i := 0; i < maxMemoryRuns+25; i++ {
		_ = st.SaveRun(ctx, models.RunRecord{
			ID:        time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(i) * time.Second).Format(time.RFC3339Nano),
			CreatedAt: baseTime.Add(time.Duration(i) * time.Second),
		})
	}
	cntRuns, err := st.CountRuns(ctx)
	if err != nil || cntRuns != maxMemoryRuns {
		t.Fatalf("expected runs capped at %d, got %d (err=%v)", maxMemoryRuns, cntRuns, err)
	}
}

func TestMemoryStoreCircuitBreakerRoundTrip(t *testing.T) {
	ctx := context.Background()
	st := NewMemoryStore()
	defer st.Close()

	if _, err := st.GetCircuitBreaker(ctx, "demo-target"); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound for missing breaker, got %v", err)
	}

	now := time.Date(2026, 12, 14, 6, 0, 0, 0, time.UTC)
	opened := now.Add(-1 * time.Minute)
	expectedOpened := opened
	rec := models.CircuitBreakerRecord{
		Target:              "demo-target",
		State:               "open",
		FailureTimestamps:   []time.Time{opened},
		ConsecutiveFailures: 3,
		TotalRemediations:   3,
		TotalBlocked:        1,
		OpenedAt:            &opened,
		LastOutcome:         "failure",
		LastUpdatedAt:       now,
	}
	if err := st.SaveCircuitBreaker(ctx, rec); err != nil {
		t.Fatalf("SaveCircuitBreaker: %v", err)
	}

	// Mutate caller slice/pointer to verify store isolation.
	rec.FailureTimestamps[0] = now.Add(time.Hour)
	*rec.OpenedAt = now.Add(time.Hour)

	got, err := st.GetCircuitBreaker(ctx, "demo-target")
	if err != nil {
		t.Fatalf("GetCircuitBreaker: %v", err)
	}
	if got.State != "open" || len(got.FailureTimestamps) != 1 || !got.FailureTimestamps[0].Equal(expectedOpened) {
		t.Fatalf("expected isolated failure timestamps [%v], got %+v", expectedOpened, got)
	}
	if got.OpenedAt == nil || !got.OpenedAt.Equal(expectedOpened) {
		t.Fatalf("expected isolated OpenedAt %v, got %v", expectedOpened, got.OpenedAt)
	}

	// Mutating returned record must not affect stored record.
	got.FailureTimestamps[0] = now.Add(2 * time.Hour)
	*got.OpenedAt = now.Add(2 * time.Hour)
	gotAgain, err := st.GetCircuitBreaker(ctx, "demo-target")
	if err != nil {
		t.Fatalf("second GetCircuitBreaker: %v", err)
	}
	if !gotAgain.FailureTimestamps[0].Equal(expectedOpened) || !gotAgain.OpenedAt.Equal(expectedOpened) {
		t.Fatalf("stored breaker mutated through returned copy: %+v", gotAgain)
	}
}

func TestMemoryStoreReapStaleRuns(t *testing.T) {
	st := NewMemoryStore()
	defer st.Close()
	ctx := context.Background()

	completedAt := time.Date(2026, 12, 14, 5, 0, 0, 0, time.UTC)
	if err := st.SaveRun(ctx, models.RunRecord{
		ID:          "run-passed",
		Status:      "passed",
		GatePassed:  true,
		CompletedAt: &completedAt,
		CreatedAt:   completedAt.Add(-time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveRun(ctx, models.RunRecord{
		ID:         "run-stale-1",
		Status:     "running",
		GatePassed: false,
		GateReport: models.GateReport{Passed: true},
		CreatedAt:  completedAt.Add(time.Minute),
	}); err != nil {
		t.Fatal(err)
	}

	// Fresh running run should be spared when olderThan threshold is set.
	if err := st.SaveRun(ctx, models.RunRecord{
		ID:        "run-fresh",
		Status:    "running",
		CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	reaped, err := st.ReapStaleRuns(ctx, time.Minute, "interrupted by control-plane restart")
	if err != nil {
		t.Fatalf("ReapStaleRuns failed: %v", err)
	}
	if reaped != 1 {
		t.Fatalf("expected 1 stale run reaped (fresh spared), got %d", reaped)
	}

	stale, err := st.GetRun(ctx, "run-stale-1")
	if err != nil {
		t.Fatalf("GetRun stale: %v", err)
	}
	if stale.Status != "failed" || stale.GatePassed || stale.GateReport.Passed || stale.CompletedAt == nil {
		t.Fatalf("expected stale run marked failed with CompletedAt, got %+v", stale)
	}
	if len(stale.GateReport.Reasons) == 0 || stale.GateReport.Reasons[0] != "interrupted by control-plane restart" {
		t.Fatalf("expected reap reason in GateReport, got %+v", stale.GateReport.Reasons)
	}

	fresh, err := st.GetRun(ctx, "run-fresh")
	if err != nil || fresh.Status != "running" {
		t.Fatalf("expected fresh running run spared, got %+v err=%v", fresh, err)
	}

	passed, err := st.GetRun(ctx, "run-passed")
	if err != nil {
		t.Fatalf("GetRun passed: %v", err)
	}
	if passed.Status != "passed" || !passed.GatePassed || passed.CompletedAt == nil || !passed.CompletedAt.Equal(completedAt) {
		t.Fatalf("expected passed run untouched, got %+v", passed)
	}

	// olderThan == 0 reaps remaining fresh running run.
	again, err := st.ReapStaleRuns(ctx, 0, "interrupted by control-plane restart")
	if err != nil || again != 1 {
		t.Fatalf("expected 1 reaped when olderThan=0, got count=%d err=%v", again, err)
	}
	noneLeft, err := st.ReapStaleRuns(ctx, 0, "interrupted by control-plane restart")
	if err != nil || noneLeft != 0 {
		t.Fatalf("expected 0 reaped on final call, got count=%d err=%v", noneLeft, err)
	}
}

func TestMemoryStoreReplaceBaselinesAtomic(t *testing.T) {
	st := NewMemoryStore()
	defer st.Close()
	ctx := context.Background()

	if err := st.ReplaceBaselines(ctx, "main", nil); err == nil {
		t.Fatal("expected empty ReplaceBaselines to fail")
	}

	if err := st.SaveBaseline(ctx, models.BaselineMetric{
		Key: "persona:stale", Branch: "main", SourceRunID: "run-old", P95LatencyMs: 50,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveBaseline(ctx, models.BaselineMetric{
		Key: "persona:staging-keep", Branch: "staging", SourceRunID: "run-stage", P95LatencyMs: 80,
	}); err != nil {
		t.Fatal(err)
	}

	next := []models.BaselineMetric{
		{Key: "persona:visual-stability", SourceRunID: "run-new", P95LatencyMs: 120, KnownFingerprints: []string{"fp_1"}},
		{Key: "suite:api-fuzzer", SourceRunID: "run-new", P95LatencyMs: 35},
	}
	if err := st.ReplaceBaselines(ctx, "main", next); err != nil {
		t.Fatalf("ReplaceBaselines: %v", err)
	}

	mainGot, err := st.ListBaselines(ctx, "main")
	if err != nil {
		t.Fatalf("ListBaselines main: %v", err)
	}
	if len(mainGot) != 2 || mainGot[0].Key != "persona:visual-stability" || mainGot[1].Key != "suite:api-fuzzer" {
		t.Fatalf("expected stale main key replaced atomically, got %+v", mainGot)
	}

	stagingGot, err := st.ListBaselines(ctx, "staging")
	if err != nil || len(stagingGot) != 1 || stagingGot[0].Key != "persona:staging-keep" {
		t.Fatalf("expected staging branch preserved untouched, got %+v err=%v", stagingGot, err)
	}
}

func TestMemoryStoreUpsertBaselinesPreservesSiblings(t *testing.T) {
	st := NewMemoryStore()
	defer st.Close()
	ctx := context.Background()

	if err := st.UpsertBaselines(ctx, "main", nil); err == nil {
		t.Fatal("expected empty UpsertBaselines to fail")
	}
	if err := st.ReplaceBaselines(ctx, "main", []models.BaselineMetric{
		{Key: "persona:subway-tunnel", SourceRunID: "run-1", P95LatencyMs: 200},
		{Key: "suite:api-fuzzer", SourceRunID: "run-1", P95LatencyMs: 30},
	}); err != nil {
		t.Fatalf("ReplaceBaselines: %v", err)
	}

	if err := st.UpsertBaselines(ctx, "main", []models.BaselineMetric{
		{Key: "suite:api-fuzzer", SourceRunID: "run-2", P95LatencyMs: 42},
	}); err != nil {
		t.Fatalf("UpsertBaselines: %v", err)
	}

	got, err := st.ListBaselines(ctx, "main")
	if err != nil {
		t.Fatalf("ListBaselines: %v", err)
	}
	if len(got) != 2 || got[0].Key != "persona:subway-tunnel" || got[0].SourceRunID != "run-1" || got[1].Key != "suite:api-fuzzer" || got[1].P95LatencyMs != 42 {
		t.Fatalf("expected UpsertBaselines to update targeted key while preserving siblings, got %+v", got)
	}
}

