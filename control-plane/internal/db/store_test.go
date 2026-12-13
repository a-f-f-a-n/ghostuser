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
