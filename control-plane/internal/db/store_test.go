package db

import (
	"context"
	"testing"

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
		Title:          "IDOR",
		Endpoint:       "/api/orders/:id",
		ScreenshotPath: "r2/race-auth_failure.png",
	})
	if err != nil || d2.Occurrences != 2 || d2.ScreenshotPath != "r2/race-auth_failure.png" {
		t.Fatalf("unexpected second upsert: %+v err=%v", d2, err)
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
