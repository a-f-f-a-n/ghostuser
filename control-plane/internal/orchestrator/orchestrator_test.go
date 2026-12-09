package orchestrator

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ghostuser/control-plane/internal/config"
	"github.com/ghostuser/control-plane/internal/db"
	"github.com/ghostuser/control-plane/internal/models"
)

func TestPruneOldArtifactsPreservesRecentAndBaselineRuns(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()

	store := db.NewMemoryStore()
	defer store.Close()

	// Pin run-001 in main baseline so it must be preserved even though it's the oldest
	if err := store.SaveBaseline(ctx, models.BaselineMetric{
		Key:         "persona:subway-tunnel",
		Branch:      "main",
		SourceRunID: "run-001",
	}); err != nil {
		t.Fatal(err)
	}

	runs := []string{"run-001", "run-002", "run-003", "run-004"}
	now := time.Now().UTC()
	for i, id := range runs {
		dir := filepath.Join(tmpDir, id)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "trace.zip"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		ts := now.Add(time.Duration(i) * time.Minute)
		if err := os.Chtimes(dir, ts, ts); err != nil {
			t.Fatal(err)
		}
	}

	cfg := config.Config{
		ArtifactsDir:           tmpDir,
		ArtifactsRetentionRuns: 2,
	}
	orch := New(cfg, store, nil, nil)
	orch.PruneOldArtifacts(ctx)

	// Expect run-001 (baseline-pinned), run-003, run-004 kept; run-002 pruned
	for _, keep := range []string{"run-001", "run-003", "run-004"} {
		if _, err := os.Stat(filepath.Join(tmpDir, keep)); err != nil {
			t.Fatalf("expected artifact dir %s to be preserved: %v", keep, err)
		}
	}
	if _, err := os.Stat(filepath.Join(tmpDir, "run-002")); !os.IsNotExist(err) {
		t.Fatalf("expected run-002 artifact dir to be pruned, got err=%v", err)
	}
}
