package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ghostuser/control-plane/internal/config"
	"github.com/ghostuser/control-plane/internal/db"
	"github.com/ghostuser/control-plane/internal/models"
)

type failingBaselineStore struct {
	*db.MemoryStore
	listBaselinesErr error
	replaceErr       error
}

func (f *failingBaselineStore) ListBaselines(ctx context.Context, branch string) ([]models.BaselineMetric, error) {
	if f.listBaselinesErr != nil {
		return nil, f.listBaselinesErr
	}
	return f.MemoryStore.ListBaselines(ctx, branch)
}

func (f *failingBaselineStore) ReplaceBaselines(ctx context.Context, branch string, baselines []models.BaselineMetric) error {
	if f.replaceErr != nil {
		return f.replaceErr
	}
	return f.MemoryStore.ReplaceBaselines(ctx, branch, baselines)
}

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

func TestTriggerRunFullFlowAndRunnerErrors(t *testing.T) {
	ctx := context.Background()
	var resetCalls atomic.Int32
	var apiFail atomic.Bool
	var targetURL string

	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/api/reset-data" {
			resetCalls.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"reset":true}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer targetSrv.Close()
	targetURL = targetSrv.URL

	personasSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/run" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		runID, _ := req["run_id"].(string)
		_ = json.NewEncoder(w).Encode(models.PersonasRunnerResponse{
			RunID:      runID,
			TargetURL:  targetURL,
			Status:     "passed",
			DurationMs: 42,
			TraceID:    "0123456789abcdef0123456789abcdef",
			Results: []models.PersonaRunResult{
				{
					Persona:    "subway-tunnel",
					Status:     "passed",
					DurationMs: 25,
					Steps:      []models.StepResult{{Persona: "subway-tunnel", StepName: "transfer", Status: "passed", DurationMs: 25}},
				},
			},
		})
	}))
	defer personasSrv.Close()

	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/run" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if apiFail.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("api runner crashed"))
			return
		}
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		runID, _ := req["run_id"].(string)
		_ = json.NewEncoder(w).Encode(models.APISuiteResponse{
			RunID:      runID,
			TargetURL:  targetURL,
			Status:     "passed",
			DurationMs: 30,
			TraceID:    "0123456789abcdef0123456789abcdef",
			Steps:      []models.StepResult{{Persona: "api-fuzzer", StepName: "openapi_crud", Status: "passed", DurationMs: 18}},
		})
	}))
	defer apiSrv.Close()

	// 1. Happy path with AllowTargetResetData=true resets target once and passes
	store := db.NewMemoryStore()
	defer store.Close()
	cfg := config.Config{
		TargetURL:              targetURL,
		PersonasURL:            personasSrv.URL,
		APISuiteURL:            apiSrv.URL,
		ArtifactsDir:           t.TempDir(),
		ArtifactsRetentionRuns: 10,
		AllowTargetResetData:   true,
	}
	orch := New(cfg, store, nil, nil)
	res1, err := orch.TriggerRun(ctx, TriggerOptions{Branch: "main", Mode: models.ModeFull})
	if err != nil {
		t.Fatalf("TriggerRun failed: %v", err)
	}
	if resetCalls.Load() != 1 {
		t.Fatalf("expected /api/reset-data called once when AllowTargetResetData=true, got %d", resetCalls.Load())
	}
	if res1.Status != "passed" || !res1.GatePassed {
		t.Fatalf("expected passed run and gate, got status=%q gate=%v reasons=%v", res1.Status, res1.GatePassed, res1.GateReport.Reasons)
	}
	persisted, err := store.GetRun(ctx, res1.ID)
	if err != nil || persisted.Status != "passed" {
		t.Fatalf("expected run persisted in store, got %+v err=%v", persisted, err)
	}

	// 2. AllowTargetResetData=false must not call /api/reset-data
	resetCalls.Store(0)
	cfgNoReset := cfg
	cfgNoReset.AllowTargetResetData = false
	orchNoReset := New(cfgNoReset, store, nil, nil)
	res2, err := orchNoReset.TriggerRun(ctx, TriggerOptions{Branch: "main", Mode: models.ModeCanary})
	if err != nil {
		t.Fatalf("TriggerRun no-reset failed: %v", err)
	}
	if resetCalls.Load() != 0 {
		t.Fatalf("expected 0 /api/reset-data calls when AllowTargetResetData=false, got %d", resetCalls.Load())
	}
	if res2.Status != "passed" || !res2.GatePassed {
		t.Fatalf("expected passed canary run, got %+v", res2)
	}

	// 3. Runner HTTP 500 produces critical reliability defect and fails gate closed
	apiFail.Store(true)
	res3, err := orchNoReset.TriggerRun(ctx, TriggerOptions{Branch: "main", Mode: models.ModeFull})
	if err != nil {
		t.Fatalf("TriggerRun on runner 500 returned error instead of recording failure: %v", err)
	}
	if res3.Status != "failed" || res3.GatePassed || len(res3.Defects) == 0 {
		t.Fatalf("expected failed run & gate on api-fuzzer 500, got %+v", res3)
	}
	if res3.Defects[0].Persona != "api-fuzzer" || res3.Defects[0].Severity != "critical" {
		t.Fatalf("expected critical api-fuzzer reliability defect, got %+v", res3.Defects[0])
	}
}

func TestPruneOldArtifactsAbortsOnBaselineLookupError(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()

	baseStore := db.NewMemoryStore()
	defer baseStore.Close()
	if err := baseStore.SaveBaseline(ctx, models.BaselineMetric{
		Key:         "persona:subway-tunnel",
		Branch:      "main",
		SourceRunID: "run-001",
	}); err != nil {
		t.Fatal(err)
	}

	runs := []string{"run-001", "run-002", "run-003"}
	now := time.Now().UTC()
	for i, id := range runs {
		dir := filepath.Join(tmpDir, id)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "trace.zip"), []byte("keep"), 0o644); err != nil {
			t.Fatal(err)
		}
		ts := now.Add(time.Duration(i) * time.Minute)
		if err := os.Chtimes(dir, ts, ts); err != nil {
			t.Fatal(err)
		}
	}

	wrapped := &failingBaselineStore{
		MemoryStore:      baseStore,
		listBaselinesErr: errors.New("postgres timeout"),
	}
	orch := New(config.Config{
		ArtifactsDir:           tmpDir,
		ArtifactsRetentionRuns: 1,
	}, wrapped, nil, nil)
	orch.PruneOldArtifacts(ctx)

	for _, id := range runs {
		if _, err := os.Stat(filepath.Join(tmpDir, id)); err != nil {
			t.Fatalf("expected artifact dir %s to be preserved when ListBaselines errors: %v", id, err)
		}
	}
}

func TestTriggerRunFailsClosedOnBaselineLookupError(t *testing.T) {
	ctx := context.Background()
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer targetSrv.Close()

	personasSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		runID, _ := req["run_id"].(string)
		_ = json.NewEncoder(w).Encode(models.PersonasRunnerResponse{
			RunID:      runID,
			TargetURL:  targetSrv.URL,
			Status:     "passed",
			DurationMs: 20,
			Results: []models.PersonaRunResult{
				{
					Persona: "subway-tunnel",
					Status:  "passed",
					Steps:   []models.StepResult{{Persona: "subway-tunnel", StepName: "load", Status: "passed", DurationMs: 20}},
				},
			},
		})
	}))
	defer personasSrv.Close()

	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		runID, _ := req["run_id"].(string)
		_ = json.NewEncoder(w).Encode(models.APISuiteResponse{
			RunID:      runID,
			TargetURL:  targetSrv.URL,
			Status:     "passed",
			DurationMs: 15,
			Steps:      []models.StepResult{{Persona: "api-fuzzer", StepName: "contract", Status: "passed", DurationMs: 15}},
		})
	}))
	defer apiSrv.Close()

	baseStore := db.NewMemoryStore()
	defer baseStore.Close()
	wrapped := &failingBaselineStore{
		MemoryStore:      baseStore,
		listBaselinesErr: errors.New("connection refused"),
	}

	orch := New(config.Config{
		TargetURL:              targetSrv.URL,
		PersonasURL:            personasSrv.URL,
		APISuiteURL:            apiSrv.URL,
		ArtifactsDir:           t.TempDir(),
		ArtifactsRetentionRuns: 10,
	}, wrapped, nil, nil)

	res, err := orch.TriggerRun(ctx, TriggerOptions{Branch: "main", Mode: models.ModeFull})
	if err != nil {
		t.Fatalf("TriggerRun failed: %v", err)
	}
	if res.GatePassed || res.Status != "failed" {
		t.Fatalf("expected gate and run to fail closed on ListBaselines error, got status=%q gate=%v", res.Status, res.GatePassed)
	}
	if len(res.GateReport.Reasons) == 0 || !strings.Contains(res.GateReport.Reasons[0], "baseline lookup unavailable") {
		t.Fatalf("expected baseline lookup unavailable reason first, got %v", res.GateReport.Reasons)
	}
}

func TestPromoteBaselineUsesAtomicReplace(t *testing.T) {
	ctx := context.Background()
	baseStore := db.NewMemoryStore()
	defer baseStore.Close()

	// Seed an obsolete baseline key that must disappear when promoting a newer run.
	if err := baseStore.SaveBaseline(ctx, models.BaselineMetric{
		Key:         "persona:obsolete-persona",
		Branch:      "main",
		SourceRunID: "run-old",
	}); err != nil {
		t.Fatal(err)
	}

	healthyRun := models.RunRecord{
		ID:         "run-promote-ok",
		Branch:     "main",
		Status:     "passed",
		GatePassed: true,
		PersonaResults: []models.PersonaRunResult{
			{
				Persona: "visual-stability",
				Status:  "passed",
				Steps:   []models.StepResult{{Persona: "visual-stability", StepName: "load", Status: "passed", DurationMs: 40}},
			},
		},
		CreatedAt: time.Now().UTC(),
	}
	if err := baseStore.SaveRun(ctx, healthyRun); err != nil {
		t.Fatal(err)
	}

	wrapped := &failingBaselineStore{MemoryStore: baseStore}
	orch := New(config.Config{}, wrapped, nil, nil)

	promoted, err := orch.PromoteBaseline(ctx, "run-promote-ok", "main")
	if err != nil {
		t.Fatalf("PromoteBaseline: %v", err)
	}
	if len(promoted) != 1 || promoted[0].Key != "persona:visual-stability" {
		t.Fatalf("unexpected promoted baselines: %+v", promoted)
	}

	listed, err := baseStore.ListBaselines(ctx, "main")
	if err != nil {
		t.Fatalf("ListBaselines: %v", err)
	}
	if len(listed) != 1 || listed[0].Key != "persona:visual-stability" {
		t.Fatalf("expected obsolete key removed atomically, got %+v", listed)
	}

	// Error from ReplaceBaselines propagates cleanly.
	wrapped.replaceErr = errors.New("tx aborted")
	if _, err := orch.PromoteBaseline(ctx, "run-promote-ok", "main"); err == nil || !strings.Contains(err.Error(), "tx aborted") {
		t.Fatalf("expected ReplaceBaselines error propagated, got %v", err)
	}
}
