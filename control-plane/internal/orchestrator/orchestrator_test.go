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
	"github.com/ghostuser/control-plane/internal/triage"
)

type failingBaselineStore struct {
	*db.MemoryStore
	listBaselinesErr error
	replaceErr       error
	upsertErr        error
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

func (f *failingBaselineStore) UpsertBaselines(ctx context.Context, branch string, baselines []models.BaselineMetric) error {
	if f.upsertErr != nil {
		return f.upsertErr
	}
	return f.MemoryStore.UpsertBaselines(ctx, branch, baselines)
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

func buildMockPersonaResults(req map[string]any) []models.PersonaRunResult {
	names := triage.DefaultExpectedPersonas
	if rawList, ok := req["personas"].([]any); ok && len(rawList) > 0 {
		custom := make([]string, 0, len(rawList))
		for _, v := range rawList {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				custom = append(custom, strings.TrimSpace(s))
			}
		}
		if len(custom) > 0 {
			names = custom
		}
	}
	results := make([]models.PersonaRunResult, 0, len(names))
	for _, name := range names {
		results = append(results, models.PersonaRunResult{
			Persona:    name,
			Status:     "passed",
			DurationMs: 25,
			Steps:      []models.StepResult{{Persona: name, StepName: "load", Status: "passed", DurationMs: 25}},
		})
	}
	return results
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
			Results:    buildMockPersonaResults(req),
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
			Results:    buildMockPersonaResults(req),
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

	// Seed an obsolete baseline key that must disappear when promoting a newer full run.
	if err := baseStore.SaveBaseline(ctx, models.BaselineMetric{
		Key:         "persona:obsolete-persona",
		Branch:      "main",
		SourceRunID: "run-old",
	}); err != nil {
		t.Fatal(err)
	}

	healthyRun := models.RunRecord{
		ID:             "run-promote-ok",
		Branch:         "main",
		Mode:           models.ModeFull,
		Status:         "passed",
		GatePassed:     true,
		PersonaResults: buildMockPersonaResults(nil),
		APIResult: &models.APISuiteResponse{
			RunID:  "run-promote-ok",
			Status: "passed",
			Steps:  []models.StepResult{{Persona: "api-fuzzer", StepName: "contract", Status: "passed", DurationMs: 25}},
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
	if len(promoted) != 6 {
		t.Fatalf("expected 6 promoted baselines (5 personas + api-fuzzer), got %+v", promoted)
	}

	listed, err := baseStore.ListBaselines(ctx, "main")
	if err != nil {
		t.Fatalf("ListBaselines: %v", err)
	}
	if len(listed) != 6 {
		t.Fatalf("expected obsolete key replaced atomically with 6 full baseline keys, got %+v", listed)
	}
	for _, b := range listed {
		if b.Key == "persona:obsolete-persona" {
			t.Fatalf("expected obsolete key removed atomically, still found in %+v", listed)
		}
	}

	// Error from ReplaceBaselines propagates cleanly.
	wrapped.replaceErr = errors.New("tx aborted")
	if _, err := orch.PromoteBaseline(ctx, "run-promote-ok", "main"); err == nil || !strings.Contains(err.Error(), "tx aborted") {
		t.Fatalf("expected ReplaceBaselines error propagated, got %v", err)
	}
}

func TestPromoteBaselineRejectsPartialRunAndUpsertPreservesSiblings(t *testing.T) {
	ctx := context.Background()
	baseStore := db.NewMemoryStore()
	defer baseStore.Close()
	wrapped := &failingBaselineStore{MemoryStore: baseStore}
	orch := New(config.Config{}, wrapped, nil, nil)

	fullRun := models.RunRecord{
		ID:             "run-full-1",
		Branch:         "main",
		Mode:           models.ModeFull,
		Status:         "passed",
		GatePassed:     true,
		PersonaResults: buildMockPersonaResults(nil),
		APIResult: &models.APISuiteResponse{
			RunID:  "run-full-1",
			Status: "passed",
			Steps:  []models.StepResult{{Persona: "api-fuzzer", StepName: "contract", Status: "passed", DurationMs: 25}},
		},
		CreatedAt: time.Now().UTC(),
	}
	if err := baseStore.SaveRun(ctx, fullRun); err != nil {
		t.Fatal(err)
	}
	if _, err := orch.PromoteBaseline(ctx, "run-full-1", "main"); err != nil {
		t.Fatalf("PromoteBaseline full run failed: %v", err)
	}

	// Partial 1-persona passing run must be rejected by PromoteBaseline without deleting existing baselines
	partialRun := models.RunRecord{
		ID:         "run-partial-1",
		Branch:     "main",
		Mode:       models.ModeFull,
		Status:     "passed",
		GatePassed: true,
		PersonaResults: []models.PersonaRunResult{
			{
				Persona: "visual-stability",
				Status:  "passed",
				Steps:   []models.StepResult{{Persona: "visual-stability", StepName: "load", Status: "passed", DurationMs: 99}},
			},
		},
		CreatedAt: time.Now().UTC(),
	}
	if err := baseStore.SaveRun(ctx, partialRun); err != nil {
		t.Fatal(err)
	}
	if _, err := orch.PromoteBaseline(ctx, "run-partial-1", "main"); !errors.Is(err, ErrRunNotEligibleForBaseline) {
		t.Fatalf("expected PromoteBaseline to reject partial run with ErrRunNotEligibleForBaseline, got %v", err)
	}

	// Canary mode run is also rejected for full PromoteBaseline
	canaryRun := fullRun
	canaryRun.ID = "run-canary-1"
	canaryRun.Mode = models.ModeCanary
	if err := baseStore.SaveRun(ctx, canaryRun); err != nil {
		t.Fatal(err)
	}
	if _, err := orch.PromoteBaseline(ctx, "run-canary-1", "main"); !errors.Is(err, ErrRunNotEligibleForBaseline) {
		t.Fatalf("expected PromoteBaseline to reject canary run, got %v", err)
	}

	// Verify all 6 keys from run-full-1 are still intact
	afterReject, err := baseStore.ListBaselines(ctx, "main")
	if err != nil || len(afterReject) != 6 {
		t.Fatalf("expected 6 existing baselines preserved after rejected partial promotion, got %d err=%v", len(afterReject), err)
	}

	// UpsertBaselineFromRun deliberately updates only the partial run's key while preserving the other 5 keys
	updated, err := orch.UpsertBaselineFromRun(ctx, "run-partial-1", "main")
	if err != nil {
		t.Fatalf("UpsertBaselineFromRun partial failed: %v", err)
	}
	if len(updated) != 1 || updated[0].Key != "persona:visual-stability" {
		t.Fatalf("expected 1 updated baseline key, got %+v", updated)
	}

	afterUpsert, err := baseStore.ListBaselines(ctx, "main")
	if err != nil || len(afterUpsert) != 6 {
		t.Fatalf("expected 6 baselines preserved after UpsertBaselineFromRun, got %d err=%v", len(afterUpsert), err)
	}
	for _, b := range afterUpsert {
		if b.Key == "persona:visual-stability" {
			if b.SourceRunID != "run-partial-1" || b.P95LatencyMs != 99 {
				t.Fatalf("expected persona:visual-stability updated from run-partial-1, got %+v", b)
			}
		} else if b.SourceRunID != "run-full-1" {
			t.Fatalf("expected sibling key %s preserved from run-full-1, got %+v", b.Key, b)
		}
	}

	// UpsertBaselines DB error propagates cleanly
	wrapped.upsertErr = errors.New("upsert aborted")
	if _, err := orch.UpsertBaselineFromRun(ctx, "run-partial-1", "main"); err == nil || !strings.Contains(err.Error(), "upsert aborted") {
		t.Fatalf("expected UpsertBaselines error propagated, got %v", err)
	}
}

func TestTriggerRunRejectsIncompleteAndMismatchedWorkerReports(t *testing.T) {
	ctx := context.Background()
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer targetSrv.Close()

	var personasBody string
	var apiBody string

	personasSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		runID, _ := req["run_id"].(string)
		w.Header().Set("Content-Type", "application/json")
		if personasBody != "" {
			raw := strings.ReplaceAll(personasBody, "__RUN_ID__", runID)
			_, _ = w.Write([]byte(raw))
			return
		}
		_ = json.NewEncoder(w).Encode(models.PersonasRunnerResponse{
			RunID:      runID,
			TargetURL:  targetSrv.URL,
			Status:     "passed",
			DurationMs: 25,
			Results:    buildMockPersonaResults(req),
		})
	}))
	defer personasSrv.Close()

	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		runID, _ := req["run_id"].(string)
		w.Header().Set("Content-Type", "application/json")
		if apiBody != "" {
			raw := strings.ReplaceAll(apiBody, "__RUN_ID__", runID)
			_, _ = w.Write([]byte(raw))
			return
		}
		_ = json.NewEncoder(w).Encode(models.APISuiteResponse{
			RunID:      runID,
			TargetURL:  targetSrv.URL,
			Status:     "passed",
			DurationMs: 15,
			Steps:      []models.StepResult{{Persona: "api-fuzzer", StepName: "contract", Status: "passed", DurationMs: 15}},
		})
	}))
	defer apiSrv.Close()

	store := db.NewMemoryStore()
	defer store.Close()
	orch := New(config.Config{
		TargetURL:              targetSrv.URL,
		PersonasURL:            personasSrv.URL,
		APISuiteURL:            apiSrv.URL,
		ArtifactsDir:           t.TempDir(),
		ArtifactsRetentionRuns: 10,
	}, store, nil, nil)

	// 1. Browser runner returns `{}` while API runner passes -> must fail closed and reject baseline promotion
	personasBody = `{}`
	apiBody = ""
	resEmpty, err := orch.TriggerRun(ctx, TriggerOptions{Branch: "main", Mode: models.ModeFull})
	if err != nil {
		t.Fatalf("TriggerRun failed: %v", err)
	}
	if resEmpty.Status != "failed" || resEmpty.GatePassed || len(resEmpty.Defects) == 0 {
		t.Fatalf("expected `{}` personas response to fail closed, got status=%q gate=%v defects=%d", resEmpty.Status, resEmpty.GatePassed, len(resEmpty.Defects))
	}
	if resEmpty.Defects[0].Persona != "personas-runner" || resEmpty.Defects[0].Severity != "critical" {
		t.Fatalf("expected critical personas-runner defect, got %+v", resEmpty.Defects[0])
	}
	if _, promErr := orch.PromoteBaseline(ctx, resEmpty.ID, "main"); !errors.Is(promErr, ErrRunNotEligibleForBaseline) {
		t.Fatalf("expected ErrRunNotEligibleForBaseline on H1 empty browser report, got %v", promErr)
	}

	// 2. Browser runner returns only 4 of 5 expected personas -> fails closed
	partialResp := models.PersonasRunnerResponse{
		RunID:     "__RUN_ID__",
		TargetURL: targetSrv.URL,
		Status:    "passed",
		Results: []models.PersonaRunResult{
			{Persona: "subway-tunnel", Status: "passed", Steps: []models.StepResult{{StepName: "s", Status: "passed", DurationMs: 10}}},
			{Persona: "keyboard-a11y", Status: "passed", Steps: []models.StepResult{{StepName: "s", Status: "passed", DurationMs: 10}}},
			{Persona: "boundary-safety", Status: "passed", Steps: []models.StepResult{{StepName: "s", Status: "passed", DurationMs: 10}}},
			{Persona: "race-auth", Status: "passed", Steps: []models.StepResult{{StepName: "s", Status: "passed", DurationMs: 10}}},
		},
	}
	rawPartial, _ := json.Marshal(partialResp)
	personasBody = string(rawPartial)
	resPartial, err := orch.TriggerRun(ctx, TriggerOptions{Branch: "main", Mode: models.ModeFull})
	if err != nil || resPartial.Status != "failed" || resPartial.GatePassed {
		t.Fatalf("expected missing 5th persona to fail closed, got status=%q gate=%v err=%v", resPartial.Status, resPartial.GatePassed, err)
	}

	// 3. Mismatched run_id -> fails closed
	mismatchRun := partialResp
	mismatchRun.RunID = "wrong-run-id"
	mismatchRun.Results = append(mismatchRun.Results, models.PersonaRunResult{
		Persona: "visual-stability", Status: "passed", Steps: []models.StepResult{{StepName: "s", Status: "passed", DurationMs: 10}},
	})
	rawMismatchRun, _ := json.Marshal(mismatchRun)
	personasBody = string(rawMismatchRun)
	resBadRunID, err := orch.TriggerRun(ctx, TriggerOptions{Branch: "main", Mode: models.ModeFull})
	if err != nil || resBadRunID.Status != "failed" || resBadRunID.GatePassed {
		t.Fatalf("expected mismatched run_id to fail closed, got status=%q gate=%v err=%v", resBadRunID.Status, resBadRunID.GatePassed, err)
	}

	// 4. Mismatched target_url -> fails closed
	mismatchTarget := mismatchRun
	mismatchTarget.RunID = "__RUN_ID__"
	mismatchTarget.TargetURL = "http://wrong-target.example"
	rawMismatchTarget, _ := json.Marshal(mismatchTarget)
	personasBody = string(rawMismatchTarget)
	resBadTarget, err := orch.TriggerRun(ctx, TriggerOptions{Branch: "main", Mode: models.ModeFull})
	if err != nil || resBadTarget.Status != "failed" || resBadTarget.GatePassed {
		t.Fatalf("expected mismatched target_url to fail closed, got status=%q gate=%v err=%v", resBadTarget.Status, resBadTarget.GatePassed, err)
	}

	// 5. API worker returns `{}` while personas pass -> fails closed
	personasBody = ""
	apiBody = `{}`
	resEmptyAPI, err := orch.TriggerRun(ctx, TriggerOptions{Branch: "main", Mode: models.ModeFull})
	if err != nil || resEmptyAPI.Status != "failed" || resEmptyAPI.GatePassed {
		t.Fatalf("expected empty api-fuzzer `{}` response to fail closed, got status=%q gate=%v err=%v", resEmptyAPI.Status, resEmptyAPI.GatePassed, err)
	}
	if len(resEmptyAPI.Defects) == 0 || resEmptyAPI.Defects[0].Persona != "api-fuzzer" || resEmptyAPI.Defects[0].Severity != "critical" {
		t.Fatalf("expected critical api-fuzzer defect on empty API response, got %+v", resEmptyAPI.Defects)
	}

	// 6. Explicit subset opts.Personas passes when requested persona returns, and fails when wrong persona returns
	apiBody = ""
	personasBody = ""
	resSubsetOK, err := orch.TriggerRun(ctx, TriggerOptions{Branch: "main", Mode: models.ModeFull, Personas: []string{"subway-tunnel"}})
	if err != nil || resSubsetOK.Status != "passed" || !resSubsetOK.GatePassed {
		t.Fatalf("expected matching subset personas run to pass, got status=%q gate=%v err=%v reasons=%v", resSubsetOK.Status, resSubsetOK.GatePassed, err, resSubsetOK.GateReport.Reasons)
	}

	wrongPersonaResp := models.PersonasRunnerResponse{
		RunID:     "__RUN_ID__",
		TargetURL: targetSrv.URL,
		Status:    "passed",
		Results: []models.PersonaRunResult{
			{Persona: "race-auth", Status: "passed", Steps: []models.StepResult{{StepName: "s", Status: "passed", DurationMs: 10}}},
		},
	}
	rawWrongPersona, _ := json.Marshal(wrongPersonaResp)
	personasBody = string(rawWrongPersona)
	resSubsetWrong, err := orch.TriggerRun(ctx, TriggerOptions{Branch: "main", Mode: models.ModeFull, Personas: []string{"subway-tunnel"}})
	if err != nil || resSubsetWrong.Status != "failed" || resSubsetWrong.GatePassed {
		t.Fatalf("expected mismatched requested persona to fail closed, got status=%q gate=%v err=%v", resSubsetWrong.Status, resSubsetWrong.GatePassed, err)
	}
}

func TestTriggerRunFailsOnFailedAggregatePersonasStatus(t *testing.T) {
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
			Status:     "failed",
			DurationMs: 25,
			Results:    buildMockPersonaResults(req),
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

	store := db.NewMemoryStore()
	defer store.Close()
	orch := New(config.Config{
		TargetURL:              targetSrv.URL,
		PersonasURL:            personasSrv.URL,
		APISuiteURL:            apiSrv.URL,
		ArtifactsDir:           t.TempDir(),
		ArtifactsRetentionRuns: 10,
	}, store, nil, nil)

	res, err := orch.TriggerRun(ctx, TriggerOptions{Branch: "main", Mode: models.ModeFull})
	if err != nil {
		t.Fatalf("TriggerRun failed: %v", err)
	}
	if res.Status != "failed" || res.GatePassed {
		t.Fatalf("expected failed aggregate personas status to fail run and gate, got status=%q gate=%v", res.Status, res.GatePassed)
	}
}

func TestResetChaosFlagsRespectsAllowTargetResetData(t *testing.T) {
	ctx := context.Background()
	var resetDataCalls atomic.Int32
	var chaosResetCalls atomic.Int32

	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/chaos/reset":
			chaosResetCalls.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"idempotency_broken":false}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/reset-data":
			resetDataCalls.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"reset":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer targetSrv.Close()

	store := db.NewMemoryStore()
	defer store.Close()

	orchSafe := New(config.Config{TargetURL: targetSrv.URL, AllowTargetResetData: false}, store, nil, nil)
	if _, err := orchSafe.ResetChaosFlags(ctx); err != nil {
		t.Fatalf("ResetChaosFlags safe failed: %v", err)
	}
	if chaosResetCalls.Load() != 1 || resetDataCalls.Load() != 0 {
		t.Fatalf("expected chaosReset=1 resetData=0 when AllowTargetResetData=false, got chaos=%d data=%d", chaosResetCalls.Load(), resetDataCalls.Load())
	}

	orchDemo := New(config.Config{TargetURL: targetSrv.URL, AllowTargetResetData: true}, store, nil, nil)
	if _, err := orchDemo.ResetChaosFlags(ctx); err != nil {
		t.Fatalf("ResetChaosFlags demo failed: %v", err)
	}
	if chaosResetCalls.Load() != 2 || resetDataCalls.Load() != 1 {
		t.Fatalf("expected chaosReset=2 resetData=1 when AllowTargetResetData=true, got chaos=%d data=%d", chaosResetCalls.Load(), resetDataCalls.Load())
	}
}

func TestTriggerRunNormalizesPRGateModeForPersonasRunner(t *testing.T) {
	ctx := context.Background()
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer targetSrv.Close()

	var sawMode string
	personasSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		mode, _ := req["mode"].(string)
		sawMode = mode
		if mode != "full" && mode != "canary" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"bad_request","message":"mode must be full or canary"}`))
			return
		}
		runID, _ := req["run_id"].(string)
		_ = json.NewEncoder(w).Encode(models.PersonasRunnerResponse{
			RunID:      runID,
			TargetURL:  targetSrv.URL,
			Status:     "passed",
			DurationMs: 25,
			Results:    buildMockPersonaResults(req),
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

	store := db.NewMemoryStore()
	defer store.Close()
	orch := New(config.Config{
		TargetURL:              targetSrv.URL,
		PersonasURL:            personasSrv.URL,
		APISuiteURL:            apiSrv.URL,
		ArtifactsDir:           t.TempDir(),
		ArtifactsRetentionRuns: 10,
	}, store, nil, nil)

	res, err := orch.TriggerRun(ctx, TriggerOptions{Branch: "pr-123", Mode: models.ModePRGate})
	if err != nil {
		t.Fatalf("TriggerRun(ModePRGate) failed: %v", err)
	}
	if sawMode != "full" {
		t.Fatalf("expected personas-runner mode \"full\", got %q", sawMode)
	}
	if res.Mode != models.ModePRGate || res.Status != "passed" || !res.GatePassed {
		t.Fatalf("expected passed ModePRGate run, got mode=%q status=%q gate=%v reasons=%v", res.Mode, res.Status, res.GatePassed, res.GateReport.Reasons)
	}
}

func TestTriggerRunQueueLimitAndCanceledWaiter(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	personasSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-started:
		default:
			close(started)
		}
		<-release
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		runID, _ := req["run_id"].(string)
		targetURL, _ := req["target_url"].(string)
		_ = json.NewEncoder(w).Encode(models.PersonasRunnerResponse{
			RunID:      runID,
			TargetURL:  targetURL,
			Status:     "passed",
			DurationMs: 10,
			Results:    buildMockPersonaResults(req),
		})
	}))
	defer personasSrv.Close()

	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		runID, _ := req["run_id"].(string)
		targetURL, _ := req["target_url"].(string)
		_ = json.NewEncoder(w).Encode(models.APISuiteResponse{
			RunID:      runID,
			TargetURL:  targetURL,
			Status:     "passed",
			DurationMs: 10,
			Steps:      []models.StepResult{{Persona: "api-fuzzer", StepName: "contract", Status: "passed", DurationMs: 10}},
		})
	}))
	defer apiSrv.Close()

	store := db.NewMemoryStore()
	defer store.Close()
	orch := New(config.Config{
		TargetURL:              "http://127.0.0.1:3000",
		PersonasURL:            personasSrv.URL,
		APISuiteURL:            apiSrv.URL,
		ArtifactsDir:           t.TempDir(),
		ArtifactsRetentionRuns: 10,
	}, store, nil, nil)

	firstDone := make(chan error, 1)
	go func() {
		_, err := orch.TriggerRun(context.Background(), TriggerOptions{Mode: models.ModeFull})
		firstDone <- err
	}()
	<-started

	// Fill all 4 waiter slots and cancel them while the first run is blocked.
	waitCtx, waitCancel := context.WithCancel(context.Background())
	waitErrs := make(chan error, maxPendingRuns)
	for i := 0; i < maxPendingRuns; i++ {
		go func() {
			_, err := orch.TriggerRun(waitCtx, TriggerOptions{Mode: models.ModeFull})
			waitErrs <- err
		}()
	}
	deadline := time.Now().Add(2 * time.Second)
	for orch.pendingRuns.Load() < maxPendingRuns && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := orch.pendingRuns.Load(); got != maxPendingRuns {
		close(release)
		t.Fatalf("expected %d pending waiters, got %d", maxPendingRuns, got)
	}

	// 5th concurrent waiter gets ErrRunQueueFull immediately.
	if _, err := orch.TriggerRun(context.Background(), TriggerOptions{Mode: models.ModeFull}); !errors.Is(err, ErrRunQueueFull) {
		close(release)
		t.Fatalf("expected ErrRunQueueFull on overflow waiter, got %v", err)
	}

	waitCancel()
	for i := 0; i < maxPendingRuns; i++ {
		if err := <-waitErrs; !errors.Is(err, context.Canceled) {
			close(release)
			t.Fatalf("expected canceled waiter error, got %v", err)
		}
	}

	close(release)
	if err := <-firstDone; err != nil {
		t.Fatalf("first run failed: %v", err)
	}

	cnt, err := store.CountRuns(context.Background())
	if err != nil || cnt != 1 {
		t.Fatalf("expected exactly 1 persisted run (zero canceled/overflow runs), got %d err=%v", cnt, err)
	}
	defCnt, err := store.CountDefects(context.Background())
	if err != nil || defCnt != 0 {
		t.Fatalf("expected 0 defects saved, got %d err=%v", defCnt, err)
	}
}

