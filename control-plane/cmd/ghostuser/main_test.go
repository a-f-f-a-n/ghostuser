package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/ghostuser/control-plane/internal/models"
	"github.com/ghostuser/control-plane/internal/remediation"
	"github.com/ghostuser/control-plane/internal/triage"
)

func TestRunReplayRestoresChaosAndForwardsManifest(t *testing.T) {
	tmpArt := t.TempDir()
	runDir := filepath.Join(tmpArt, "run-123")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}

	var chaosResetCalled atomic.Bool
	var resetDataCalled atomic.Bool
	var chaosRestored atomic.Bool
	var replayForwarded atomic.Bool

	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/chaos/reset":
			chaosResetCalled.Store(true)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"idempotency_broken":false}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/reset-data":
			resetDataCalled.Store(true)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"reset"}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/chaos/flags":
			var body map[string]bool
			if err := json.NewDecoder(r.Body).Decode(&body); err == nil && body["idempotency_broken"] && chaosResetCalled.Load() {
				chaosRestored.Store(true)
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"idempotency_broken":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer targetSrv.Close()

	personasSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/run" {
			var body map[string]any
			runID := "replay-run-123"
			if err := json.NewDecoder(r.Body).Decode(&body); err == nil {
				if rid, ok := body["run_id"].(string); ok && rid != "" {
					runID = rid
				}
				if body["seed"] == float64(20261208) &&
					body["replay_manifest"] != nil &&
					body["mode"] == "canary" &&
					body["traceparent"] == "00-35b3e744e6487963e0809966f8d6a3d6-1111222233334444-01" {
					replayForwarded.Store(true)
				}
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"run_id":"` + runID + `","target_url":"` + targetSrv.URL + `","status":"failed","duration_ms":120,"trace_id":"abc","results":[{"persona":"subway-tunnel","status":"failed","duration_ms":120,"trace_id":"abc","traceparent":"00-abc-def-01","steps":[{"persona":"subway-tunnel","step_name":"double_submit","status":"failed","duration_ms":120}],"defects":[],"vitals":{"lcp_ms":100,"cls":0,"inp_ms":0},"console_errors":0,"broken_assets":0}]}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer personasSrv.Close()

	manifest := map[string]any{
		"schema_version": "1.0",
		"run_id":         "run-123",
		"persona":        "subway-tunnel",
		"target_url":     targetSrv.URL,
		"random_seed":    20261208,
		"trace_id":       "35b3e744e6487963e0809966f8d6a3d6",
		"traceparent":    "00-35b3e744e6487963e0809966f8d6a3d6-1111222233334444-01",
		"environment": map[string]any{
			"mode": "canary",
		},
		"initial_test_state": map[string]any{
			"initial_balance_cents": 250000,
			"chaos_flags": map[string]bool{
				"idempotency_broken": true,
			},
		},
	}
	raw, _ := json.Marshal(manifest)
	if err := os.WriteFile(filepath.Join(runDir, "subway-tunnel_replay.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}

	if err := runReplay([]string{
		"--run-id", "run-123",
		"--persona", "subway-tunnel",
		"--artifacts-dir", tmpArt,
		"--personas-url", personasSrv.URL,
	}); err != nil {
		t.Fatalf("runReplay failed: %v", err)
	}

	if !chaosResetCalled.Load() {
		t.Fatal("expected /api/chaos/reset to be called before restoring flags")
	}
	if !resetDataCalled.Load() {
		t.Fatal("expected /api/reset-data to be called")
	}
	if !chaosRestored.Load() {
		t.Fatal("expected captured chaos_flags to be restored via PUT /api/chaos/flags after reset")
	}
	if !replayForwarded.Load() {
		t.Fatal("expected seed, mode, traceparent, and replay_manifest to be forwarded to personas-runner /run")
	}
}

func TestRunGateFailsClosedOnMissingOrCorruptBaseline(t *testing.T) {
	tmpDir := t.TempDir()
	apiRep := filepath.Join(tmpDir, "api.json")
	if err := os.WriteFile(apiRep, []byte(`{"run_id":"r1","target_url":"http://x","status":"passed","steps":[{"persona":"api-fuzzer","step_name":"contract","status":"passed","duration_ms":10}],"defects":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	mdOut := filepath.Join(tmpDir, "out.md")
	planOut := filepath.Join(tmpDir, "plan.md")

	if err := runGate([]string{
		"--api-report", apiRep,
		"--baseline", filepath.Join(tmpDir, "missing.json"),
		"--markdown-out", mdOut,
		"--testplan-out", planOut,
	}); err == nil {
		t.Fatal("expected runGate to fail when --baseline file is missing")
	}

	corruptBase := filepath.Join(tmpDir, "corrupt.json")
	if err := os.WriteFile(corruptBase, []byte("{not-json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runGate([]string{
		"--api-report", apiRep,
		"--baseline", corruptBase,
		"--markdown-out", mdOut,
		"--testplan-out", planOut,
	}); err == nil {
		t.Fatal("expected runGate to fail when --baseline file is malformed JSON")
	}

	if err := runGate([]string{}); err == nil {
		t.Fatal("expected runGate to fail when neither --personas-report nor --api-report is provided")
	}
}

func TestRunReplayVerifyMultiIterationFidelity(t *testing.T) {
	tmpArt := t.TempDir()
	runDir := filepath.Join(tmpArt, "run-v2")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}

	var resetCount atomic.Int32
	var chaosEnabled atomic.Bool

	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/health":
			_, _ = w.Write([]byte(`{"status":"ok","service":"northstar-ledger","version":"1.0.0"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/chaos/flags":
			w.Header().Set("Content-Type", "application/json")
			if chaosEnabled.Load() {
				_, _ = w.Write([]byte(`{"idempotency_broken":true}`))
			} else {
				_, _ = w.Write([]byte(`{"idempotency_broken":false}`))
			}
		case r.Method == http.MethodPost && r.URL.Path == "/api/chaos/reset":
			chaosEnabled.Store(false)
			_, _ = w.Write([]byte(`{"idempotency_broken":false}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/reset-data":
			resetCount.Add(1)
			_, _ = w.Write([]byte(`{"status":"reset"}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/chaos/flags":
			var body map[string]bool
			if err := json.NewDecoder(r.Body).Decode(&body); err == nil {
				chaosEnabled.Store(body["idempotency_broken"])
			}
			_, _ = w.Write([]byte(`{"idempotency_broken":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer targetSrv.Close()

	var iterCall atomic.Int32
	var failSecondIter atomic.Bool
	personasSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/run" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		runID, _ := req["run_id"].(string)
		if runID == "" {
			runID = "rep"
		}
		n := iterCall.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if failSecondIter.Load() && n%2 == 0 {
			_, _ = w.Write([]byte(`{"run_id":"` + runID + `","target_url":"` + targetSrv.URL + `","status":"passed","duration_ms":90,"trace_id":"t2","results":[{"persona":"subway-tunnel","status":"passed","duration_ms":90,"trace_id":"t2","traceparent":"00-t2-s2-01","steps":[{"persona":"subway-tunnel","step_name":"login","status":"passed","duration_ms":40},{"persona":"subway-tunnel","step_name":"double_submit","status":"passed","duration_ms":50}],"defects":[],"vitals":{"lcp_ms":100,"cls":0,"inp_ms":10},"console_errors":0,"broken_assets":0}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"run_id":"` + runID + `","target_url":"` + targetSrv.URL + `","status":"failed","duration_ms":110,"trace_id":"t1","results":[{"persona":"subway-tunnel","status":"failed","duration_ms":110,"trace_id":"t1","traceparent":"00-t1-s1-01","steps":[{"persona":"subway-tunnel","step_name":"login","status":"passed","duration_ms":40},{"persona":"subway-tunnel","step_name":"double_submit","status":"failed","duration_ms":70}],"defects":[{"persona":"subway-tunnel","category":"idempotency","severity":"critical","title":"Duplicate debit","endpoint":"/api/transfers","selector":"#transfer-submit","stack_trace":"double debit stack"}],"vitals":{"lcp_ms":100,"cls":0,"inp_ms":10},"console_errors":0,"broken_assets":0}]}`))
	}))
	defer personasSrv.Close()

	manifest := map[string]any{
		"schema_version": "2.0",
		"run_id":         "run-v2",
		"persona":        "subway-tunnel",
		"target_url":     targetSrv.URL,
		"random_seed":    20261208,
		"trace_id":       "35b3e744e6487963e0809966f8d6a3d6",
		"traceparent":    "00-35b3e744e6487963e0809966f8d6a3d6-1111222233334444-01",
		"application_version": map[string]any{
			"service":         "northstar-ledger",
			"version":         "1.0.0",
			"personas_engine": "1.0.0",
		},
		"initial_test_state": map[string]any{
			"initial_balance_cents": 250000,
			"chaos_flags": map[string]bool{
				"idempotency_broken": true,
			},
		},
		"expected_defects": []map[string]any{
			{
				"persona":     "subway-tunnel",
				"category":    "idempotency",
				"severity":    "critical",
				"title":       "Duplicate debit",
				"endpoint":    "/api/transfers",
				"selector":    "#transfer-submit",
				"stack_trace": "double debit stack",
			},
		},
		"browser_actions": []map[string]any{
			{"seq": 0, "step_name": "login", "status": "passed", "duration_ms": 40},
			{"seq": 1, "step_name": "double_submit", "status": "failed", "duration_ms": 70},
		},
		"environment": map[string]any{
			"mode": "canary",
		},
	}
	raw, _ := json.Marshal(manifest)
	if err := os.WriteFile(filepath.Join(runDir, "subway-tunnel_replay.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}

	// Case A: 3/3 matching iterations succeed
	if err := runReplay([]string{
		"--run-id", "run-v2",
		"--persona", "subway-tunnel",
		"--artifacts-dir", tmpArt,
		"--personas-url", personasSrv.URL,
		"--verify",
		"--iterations", "3",
		"--min-success-rate", "1.0",
	}); err != nil {
		t.Fatalf("expected 3/3 --verify pass, got error: %v", err)
	}
	if got := resetCount.Load(); got != 3 {
		t.Fatalf("expected /api/reset-data called 3 times across iterations, got %d", got)
	}

	// Case B: 1/2 matching fails with min-success-rate=0.8 and passes with 0.5
	failSecondIter.Store(true)
	iterCall.Store(0)
	if err := runReplay([]string{
		"--run-id", "run-v2",
		"--persona", "subway-tunnel",
		"--artifacts-dir", tmpArt,
		"--personas-url", personasSrv.URL,
		"--verify",
		"--iterations", "2",
		"--min-success-rate", "0.8",
	}); err == nil {
		t.Fatal("expected 1/2 match with min-success-rate=0.8 to fail")
	}

	iterCall.Store(0)
	if err := runReplay([]string{
		"--run-id", "run-v2",
		"--persona", "subway-tunnel",
		"--artifacts-dir", tmpArt,
		"--personas-url", personasSrv.URL,
		"--verify",
		"--iterations", "2",
		"--min-success-rate", "0.5",
	}); err != nil {
		t.Fatalf("expected 1/2 match with min-success-rate=0.5 to pass, got %v", err)
	}

	// Case C: invalid flag bounds fail fast
	if err := runReplay([]string{
		"--run-id", "run-v2",
		"--persona", "subway-tunnel",
		"--artifacts-dir", tmpArt,
		"--iterations", "0",
	}); err == nil {
		t.Fatal("expected --iterations 0 to fail")
	}
	if err := runReplay([]string{
		"--run-id", "run-v2",
		"--persona", "subway-tunnel",
		"--artifacts-dir", tmpArt,
		"--min-success-rate", "1.5",
	}); err == nil {
		t.Fatal("expected --min-success-rate 1.5 to fail")
	}
}

func TestRunRemediateCLI(t *testing.T) {
	var sawStatus bool
	var sawReset bool

	cpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/remediations/circuit-breaker":
			sawStatus = true
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"target":"demo-target","state":"closed","allowed":true}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/remediations/circuit-breaker/reset":
			sawReset = true
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"target":"demo-target","state":"closed","allowed":true}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/canary/status":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"consecutive_failures":4,"last_trace_id":"cli-trace-1"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/remediations/circuit-breaker/check":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"target":"demo-target","state":"open","allowed":false}`))
		case r.Method == http.MethodPost && (r.URL.Path == "/api/v1/webhook/test-receiver" || r.URL.Path == "/api/v1/remediations"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer cpSrv.Close()

	// Unknown flag returns errInvalidArgs (mapped to exit code 2).
	if err := runRemediate([]string{"--bogus-flag"}); err == nil || !errors.Is(err, errInvalidArgs) {
		t.Fatalf("expected errInvalidArgs for unknown flag, got %v", err)
	}

	// Unexpected positional arg returns errInvalidArgs.
	if err := runRemediate([]string{"extra-pos"}); err == nil || !errors.Is(err, errInvalidArgs) {
		t.Fatalf("expected errInvalidArgs for extra arg, got %v", err)
	}

	// --status queries Control Plane circuit-breaker endpoint cleanly.
	if err := runRemediate([]string{"--status", "--control-plane", cpSrv.URL}); err != nil {
		t.Fatalf("expected --status to succeed, got %v", err)
	}
	if !sawStatus {
		t.Fatal("expected --status to query GET /api/v1/remediations/circuit-breaker")
	}

	// --reset-breaker calls Control Plane reset endpoint cleanly.
	if err := runRemediate([]string{"--reset-breaker", "--control-plane", cpSrv.URL}); err != nil {
		t.Fatalf("expected --reset-breaker to succeed, got %v", err)
	}
	if !sawReset {
		t.Fatal("expected --reset-breaker to call POST /api/v1/remediations/circuit-breaker/reset")
	}

	// --dry-run succeeds without mutating containers.
	if err := runRemediate([]string{"--dry-run", "--control-plane", cpSrv.URL}); err != nil {
		t.Fatalf("expected --dry-run to succeed, got %v", err)
	}

	// Open circuit returns remediation.ErrCircuitOpen (mapped to exit code 3).
	if err := runRemediate([]string{"--control-plane", cpSrv.URL}); err == nil || !errors.Is(err, remediation.ErrCircuitOpen) {
		t.Fatalf("expected remediation.ErrCircuitOpen, got %v", err)
	}
}

func TestRunGateRejectsExportBaselineOnFailedRun(t *testing.T) {
	tmpDir := t.TempDir()
	apiRep := filepath.Join(tmpDir, "api-fail.json")
	if err := os.WriteFile(apiRep, []byte(`{"run_id":"r-fail","target_url":"http://x","status":"failed","steps":[{"persona":"api-fuzzer","step_name":"idor","status":"failed","duration_ms":10}],"defects":[{"persona":"api-fuzzer","category":"security","severity":"critical","code":"SECURITY_CROSS_TENANT_IDOR","title":"IDOR","endpoint":"/api/orders/:id","stack_trace":"idor"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	exportOut := filepath.Join(tmpDir, "exported-baseline.json")
	err := runGate([]string{
		"--api-report", apiRep,
		"--markdown-out", filepath.Join(tmpDir, "out.md"),
		"--testplan-out", filepath.Join(tmpDir, "plan.md"),
		"--export-baseline", exportOut,
	})
	if err == nil {
		t.Fatal("expected --export-baseline to reject a failed run")
	}
	if _, statErr := os.Stat(exportOut); !os.IsNotExist(statErr) {
		t.Fatalf("expected no baseline file written for failed run, statErr=%v", statErr)
	}

	// Partial passing run (API-only without all 5 personas) must also be rejected for --export-baseline
	apiOnlyPath := filepath.Join(tmpDir, "api-pass-partial.json")
	if err := os.WriteFile(apiOnlyPath, []byte(`{"run_id":"r-partial","target_url":"http://x","status":"passed","steps":[{"persona":"api-fuzzer","step_name":"contract","status":"passed","duration_ms":10}],"defects":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	exportPartial := filepath.Join(tmpDir, "exported-partial.json")
	if err := runGate([]string{
		"--api-report", apiOnlyPath,
		"--markdown-out", filepath.Join(tmpDir, "out-partial.md"),
		"--testplan-out", filepath.Join(tmpDir, "plan-partial.md"),
		"--export-baseline", exportPartial,
	}); err == nil {
		t.Fatal("expected --export-baseline to reject a partial (API-only) run")
	}
	if _, statErr := os.Stat(exportPartial); !os.IsNotExist(statErr) {
		t.Fatalf("expected no baseline file written for partial run, statErr=%v", statErr)
	}
}

func TestRunGateRejectsEmptyIncompleteAndMismatchedReports(t *testing.T) {
	tmpDir := t.TempDir()
	baseFile := filepath.Join(tmpDir, "baseline.json")
	validBaselineJSON := `[{"key":"persona:subway-tunnel","branch":"main","source_run_id":"base-1","p95_latency_ms":50},{"key":"suite:api-fuzzer","branch":"main","source_run_id":"base-1","p95_latency_ms":50}]`
	if err := os.WriteFile(baseFile, []byte(validBaselineJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	mdOut := filepath.Join(tmpDir, "out.md")
	planOut := filepath.Join(tmpDir, "plan.md")

	validAPI := `{"run_id":"run-1","target_url":"http://127.0.0.1:3000","status":"passed","steps":[{"persona":"api-fuzzer","step_name":"contract","status":"passed","duration_ms":10}],"defects":[]}`
	validPersonas := `{"run_id":"run-1","target_url":"http://127.0.0.1:3000","status":"passed","results":[{"persona":"subway-tunnel","status":"passed","steps":[{"persona":"subway-tunnel","step_name":"load","status":"passed","duration_ms":12}],"defects":[]}]}`

	validAPIPath := filepath.Join(tmpDir, "valid-api.json")
	validPersonasPath := filepath.Join(tmpDir, "valid-personas.json")
	if err := os.WriteFile(validAPIPath, []byte(validAPI), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(validPersonasPath, []byte(validPersonas), 0o644); err != nil {
		t.Fatal(err)
	}

	badAPICases := map[string]string{
		"empty-api-object":   `{}`,
		"api-empty-steps":    `{"run_id":"run-1","target_url":"http://127.0.0.1:3000","status":"passed","steps":[]}`,
		"api-invalid-status": `{"run_id":"run-1","target_url":"http://127.0.0.1:3000","status":"unknown","steps":[{"step_name":"contract","status":"passed"}]}`,
	}
	for name, content := range badAPICases {
		p := filepath.Join(tmpDir, name+".json")
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := runGate([]string{
			"--api-report", p,
			"--baseline", baseFile,
			"--markdown-out", mdOut,
			"--testplan-out", planOut,
		}); err == nil {
			t.Fatalf("expected runGate to reject %s", name)
		}
	}

	badPersonaCases := map[string]string{
		"empty-personas-object":   `{}`,
		"personas-empty-results":  `{"run_id":"run-1","target_url":"http://127.0.0.1:3000","status":"passed","results":[]}`,
		"personas-empty-steps":    `{"run_id":"run-1","target_url":"http://127.0.0.1:3000","status":"passed","results":[{"persona":"subway-tunnel","status":"passed","steps":[]}]}`,
		"personas-invalid-status": `{"run_id":"run-1","target_url":"http://127.0.0.1:3000","status":"cancelled","results":[{"persona":"subway-tunnel","status":"passed","steps":[{"step_name":"s","status":"passed"}]}]}`,
	}
	for name, content := range badPersonaCases {
		p := filepath.Join(tmpDir, name+".json")
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := runGate([]string{
			"--personas-report", p,
			"--api-report", validAPIPath,
			"--baseline", baseFile,
			"--markdown-out", mdOut,
			"--testplan-out", planOut,
		}); err == nil {
			t.Fatalf("expected runGate to reject %s", name)
		}
	}

	mismatchRunIDPath := filepath.Join(tmpDir, "mismatch-runid-api.json")
	if err := os.WriteFile(mismatchRunIDPath, []byte(`{"run_id":"run-other","target_url":"http://127.0.0.1:3000","status":"passed","steps":[{"step_name":"contract","status":"passed"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runGate([]string{
		"--personas-report", validPersonasPath,
		"--api-report", mismatchRunIDPath,
		"--baseline", baseFile,
		"--markdown-out", mdOut,
		"--testplan-out", planOut,
	}); err == nil {
		t.Fatal("expected runGate to reject mismatched run_id across reports")
	}

	mismatchTargetPath := filepath.Join(tmpDir, "mismatch-target-api.json")
	if err := os.WriteFile(mismatchTargetPath, []byte(`{"run_id":"run-1","target_url":"http://127.0.0.1:4000","status":"passed","steps":[{"step_name":"contract","status":"passed"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runGate([]string{
		"--personas-report", validPersonasPath,
		"--api-report", mismatchTargetPath,
		"--baseline", baseFile,
		"--markdown-out", mdOut,
		"--testplan-out", planOut,
	}); err == nil {
		t.Fatal("expected runGate to reject mismatched target_url across reports")
	}

	// Trailing slash normalization on identical target_url + matching run_id must pass
	trailingSlashAPI := filepath.Join(tmpDir, "trailing-slash-api.json")
	if err := os.WriteFile(trailingSlashAPI, []byte(`{"run_id":"run-1","target_url":"http://127.0.0.1:3000/","status":"passed","steps":[{"step_name":"contract","status":"passed","duration_ms":10}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runGate([]string{
		"--personas-report", validPersonasPath,
		"--api-report", trailingSlashAPI,
		"--baseline", baseFile,
		"--markdown-out", mdOut,
		"--testplan-out", planOut,
	}); err != nil {
		t.Fatalf("expected matching valid reports (with trailing slash) to pass, got %v", err)
	}
}

func TestRunGateRejectsFailedStepWithKnownBaselineDefect(t *testing.T) {
	tmpDir := t.TempDir()
	defect := models.DefectFinding{
		Code:       "FUNCTIONAL_MINOR_WARNING",
		Persona:    "api-fuzzer",
		Category:   "functional",
		Severity:   "low",
		Title:      "Minor quirk",
		Endpoint:   "/api/orders",
		StackTrace: "minor",
	}
	fp := triage.ComputeFingerprint(defect)

	baseBytes, err := json.Marshal([]models.BaselineMetric{
		{
			Key:               "suite:api-fuzzer",
			Branch:            "main",
			SourceRunID:       "base-1",
			P95LatencyMs:      100,
			KnownFingerprints: []string{fp},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	baseFile := filepath.Join(tmpDir, "baseline.json")
	if err := os.WriteFile(baseFile, baseBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	apiReport := models.APISuiteResponse{
		RunID:     "run-p2",
		TargetURL: "http://127.0.0.1:3000",
		Status:    "failed",
		Steps: []models.StepResult{
			{Persona: "api-fuzzer", StepName: "failing_step", Status: "failed", DurationMs: 15},
		},
		Defects: []models.DefectFinding{defect},
	}
	apiBytes, err := json.Marshal(apiReport)
	if err != nil {
		t.Fatal(err)
	}
	apiPath := filepath.Join(tmpDir, "api-fail-known.json")
	if err := os.WriteFile(apiPath, apiBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	if err := runGate([]string{
		"--api-report", apiPath,
		"--baseline", baseFile,
		"--markdown-out", filepath.Join(tmpDir, "out.md"),
		"--testplan-out", filepath.Join(tmpDir, "plan.md"),
	}); err == nil {
		t.Fatal("expected runGate to reject failed API step even when attached low-severity defect is in baseline")
	}
}

func TestRunGateRejectsFailedAggregatePersonasReport(t *testing.T) {
	tmpDir := t.TempDir()
	mdOut := filepath.Join(tmpDir, "out.md")
	planOut := filepath.Join(tmpDir, "plan.md")

	// H2 exact repro: aggregate status is "failed" while child persona and step report "passed"
	failedAggPath := filepath.Join(tmpDir, "personas-failed-agg.json")
	failedAgg := `{"run_id":"run-h2","target_url":"http://127.0.0.1:3000","status":"failed","results":[{"persona":"subway-tunnel","status":"passed","steps":[{"persona":"subway-tunnel","step_name":"load","status":"passed","duration_ms":12}],"defects":[]}]}`
	if err := os.WriteFile(failedAggPath, []byte(failedAgg), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runGate([]string{
		"--personas-report", failedAggPath,
		"--markdown-out", mdOut,
		"--testplan-out", planOut,
	}); err == nil {
		t.Fatal("expected runGate to fail closed when aggregate personas status is \"failed\"")
	}

	// Passing aggregate wrapping a failed child persona must also fail validation
	inconsistentPath := filepath.Join(tmpDir, "personas-inconsistent.json")
	inconsistent := `{"run_id":"run-h2b","target_url":"http://127.0.0.1:3000","status":"passed","results":[{"persona":"subway-tunnel","status":"failed","steps":[{"persona":"subway-tunnel","step_name":"load","status":"failed","duration_ms":12}],"defects":[]}]}`
	if err := os.WriteFile(inconsistentPath, []byte(inconsistent), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runGate([]string{
		"--personas-report", inconsistentPath,
		"--markdown-out", mdOut,
		"--testplan-out", planOut,
	}); err == nil {
		t.Fatal("expected runGate to reject passed aggregate wrapping a failed child persona")
	}
}

func TestRunGateRejectsNullEmptyIncompleteAndDuplicateBaselines(t *testing.T) {
	tmpDir := t.TempDir()
	mdOut := filepath.Join(tmpDir, "out.md")
	planOut := filepath.Join(tmpDir, "plan.md")

	// H3 exact repro: 90,000ms persona step with JSON null baseline
	personasPath := filepath.Join(tmpDir, "personas-slow.json")
	personasSlow := `{"run_id":"run-h3","target_url":"http://127.0.0.1:3000","status":"passed","results":[{"persona":"subway-tunnel","status":"passed","steps":[{"persona":"subway-tunnel","step_name":"load","status":"passed","duration_ms":90000}],"defects":[]}]}`
	if err := os.WriteFile(personasPath, []byte(personasSlow), 0o644); err != nil {
		t.Fatal(err)
	}
	apiPath := filepath.Join(tmpDir, "api-ok.json")
	apiOK := `{"run_id":"run-h3","target_url":"http://127.0.0.1:3000","status":"passed","steps":[{"persona":"api-fuzzer","step_name":"contract","status":"passed","duration_ms":20}],"defects":[]}`
	if err := os.WriteFile(apiPath, []byte(apiOK), 0o644); err != nil {
		t.Fatal(err)
	}

	writeBase := func(name, content string) string {
		p := filepath.Join(tmpDir, name)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}

	nullBase := writeBase("null-baseline.json", "null")
	emptyBase := writeBase("empty-baseline.json", "[]")
	dupBase := writeBase("dup-baseline.json", `[{"key":"persona:subway-tunnel","branch":"main","p95_latency_ms":50},{"key":"persona:subway-tunnel","branch":"main","p95_latency_ms":60},{"key":"suite:api-fuzzer","branch":"main","p95_latency_ms":30}]`)
	wrongBranchBase := writeBase("wrong-branch.json", `[{"key":"persona:subway-tunnel","branch":"staging","p95_latency_ms":50},{"key":"suite:api-fuzzer","branch":"staging","p95_latency_ms":30}]`)
	missingAPIBase := writeBase("missing-api.json", `[{"key":"persona:subway-tunnel","branch":"main","p95_latency_ms":95000}]`)
	missingPersonaBase := writeBase("missing-persona.json", `[{"key":"suite:api-fuzzer","branch":"main","p95_latency_ms":50}]`)

	for name, bPath := range map[string]string{
		"null":            nullBase,
		"empty":           emptyBase,
		"duplicate":       dupBase,
		"wrong_branch":    wrongBranchBase,
		"missing_api":     missingAPIBase,
		"missing_persona": missingPersonaBase,
	} {
		if err := runGate([]string{
			"--personas-report", personasPath,
			"--api-report", apiPath,
			"--baseline", bPath,
			"--markdown-out", mdOut,
			"--testplan-out", planOut,
		}); err == nil {
			t.Fatalf("expected runGate to reject %s baseline", name)
		}
	}

	// Bootstrap mode allows [] array explicitly, but still rejects null
	if err := runGate([]string{
		"--personas-report", personasPath,
		"--api-report", apiPath,
		"--baseline", emptyBase,
		"--allow-empty-baseline",
		"--markdown-out", mdOut,
		"--testplan-out", planOut,
	}); err != nil {
		t.Fatalf("expected --allow-empty-baseline with [] to succeed, got %v", err)
	}
	if err := runGate([]string{
		"--personas-report", personasPath,
		"--api-report", apiPath,
		"--baseline", nullBase,
		"--allow-empty-baseline",
		"--markdown-out", mdOut,
		"--testplan-out", planOut,
	}); err == nil {
		t.Fatal("expected JSON null baseline to still be rejected even with --allow-empty-baseline")
	}
}

func TestRunGatePhase2CoverageArgsAndKnownLowDefect(t *testing.T) {
	tmpDir := t.TempDir()
	mdOut := filepath.Join(tmpDir, "out.md")
	planOut := filepath.Join(tmpDir, "plan.md")

	// 1. Extra positional argument rejected
	if err := runGate([]string{"unexpected-arg", "--api-report", "missing.json"}); err == nil {
		t.Fatal("expected runGate to reject unexpected positional arguments")
	}

	// 2. Partial run (1 persona, no api) rejected against multi-subject baseline (#9)
	onePersonaPath := filepath.Join(tmpDir, "one-persona.json")
	if err := os.WriteFile(onePersonaPath, []byte(`{"run_id":"r-cov","target_url":"http://127.0.0.1:3000","status":"passed","results":[{"persona":"subway-tunnel","status":"passed","steps":[{"persona":"subway-tunnel","step_name":"load","status":"passed","duration_ms":20}],"defects":[]}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	multiBasePath := filepath.Join(tmpDir, "multi-base.json")
	if err := os.WriteFile(multiBasePath, []byte(`[{"key":"persona:subway-tunnel","branch":"main","p95_latency_ms":50},{"key":"suite:api-fuzzer","branch":"main","p95_latency_ms":30}]`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runGate([]string{
		"--personas-report", onePersonaPath,
		"--baseline", multiBasePath,
		"--markdown-out", mdOut,
		"--testplan-out", planOut,
	}); err == nil {
		t.Fatal("expected runGate to reject run missing suite:api-fuzzer required by baseline")
	}

	// 3. Known baselined low defect with passing steps passes consistently (exit nil) and still refuses --export-baseline (#13)
	knownLow := models.DefectFinding{
		Code:       "FUNCTIONAL_MINOR_NOTE",
		Persona:    "subway-tunnel",
		Category:   "functional",
		Severity:   "low",
		Title:      "Minor cosmetic note",
		Endpoint:   "/transfers",
		StackTrace: "minor",
	}
	lowFP := triage.ComputeFingerprint(knownLow)
	lowBaseBytes, _ := json.Marshal([]models.BaselineMetric{
		{
			Key:               "persona:subway-tunnel",
			Branch:            "main",
			P95LatencyMs:      100,
			KnownFingerprints: []string{lowFP},
		},
	})
	lowBasePath := filepath.Join(tmpDir, "low-base.json")
	if err := os.WriteFile(lowBasePath, lowBaseBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	lowRepBytes, _ := json.Marshal(models.PersonasRunnerResponse{
		RunID:     "r-low",
		TargetURL: "http://127.0.0.1:3000",
		Status:    "passed",
		Results: []models.PersonaRunResult{
			{
				Persona: "subway-tunnel",
				Status:  "passed",
				Steps:   []models.StepResult{{Persona: "subway-tunnel", StepName: "load", Status: "passed", DurationMs: 20}},
				Defects: []models.DefectFinding{knownLow},
			},
		},
	})
	lowRepPath := filepath.Join(tmpDir, "low-rep.json")
	if err := os.WriteFile(lowRepPath, lowRepBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runGate([]string{
		"--personas-report", lowRepPath,
		"--baseline", lowBasePath,
		"--markdown-out", mdOut,
		"--testplan-out", planOut,
	}); err != nil {
		t.Fatalf("expected known baselined low defect with passing steps to pass gate consistently, got %v", err)
	}
	exportOut := filepath.Join(tmpDir, "export-low.json")
	if err := runGate([]string{
		"--personas-report", lowRepPath,
		"--baseline", lowBasePath,
		"--markdown-out", mdOut,
		"--testplan-out", planOut,
		"--export-baseline", exportOut,
	}); err == nil {
		t.Fatal("expected --export-baseline to refuse run containing defects")
	}
}

func TestRunReplayRejectsNullManifestArgsAndInvalidResponses(t *testing.T) {
	tmpArt := t.TempDir()
	runDir := filepath.Join(tmpArt, "run-bad-replay")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Extra positional arg rejected
	if err := runReplay([]string{"extra", "--run-id", "run-bad-replay", "--persona", "subway-tunnel"}); err == nil {
		t.Fatal("expected runReplay to reject unexpected positional arguments")
	}

	// JSON null manifest rejected
	if err := os.WriteFile(filepath.Join(runDir, "subway-tunnel_replay.json"), []byte("null"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runReplay([]string{
		"--run-id", "run-bad-replay",
		"--persona", "subway-tunnel",
		"--artifacts-dir", tmpArt,
		"--restore-chaos=false",
	}); err == nil {
		t.Fatal("expected runReplay to reject JSON null manifest")
	}

	// Valid manifest against invalid runner responses (`{}` and `{"status":"passed","results":[]}`)
	var mockResp string
	personasSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(mockResp))
	}))
	defer personasSrv.Close()

	validManifest := `{"schema_version":"2.0","run_id":"run-bad-replay","persona":"subway-tunnel","target_url":"http://127.0.0.1:3000","random_seed":123}`
	if err := os.WriteFile(filepath.Join(runDir, "subway-tunnel_replay.json"), []byte(validManifest), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"empty_object":  `{}`,
		"empty_results": `{"run_id":"x","target_url":"http://127.0.0.1:3000","status":"passed","results":[]}`,
	} {
		mockResp = body
		if err := runReplay([]string{
			"--run-id", "run-bad-replay",
			"--persona", "subway-tunnel",
			"--artifacts-dir", tmpArt,
			"--personas-url", personasSrv.URL,
			"--restore-chaos=false",
			"--verify",
		}); err == nil {
			t.Fatalf("expected runReplay --verify to reject %s runner response", name)
		}
	}
}
