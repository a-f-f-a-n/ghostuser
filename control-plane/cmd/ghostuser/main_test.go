package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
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
			if err := json.NewDecoder(r.Body).Decode(&body); err == nil {
				if body["seed"] == float64(20261208) &&
					body["replay_manifest"] != nil &&
					body["mode"] == "canary" &&
					body["traceparent"] == "00-35b3e744e6487963e0809966f8d6a3d6-1111222233334444-01" {
					replayForwarded.Store(true)
				}
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"run_id":"replay-run-123","target_url":"` + targetSrv.URL + `","status":"failed","duration_ms":120,"trace_id":"abc","results":[{"persona":"subway-tunnel","status":"failed","duration_ms":120,"trace_id":"abc","traceparent":"00-abc-def-01","steps":[],"defects":[],"vitals":{"lcp_ms":100,"cls":0,"inp_ms":0},"console_errors":0,"broken_assets":0}]}`))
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
	if err := os.WriteFile(apiRep, []byte(`{"run_id":"r1","target_url":"http://x","status":"passed","steps":[],"defects":[]}`), 0o644); err != nil {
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
