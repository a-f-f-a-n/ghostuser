package web

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ghostuser/control-plane/internal/canary"
	"github.com/ghostuser/control-plane/internal/config"
	"github.com/ghostuser/control-plane/internal/db"
	"github.com/ghostuser/control-plane/internal/models"
	"github.com/ghostuser/control-plane/internal/orchestrator"
	"github.com/ghostuser/control-plane/internal/sse"
	"github.com/ghostuser/control-plane/internal/telemetry"
)

func TestDashboardMetricsMarkdownAndWebhookVerification(t *testing.T) {
	tmpArt := t.TempDir()
	runDir := filepath.Join(tmpArt, "run-test-1")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runDir, "visual-stability.har"), []byte(`{"log":{"entries":[{"time":42,"request":{"method":"GET","url":"http://target/dashboard"},"response":{"status":200,"content":{"mimeType":"text/html"}}}]}}`), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := config.Config{
		ArtifactsDir:           tmpArt,
		JaegerUIURL:            "http://localhost:16686",
		CanaryInterval:         60 * time.Second,
		CanaryFailureThreshold: 3,
		WebhookSecret:          "unit-secret",
	}
	store := db.NewMemoryStore()
	metrics := telemetry.NewMetrics()
	broker := sse.NewBroker()
	orch := orchestrator.New(cfg, store, metrics, broker)
	sched := canary.NewScheduler(cfg, orch, metrics, broker)

	run := models.RunRecord{
		ID:         "run-test-1",
		Branch:     "main",
		Mode:       models.ModeFull,
		TargetURL:  "http://demo-target:3000",
		Status:     "passed",
		GatePassed: true,
		TraceID:    "4bf92f3577b34da6a3ce929d0e0e4736",
		PersonaResults: []models.PersonaRunResult{
			{
				Persona: "visual-stability",
				Status:  "passed",
				HarPath: "run-test-1/visual-stability.har",
				Steps:   []models.StepResult{{Persona: "visual-stability", StepName: "load", Status: "passed", DurationMs: 42}},
				Vitals:  models.WebVitals{LCPMs: 120, CLS: 0.002},
			},
		},
		GateReport: models.GateReport{Passed: true},
		CreatedAt:  time.Now().UTC(),
	}
	if err := store.SaveRun(context.Background(), run); err != nil {
		t.Fatal(err)
	}
	metrics.RecordRun(run)

	srv := NewServer(cfg, store, orch, sched, metrics, broker)
	handler := srv.Handler()

	// 1. Dashboard HTML
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Demo Bug Switchboard") {
		t.Fatalf("expected dashboard HTML, code=%d", rec.Code)
	}

	// 2. Run detail with parsed HAR waterfall
	reqDetail := httptest.NewRequest(http.MethodGet, "/runs/run-test-1", nil)
	recDetail := httptest.NewRecorder()
	handler.ServeHTTP(recDetail, reqDetail)
	if recDetail.Code != http.StatusOK || !strings.Contains(recDetail.Body.String(), "http://target/dashboard") {
		t.Fatalf("expected run detail with parsed HAR, code=%d", recDetail.Code)
	}

	// 3. Prometheus /metrics
	reqMetrics := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	recMetrics := httptest.NewRecorder()
	handler.ServeHTTP(recMetrics, reqMetrics)
	bodyM := recMetrics.Body.String()
	for _, metricName := range []string{
		"ghostuser_probe_success",
		"ghostuser_step_duration_seconds",
		"ghostuser_console_errors_total",
		"ghostuser_cls_score",
		"ghostuser_api_schema_drift_total",
	} {
		if !strings.Contains(bodyM, metricName) {
			t.Fatalf("expected metric %s in /metrics output", metricName)
		}
	}

	// 4. HMAC webhook receiver validation
	payload := []byte(`{"event":"test"}`)
	badReq := httptest.NewRequest(http.MethodPost, "/api/v1/webhook/test-receiver", bytes.NewReader(payload))
	badReq.Header.Set("X-GhostUser-Signature", "sha256=deadbeef")
	badRec := httptest.NewRecorder()
	handler.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on invalid HMAC, got %d", badRec.Code)
	}

	goodReq := httptest.NewRequest(http.MethodPost, "/api/v1/webhook/test-receiver", bytes.NewReader(payload))
	goodReq.Header.Set("X-GhostUser-Signature", canary.SignPayload(payload, "unit-secret"))
	goodRec := httptest.NewRecorder()
	handler.ServeHTTP(goodRec, goodReq)
	if goodRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on valid HMAC, got %d", goodRec.Code)
	}

	// 5. Explicit 400 Bad Request on malformed JSON
	badTrigger := httptest.NewRequest(http.MethodPost, "/api/v1/runs/trigger", strings.NewReader("{bad-json"))
	badTriggerRec := httptest.NewRecorder()
	handler.ServeHTTP(badTriggerRec, badTrigger)
	if badTriggerRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on malformed trigger JSON, got %d", badTriggerRec.Code)
	}

	badPromote := httptest.NewRequest(http.MethodPost, "/api/v1/baselines/promote", strings.NewReader("{bad-json"))
	badPromoteRec := httptest.NewRecorder()
	handler.ServeHTTP(badPromoteRec, badPromote)
	if badPromoteRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on malformed promote JSON, got %d", badPromoteRec.Code)
	}
}
