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
				Persona: "subway-tunnel",
				Status:  "passed",
				Steps:   []models.StepResult{{Persona: "subway-tunnel", StepName: "transfer", Status: "passed", DurationMs: 50}},
			},
			{
				Persona: "keyboard-a11y",
				Status:  "passed",
				Steps:   []models.StepResult{{Persona: "keyboard-a11y", StepName: "tab", Status: "passed", DurationMs: 35}},
			},
			{
				Persona: "boundary-safety",
				Status:  "passed",
				Steps:   []models.StepResult{{Persona: "boundary-safety", StepName: "unicode", Status: "passed", DurationMs: 40}},
			},
			{
				Persona: "race-auth",
				Status:  "passed",
				Steps:   []models.StepResult{{Persona: "race-auth", StepName: "idor", Status: "passed", DurationMs: 30}},
			},
			{
				Persona: "visual-stability",
				Status:  "passed",
				HarPath: "run-test-1/visual-stability.har",
				Steps:   []models.StepResult{{Persona: "visual-stability", StepName: "load", Status: "passed", DurationMs: 42}},
				Vitals:  models.WebVitals{LCPMs: 120, CLS: 0.002},
			},
		},
		APIResult: &models.APISuiteResponse{
			RunID:     "run-test-1",
			TargetURL: "http://demo-target:3000",
			Status:    "passed",
			Steps:     []models.StepResult{{Persona: "api-fuzzer", StepName: "contract", Status: "passed", DurationMs: 25}},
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

	// 6. Signed JSON null webhook must return 400 instead of nil-map panic
	nullPayload := []byte("null")
	nullReq := httptest.NewRequest(http.MethodPost, "/api/v1/webhook/test-receiver", bytes.NewReader(nullPayload))
	nullReq.Header.Set("X-GhostUser-Signature", canary.SignPayload(nullPayload, "unit-secret"))
	nullRec := httptest.NewRecorder()
	handler.ServeHTTP(nullRec, nullReq)
	if nullRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on signed JSON null webhook, got %d", nullRec.Code)
	}

	// 7. Invalid run mode rejected with 400; cross-site Origin rejected with 403
	badModeReq := httptest.NewRequest(http.MethodPost, "/api/v1/runs/trigger", strings.NewReader(`{"mode":"bogus"}`))
	badModeRec := httptest.NewRecorder()
	handler.ServeHTTP(badModeRec, badModeReq)
	if badModeRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid run mode, got %d", badModeRec.Code)
	}

	csrfReq := httptest.NewRequest(http.MethodPost, "/api/v1/chaos/reset", nil)
	csrfReq.Host = "127.0.0.1:8080"
	csrfReq.Header.Set("Origin", "https://evil.example")
	csrfRec := httptest.NewRecorder()
	handler.ServeHTTP(csrfRec, csrfReq)
	if csrfRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-origin POST, got %d", csrfRec.Code)
	}

	// 8. Artifact symlink escape blocked with 400; normal artifact gets nosniff + attachment
	outsideFile := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink(outsideFile, filepath.Join(runDir, "leak.txt"))
	symReq := httptest.NewRequest(http.MethodGet, "/artifacts/run-test-1/leak.txt", nil)
	symRec := httptest.NewRecorder()
	handler.ServeHTTP(symRec, symReq)
	if symRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on symlink artifact escape, got %d", symRec.Code)
	}

	artReq := httptest.NewRequest(http.MethodGet, "/artifacts/run-test-1/visual-stability.har", nil)
	artRec := httptest.NewRecorder()
	handler.ServeHTTP(artRec, artReq)
	if artRec.Code != http.StatusOK || artRec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("expected 200 + nosniff header, got code=%d headers=%v", artRec.Code, artRec.Header())
	}

	// 9. Optional APIKey protects all non-public routes; /login session unlocks UI & HTMX partials
	cfgAuth := cfg
	cfgAuth.APIKey = "super-secret-api-key"
	authSrv := NewServer(cfgAuth, store, orch, sched, metrics, broker)
	authHandler := authSrv.Handler()

	unauthAPI := httptest.NewRequest(http.MethodGet, "/api/v1/runs", nil)
	unauthRec := httptest.NewRecorder()
	authHandler.ServeHTTP(unauthRec, unauthAPI)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when APIKey is configured and missing, got %d", unauthRec.Code)
	}

	// Browser HTML GET / redirects to /login; non-HTML routes return 401
	unauthHTML := httptest.NewRequest(http.MethodGet, "/", nil)
	unauthHTML.Header.Set("Accept", "text/html")
	unauthHTMLRec := httptest.NewRecorder()
	authHandler.ServeHTTP(unauthHTMLRec, unauthHTML)
	if unauthHTMLRec.Code != http.StatusSeeOther || unauthHTMLRec.Header().Get("Location") != "/login" {
		t.Fatalf("expected 303 redirect to /login for unauthenticated browser GET /, got code=%d loc=%q", unauthHTMLRec.Code, unauthHTMLRec.Header().Get("Location"))
	}
	for _, protectedPath := range []string{
		"/partials/runs",
		"/artifacts/run-test-1/visual-stability.har",
		"/events",
		"/metrics",
		"/runs/run-test-1",
		"/partials/runs/trigger",
		"/partials/chaos/toggle",
		"/partials/baselines/promote?run_id=run-test-1",
	} {
		method := http.MethodGet
		if strings.HasPrefix(protectedPath, "/partials/runs/trigger") ||
			strings.HasPrefix(protectedPath, "/partials/chaos/") ||
			strings.HasPrefix(protectedPath, "/partials/baselines/") {
			method = http.MethodPost
		}
		uReq := httptest.NewRequest(method, protectedPath, nil)
		uRec := httptest.NewRecorder()
		authHandler.ServeHTTP(uRec, uReq)
		if uRec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 for unauthenticated %s %s when APIKey configured, got %d", method, protectedPath, uRec.Code)
		}
	}

	// Login via POST /login issues HttpOnly SameSite=Strict session cookie that authenticates UI & HTMX routes
	loginReq := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("api_key=super-secret-api-key"))
	loginReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	loginRec := httptest.NewRecorder()
	authHandler.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusSeeOther || loginRec.Header().Get("Location") != "/" {
		t.Fatalf("expected 303 redirect to / after login, got code=%d loc=%q", loginRec.Code, loginRec.Header().Get("Location"))
	}
	cookies := loginRec.Result().Cookies()
	if len(cookies) == 0 || cookies[0].Name != sessionCookieName || !cookies[0].HttpOnly {
		t.Fatalf("expected HttpOnly %s cookie from /login, got %+v", sessionCookieName, cookies)
	}
	sessCookie := cookies[0]

	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/"},
		{http.MethodGet, "/partials/runs"},
		{http.MethodPost, "/partials/baselines/promote?run_id=run-test-1"},
		{http.MethodGet, "/artifacts/run-test-1/visual-stability.har"},
	} {
		sReq := httptest.NewRequest(tc.method, tc.path, nil)
		sReq.AddCookie(sessCookie)
		sRec := httptest.NewRecorder()
		authHandler.ServeHTTP(sRec, sReq)
		if sRec.Code != http.StatusOK {
			t.Fatalf("expected 200 with session cookie on %s %s, got %d body=%s", tc.method, tc.path, sRec.Code, sRec.Body.String())
		}
	}

	authedAPI := httptest.NewRequest(http.MethodGet, "/api/v1/runs", nil)
	authedAPI.Header.Set("X-API-Key", "super-secret-api-key")
	authedRec := httptest.NewRecorder()
	authHandler.ServeHTTP(authedRec, authedAPI)
	if authedRec.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid X-API-Key, got %d", authedRec.Code)
	}

	// Verify security headers & traversal segment rejection (#6) & empty WebhookSecret 503 (#4)
	if err := os.WriteFile(filepath.Join(tmpArt, "root-secret.txt"), []byte("topsecret"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, badArtPath := range []string{
		"/artifacts/%2e/root-secret.txt",
		"/artifacts/run-test-1/%2e%2e%2froot-secret.txt",
	} {
		bReq := httptest.NewRequest(http.MethodGet, badArtPath, nil)
		bRec := httptest.NewRecorder()
		handler.ServeHTTP(bRec, bReq)
		if bRec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 on artifact traversal %s, got %d", badArtPath, bRec.Code)
		}
	}
	hdrReq := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	hdrRec := httptest.NewRecorder()
	handler.ServeHTTP(hdrRec, hdrReq)
	if hdrRec.Header().Get("X-Frame-Options") != "DENY" ||
		hdrRec.Header().Get("X-Content-Type-Options") != "nosniff" ||
		hdrRec.Header().Get("Referrer-Policy") != "no-referrer" ||
		hdrRec.Header().Get("Content-Security-Policy") != "frame-ancestors 'none'" {
		t.Fatalf("missing required security headers: %+v", hdrRec.Header())
	}

	cfgNoHook := cfg
	cfgNoHook.WebhookSecret = ""
	noHookHandler := NewServer(cfgNoHook, store, orch, sched, metrics, broker).Handler()
	nhReq := httptest.NewRequest(http.MethodPost, "/api/v1/webhook/test-receiver", bytes.NewReader(payload))
	nhRec := httptest.NewRecorder()
	noHookHandler.ServeHTTP(nhRec, nhReq)
	if nhRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when WebhookSecret is unset, got %d body=%s", nhRec.Code, nhRec.Body.String())
	}

	// 10. SSE Broker.Close unblocks subscribers & Metrics.RecordRun handles outage/cross-mode reset
	ch := broker.Subscribe()
	broker.Close()
	if _, open := <-ch; open {
		t.Fatal("expected SSE subscriber channel to close on broker.Close()")
	}

	m2 := telemetry.NewMetrics()
	m2.RecordRun(models.RunRecord{Mode: models.ModeFull}) // outage: empty PersonaResults, nil APIResult -> 0s
	m2.RecordRun(models.RunRecord{
		Mode: models.ModeCanary,
		PersonaResults: []models.PersonaRunResult{
			{Persona: "subway-tunnel", Status: "passed"},
			{Persona: "keyboard-a11y", Status: "passed"},
			{Persona: "boundary-safety", Status: "passed"},
			{Persona: "race-auth", Status: "passed"},
			{Persona: "visual-stability", Status: "passed"},
		},
		APIResult: &models.APISuiteResponse{Status: "passed"},
	})
	mfs, err := m2.Registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() == "ghostuser_probe_success" {
			for _, metric := range mf.GetMetric() {
				if metric.GetGauge().GetValue() != 1.0 {
					t.Fatalf("expected stale full=0 series deleted when canary=1 succeeded, got %+v", metric)
				}
			}
		}
	}

	// 11. Remediation circuit breaker REST API lifecycle (GET -> check -> record -> 429 -> reset -> 200)
	cbGetReq := httptest.NewRequest(http.MethodGet, "/api/v1/remediations/circuit-breaker?target=demo-target&max_failures=1", nil)
	cbGetRec := httptest.NewRecorder()
	handler.ServeHTTP(cbGetRec, cbGetReq)
	if cbGetRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on circuit breaker GET, got %d body=%s", cbGetRec.Code, cbGetRec.Body.String())
	}

	cbBadReq := httptest.NewRequest(http.MethodGet, "/api/v1/remediations/circuit-breaker?max_failures=0", nil)
	cbBadRec := httptest.NewRecorder()
	handler.ServeHTTP(cbBadRec, cbBadReq)
	if cbBadRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid max_failures=0, got %d", cbBadRec.Code)
	}

	cbChk1 := httptest.NewRequest(http.MethodPost, "/api/v1/remediations/circuit-breaker/check", strings.NewReader(`{"target":"demo-target","max_failures":1}`))
	cbChk1.Header.Set("Content-Type", "application/json")
	cbChk1Rec := httptest.NewRecorder()
	handler.ServeHTTP(cbChk1Rec, cbChk1)
	if cbChk1Rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on closed breaker check, got %d", cbChk1Rec.Code)
	}

	cbRecord := httptest.NewRequest(http.MethodPost, "/api/v1/remediations/circuit-breaker/record", strings.NewReader(`{"target":"demo-target","outcome":"failure","max_failures":1,"cooldown_seconds":3600}`))
	cbRecord.Header.Set("Content-Type", "application/json")
	cbRecordRec := httptest.NewRecorder()
	handler.ServeHTTP(cbRecordRec, cbRecord)
	if cbRecordRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on breaker record failure, got %d body=%s", cbRecordRec.Code, cbRecordRec.Body.String())
	}

	cbChk2 := httptest.NewRequest(http.MethodPost, "/api/v1/remediations/circuit-breaker/check", strings.NewReader(`{"target":"demo-target","max_failures":1,"cooldown_seconds":3600}`))
	cbChk2.Header.Set("Content-Type", "application/json")
	cbChk2Rec := httptest.NewRecorder()
	handler.ServeHTTP(cbChk2Rec, cbChk2)
	if cbChk2Rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 when circuit breaker is open, got %d body=%s", cbChk2Rec.Code, cbChk2Rec.Body.String())
	}

	cbReset := httptest.NewRequest(http.MethodPost, "/api/v1/remediations/circuit-breaker/reset", strings.NewReader(`{"target":"demo-target"}`))
	cbReset.Header.Set("Content-Type", "application/json")
	cbResetRec := httptest.NewRecorder()
	handler.ServeHTTP(cbResetRec, cbReset)
	if cbResetRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on breaker reset, got %d", cbResetRec.Code)
	}

	cbChk3 := httptest.NewRequest(http.MethodPost, "/api/v1/remediations/circuit-breaker/check", strings.NewReader(`{"target":"demo-target"}`))
	cbChk3.Header.Set("Content-Type", "application/json")
	cbChk3Rec := httptest.NewRecorder()
	handler.ServeHTTP(cbChk3Rec, cbChk3)
	if cbChk3Rec.Code != http.StatusOK {
		t.Fatalf("expected 200 after breaker reset, got %d", cbChk3Rec.Code)
	}

	// 12. Baseline promotion rejects failed runs (409) and allows passing defect-free runs (200)
	failedRun := models.RunRecord{
		ID:         "run-failed-1",
		Branch:     "main",
		Mode:       models.ModeFull,
		TargetURL:  "http://demo-target:3000",
		Status:     "failed",
		GatePassed: false,
		Defects: []models.DefectFinding{
			{Fingerprint: "fp_bad", Severity: "critical", Category: "security", Title: "IDOR"},
		},
		PersonaResults: []models.PersonaRunResult{
			{Persona: "race-auth", Status: "failed", Steps: []models.StepResult{{StepName: "idor", Status: "failed"}}},
		},
		CreatedAt: time.Now().UTC(),
	}
	if err := store.SaveRun(context.Background(), failedRun); err != nil {
		t.Fatal(err)
	}

	promFailAPI := httptest.NewRequest(http.MethodPost, "/api/v1/baselines/promote", strings.NewReader(`{"run_id":"run-failed-1","branch":"main"}`))
	promFailAPI.Header.Set("Content-Type", "application/json")
	promFailAPIRec := httptest.NewRecorder()
	handler.ServeHTTP(promFailAPIRec, promFailAPI)
	if promFailAPIRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict promoting failed run via API, got %d body=%s", promFailAPIRec.Code, promFailAPIRec.Body.String())
	}

	promFailPart := httptest.NewRequest(http.MethodPost, "/partials/baselines/promote?run_id=run-failed-1", nil)
	promFailPartRec := httptest.NewRecorder()
	handler.ServeHTTP(promFailPartRec, promFailPart)
	if promFailPartRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict promoting failed run via partial, got %d", promFailPartRec.Code)
	}

	promPassAPI := httptest.NewRequest(http.MethodPost, "/api/v1/baselines/promote", strings.NewReader(`{"run_id":"run-test-1","branch":"main"}`))
	promPassAPI.Header.Set("Content-Type", "application/json")
	promPassAPIRec := httptest.NewRecorder()
	handler.ServeHTTP(promPassAPIRec, promPassAPI)
	if promPassAPIRec.Code != http.StatusOK {
		t.Fatalf("expected 200 promoting healthy run via API, got %d body=%s", promPassAPIRec.Code, promPassAPIRec.Body.String())
	}

	runsHTMLReq := httptest.NewRequest(http.MethodGet, "/partials/runs", nil)
	runsHTMLRec := httptest.NewRecorder()
	handler.ServeHTTP(runsHTMLRec, runsHTMLReq)
	bodyRuns := runsHTMLRec.Body.String()
	if strings.Contains(bodyRuns, "run_id=run-failed-1") || !strings.Contains(bodyRuns, "run_id=run-test-1") || !strings.Contains(bodyRuns, "Ineligible") {
		t.Fatalf("expected Promote main hidden for run-failed-1 and visible for run-test-1")
	}

	// 13. Partial passing run gets 409 on /api/v1/baselines/promote, renders Ineligible, and updates single key via /api/v1/baselines/update
	partialRun := models.RunRecord{
		ID:         "run-partial-1",
		Branch:     "main",
		Mode:       models.ModeFull,
		TargetURL:  "http://demo-target:3000",
		Status:     "passed",
		GatePassed: true,
		PersonaResults: []models.PersonaRunResult{
			{
				Persona: "subway-tunnel",
				Status:  "passed",
				Steps:   []models.StepResult{{Persona: "subway-tunnel", StepName: "transfer", Status: "passed", DurationMs: 77}},
			},
		},
		CreatedAt: time.Now().UTC().Add(time.Second),
	}
	if err := store.SaveRun(context.Background(), partialRun); err != nil {
		t.Fatal(err)
	}

	promPartialReq := httptest.NewRequest(http.MethodPost, "/api/v1/baselines/promote", strings.NewReader(`{"run_id":"run-partial-1","branch":"main"}`))
	promPartialReq.Header.Set("Content-Type", "application/json")
	promPartialRec := httptest.NewRecorder()
	handler.ServeHTTP(promPartialRec, promPartialReq)
	if promPartialRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict promoting partial run via /api/v1/baselines/promote, got %d body=%s", promPartialRec.Code, promPartialRec.Body.String())
	}

	runsPartialReq := httptest.NewRequest(http.MethodGet, "/partials/runs", nil)
	runsPartialRec := httptest.NewRecorder()
	handler.ServeHTTP(runsPartialRec, runsPartialReq)
	if strings.Contains(runsPartialRec.Body.String(), "run_id=run-partial-1") {
		t.Fatalf("expected Promote main button hidden for partial run run-partial-1")
	}

	updPartialReq := httptest.NewRequest(http.MethodPost, "/api/v1/baselines/update", strings.NewReader(`{"run_id":"run-partial-1","branch":"main"}`))
	updPartialReq.Header.Set("Content-Type", "application/json")
	updPartialRec := httptest.NewRecorder()
	handler.ServeHTTP(updPartialRec, updPartialReq)
	if updPartialRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/v1/baselines/update for partial run, got %d body=%s", updPartialRec.Code, updPartialRec.Body.String())
	}
	basesAfterUpd, err := store.ListBaselines(context.Background(), "main")
	if err != nil || len(basesAfterUpd) != 6 {
		t.Fatalf("expected all 6 baseline keys preserved after partial update, got %d err=%v", len(basesAfterUpd), err)
	}
}
