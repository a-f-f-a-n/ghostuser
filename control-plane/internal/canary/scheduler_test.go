package canary

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ghostuser/control-plane/internal/config"
	"github.com/ghostuser/control-plane/internal/models"
	"github.com/ghostuser/control-plane/internal/sse"
	"github.com/ghostuser/control-plane/internal/telemetry"
)

func TestCanarySchedulerFailureThresholdAndSignedWebhook(t *testing.T) {
	var webhookCalls atomic.Int32
	var lastSig string
	var lastBody []byte

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastSig = r.Header.Get("X-GhostUser-Signature")
		lastBody, _ = io.ReadAll(r.Body)
		webhookCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	shouldFail := true
	probe := func(_ context.Context) (models.RunRecord, error) {
		if shouldFail {
			return models.RunRecord{
				ID:      "r-fail",
				Status:  "failed",
				TraceID: "trace-fail-1",
				Defects: []models.DefectFinding{{Title: "500"}},
			}, nil
		}
		return models.RunRecord{
			ID:         "r-ok",
			Status:     "passed",
			GatePassed: true,
			TraceID:    "trace-ok-1",
		}, nil
	}

	cfg := config.Config{
		CanaryEnabled:          true,
		CanaryInterval:         time.Minute,
		CanaryFailureThreshold: 2,
		WebhookURL:             srv.URL,
		WebhookSecret:          "secret-xyz",
	}
	metrics := telemetry.NewMetrics()
	broker := sse.NewBroker()
	sched := NewSchedulerWithProbe(cfg, probe, metrics, broker)

	_, _ = sched.RunOnce(context.Background())
	if !sched.Status().Healthy || sched.Status().ConsecutiveFailures != 1 {
		t.Fatalf("expected 1 consecutive failure and still healthy before threshold=2, got %+v", sched.Status())
	}
	if webhookCalls.Load() != 0 {
		t.Fatalf("unexpected webhook before threshold")
	}

	_, _ = sched.RunOnce(context.Background())
	if sched.Status().Healthy || sched.Status().ConsecutiveFailures != 2 {
		t.Fatalf("expected unhealthy at threshold=2, got %+v", sched.Status())
	}
	if webhookCalls.Load() != 1 {
		t.Fatalf("expected 1 webhook alert, got %d", webhookCalls.Load())
	}
	if !VerifySignature(lastBody, "secret-xyz", lastSig) {
		t.Fatalf("expected valid HMAC-SHA256 signature, got %q", lastSig)
	}

	// Now recover
	shouldFail = false
	_, _ = sched.RunOnce(context.Background())
	if !sched.Status().Healthy || sched.Status().ConsecutiveFailures != 0 {
		t.Fatalf("expected healthy recovery, got %+v", sched.Status())
	}
	if webhookCalls.Load() != 2 {
		t.Fatalf("expected 2nd webhook on recovery, got %d", webhookCalls.Load())
	}
}

func TestCanarySchedulerTripsOnGateRegressionAndRetriesFailedWebhook(t *testing.T) {
	var webhookStatus atomic.Int32
	webhookStatus.Store(http.StatusInternalServerError)
	var delivered atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		code := int(webhookStatus.Load())
		if code == http.StatusOK {
			delivered.Add(1)
		}
		w.WriteHeader(code)
	}))
	defer srv.Close()

	// Probe returns Status=passed (0 defects) but GatePassed=false (e.g. slow_queries latency regression)
	probe := func(_ context.Context) (models.RunRecord, error) {
		return models.RunRecord{
			ID:         "r-slow",
			Status:     "passed",
			GatePassed: false,
			TraceID:    "trace-slow",
		}, nil
	}
	cfg := config.Config{
		CanaryEnabled:          true,
		CanaryInterval:         time.Minute,
		CanaryFailureThreshold: 1,
		WebhookURL:             srv.URL,
		WebhookSecret:          "secret-xyz",
	}
	sched := NewSchedulerWithProbe(cfg, probe, telemetry.NewMetrics(), sse.NewBroker())

	_, _ = sched.RunOnce(context.Background())
	if sched.Status().Healthy || sched.Status().ConsecutiveFailures != 1 {
		t.Fatalf("expected GatePassed=false to trip canary, got %+v", sched.Status())
	}
	if delivered.Load() != 0 {
		t.Fatalf("expected no delivered webhook yet on 500")
	}

	// Because webhook returned 500, alerted must NOT be latched; next failure retries delivery
	webhookStatus.Store(http.StatusOK)
	_, _ = sched.RunOnce(context.Background())
	if delivered.Load() != 1 {
		t.Fatalf("expected webhook alert retry to succeed, delivered=%d", delivered.Load())
	}
}

func TestCanarySchedulerIgnoresCanceledContext(t *testing.T) {
	var webhookCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		webhookCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	probe := func(ctx context.Context) (models.RunRecord, error) {
		return models.RunRecord{}, ctx.Err()
	}
	cfg := config.Config{
		CanaryEnabled:          true,
		CanaryInterval:         time.Minute,
		CanaryFailureThreshold: 1,
		WebhookURL:             srv.URL,
		WebhookSecret:          "secret-xyz",
	}
	sched := NewSchedulerWithProbe(cfg, probe, telemetry.NewMetrics(), sse.NewBroker())

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := sched.RunOnce(ctx); err != context.Canceled {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	st := sched.Status()
	if st.TotalProbes != 0 || st.ConsecutiveFailures != 0 || !st.Healthy {
		t.Fatalf("expected canceled probe ignored, got %+v", st)
	}
	if webhookCalls.Load() != 0 {
		t.Fatalf("expected zero webhooks on canceled probe, got %d", webhookCalls.Load())
	}
}

func TestWebhookRejectsEmptySecret(t *testing.T) {
	body := []byte(`{"event":"test"}`)
	sigWithEmpty := SignPayload(body, "")
	if VerifySignature(body, "", sigWithEmpty) {
		t.Fatal("expected VerifySignature to return false when secret is empty")
	}
	if VerifySignature(body, "   ", sigWithEmpty) {
		t.Fatal("expected VerifySignature to return false when secret is whitespace")
	}

	var called atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	sched := NewSchedulerWithProbe(
		config.Config{
			CanaryEnabled:          true,
			CanaryInterval:         time.Minute,
			CanaryFailureThreshold: 1,
			WebhookURL:             srv.URL,
			WebhookSecret:          "",
		},
		nil,
		telemetry.NewMetrics(),
		sse.NewBroker(),
	)
	if err := sched.sendSignedWebhook(context.Background(), "canary_threshold_breached", sched.Status()); err == nil {
		t.Fatal("expected sendSignedWebhook to fail when WebhookSecret is empty")
	}
	if called.Load() {
		t.Fatal("expected webhook endpoint not to be called when WebhookSecret is empty")
	}
}
