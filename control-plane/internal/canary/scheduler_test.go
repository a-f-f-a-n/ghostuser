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
			ID:      "r-ok",
			Status:  "passed",
			TraceID: "trace-ok-1",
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
