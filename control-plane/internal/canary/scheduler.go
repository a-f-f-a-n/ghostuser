package canary

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/ghostuser/control-plane/internal/config"
	"github.com/ghostuser/control-plane/internal/models"
	"github.com/ghostuser/control-plane/internal/orchestrator"
	"github.com/ghostuser/control-plane/internal/sse"
	"github.com/ghostuser/control-plane/internal/telemetry"
)

type ProbeFunc func(ctx context.Context) (models.RunRecord, error)

type Scheduler struct {
	cfg     config.Config
	probeFn ProbeFunc
	metrics *telemetry.Metrics
	broker  *sse.Broker
	client  *http.Client

	probeMu sync.Mutex
	mu      sync.RWMutex
	status  models.CanaryStatus
	alerted bool
}

func NewScheduler(
	cfg config.Config,
	orch *orchestrator.Orchestrator,
	metrics *telemetry.Metrics,
	broker *sse.Broker,
) *Scheduler {
	probe := func(ctx context.Context) (models.RunRecord, error) {
		return orch.TriggerRun(ctx, orchestrator.TriggerOptions{
			Branch: "main",
			Mode:   models.ModeCanary,
		})
	}
	return NewSchedulerWithProbe(cfg, probe, metrics, broker)
}

func NewSchedulerWithProbe(
	cfg config.Config,
	probeFn ProbeFunc,
	metrics *telemetry.Metrics,
	broker *sse.Broker,
) *Scheduler {
	return &Scheduler{
		cfg:     cfg,
		probeFn: probeFn,
		metrics: metrics,
		broker:  broker,
		client:  &http.Client{Timeout: 10 * time.Second},
		status: models.CanaryStatus{
			Enabled:          cfg.CanaryEnabled,
			IntervalSeconds:  int(cfg.CanaryInterval.Seconds()),
			FailureThreshold: cfg.CanaryFailureThreshold,
			Healthy:          true,
			LastMessage:      "Awaiting first synthetic probe",
		},
	}
}

func (s *Scheduler) Status() models.CanaryStatus {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.status
}

func (s *Scheduler) RunOnce(ctx context.Context) (models.RunRecord, error) {
	s.probeMu.Lock()
	defer s.probeMu.Unlock()

	run, err := s.probeFn(ctx)
	if err != nil && (errors.Is(err, context.Canceled) || ctx.Err() != nil) {
		return run, err
	}
	now := time.Now().UTC()

	s.mu.Lock()
	s.status.TotalProbes++
	s.status.LastProbeAt = &now
	s.status.LastRunID = run.ID
	s.status.LastTraceID = run.TraceID

	passed := err == nil && run.Status == "passed" && run.GatePassed
	var notifyEvent string

	if passed {
		if s.alerted {
			notifyEvent = "canary_recovered"
			if s.cfg.WebhookURL == "" {
				s.alerted = false
			}
		}
		s.status.ConsecutiveFailures = 0
		s.status.Healthy = true
		s.status.LastMessage = fmt.Sprintf("Healthy (%dms, trace=%s)", run.DurationMs, run.TraceID)
	} else {
		s.status.ConsecutiveFailures++
		if s.status.ConsecutiveFailures >= s.status.FailureThreshold {
			s.status.Healthy = false
			if !s.alerted {
				notifyEvent = "canary_threshold_breached"
				if s.cfg.WebhookURL == "" {
					s.alerted = true
				}
			}
		}
		if err != nil {
			s.status.LastMessage = fmt.Sprintf("Probe error: %v", err)
		} else if !run.GatePassed && len(run.Defects) == 0 {
			s.status.LastMessage = fmt.Sprintf("Gate blocked regression (trace=%s)", run.TraceID)
		} else {
			s.status.LastMessage = fmt.Sprintf("Probe failed (%d defects, trace=%s)", len(run.Defects), run.TraceID)
		}
	}
	curStatus := s.status
	s.mu.Unlock()

	if s.metrics != nil {
		s.metrics.CanaryConsecutiveFailures.Set(float64(curStatus.ConsecutiveFailures))
	}
	if s.broker != nil {
		s.broker.Publish("canary-tick", curStatus.LastRunID)
	}
	if notifyEvent != "" && s.cfg.WebhookURL != "" {
		if wErr := s.sendSignedWebhook(ctx, notifyEvent, curStatus); wErr != nil {
			log.Printf("canary webhook delivery failed (%s): %v", notifyEvent, wErr)
		} else {
			s.mu.Lock()
			if notifyEvent == "canary_threshold_breached" {
				s.alerted = true
			} else if notifyEvent == "canary_recovered" {
				s.alerted = false
			}
			s.mu.Unlock()
		}
	}
	return run, err
}

func (s *Scheduler) Start(ctx context.Context) {
	// Brief startup grace period so sibling containers finish booting
	select {
	case <-ctx.Done():
		return
	case <-time.After(4 * time.Second):
	}
	_, _ = s.RunOnce(ctx)

	ticker := time.NewTicker(s.cfg.CanaryInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_, _ = s.RunOnce(ctx)
		}
	}
}

func (s *Scheduler) sendSignedWebhook(ctx context.Context, eventType string, st models.CanaryStatus) error {
	if strings.TrimSpace(s.cfg.WebhookSecret) == "" {
		return fmt.Errorf("WEBHOOK_SECRET is required to send signed webhook alerts")
	}
	payload := map[string]any{
		"event":                eventType,
		"timestamp":            time.Now().UTC().Format(time.RFC3339),
		"consecutive_failures": st.ConsecutiveFailures,
		"failure_threshold":    st.FailureThreshold,
		"healthy":              st.Healthy,
		"last_run_id":          st.LastRunID,
		"last_trace_id":        st.LastTraceID,
		"message":              st.LastMessage,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	sig := SignPayload(raw, s.cfg.WebhookSecret)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.WebhookURL, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-GhostUser-Signature", sig)
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func SignPayload(body []byte, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func VerifySignature(body []byte, secret, headerVal string) bool {
	if strings.TrimSpace(secret) == "" {
		return false
	}
	expected := SignPayload(body, secret)
	return hmac.Equal([]byte(expected), []byte(headerVal))
}
