package main

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/ghostuser/control-plane/internal/config"
	"github.com/ghostuser/control-plane/internal/models"
)

func runCanaryDaemon() {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	cfg := config.Load()
	cpURL := strings.TrimRight(cfg.ControlPlaneURL, "/")
	client := &http.Client{Timeout: 240 * time.Second}

	log.Printf("ghostuser canary daemon starting (control_plane=%s, interval=%s)", cpURL, cfg.CanaryInterval)

	// Wait for Control Plane readiness
	for i := 0; i < 30; i++ {
		if ctx.Err() != nil {
			return
		}
		if req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, cpURL+"/healthz", nil); reqErr == nil {
			if resp, err := client.Do(req); err == nil {
				resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					break
				}
			}
		}
		time.Sleep(1 * time.Second)
	}

	// Avoid duplicate scheduling when the Control Plane embedded scheduler is already enabled.
	if req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, cpURL+"/api/v1/canary/status", nil); reqErr == nil {
		if cfg.APIKey != "" {
			req.Header.Set("X-API-Key", cfg.APIKey)
		}
		if resp, err := client.Do(req); err == nil {
			var st models.CanaryStatus
			decErr := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&st)
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK && decErr == nil && st.Enabled {
				log.Printf("embedded canary scheduler is already enabled on control-plane; exiting standalone canary daemon cleanly")
				return
			}
		}
	}

	triggerProbe := func() {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, cpURL+"/api/v1/canary/probe", strings.NewReader("{}"))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		if cfg.APIKey != "" {
			req.Header.Set("X-API-Key", cfg.APIKey)
		}
		resp, err := client.Do(req)
		if err != nil {
			log.Printf("canary probe request failed: %v", err)
			return
		}
		defer resp.Body.Close()
		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		if readErr != nil {
			log.Printf("canary probe HTTP %d (read body failed: %v)", resp.StatusCode, readErr)
			return
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			log.Printf("canary probe failed with HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
			return
		}
		var out struct {
			Run    models.RunRecord    `json:"run"`
			Canary models.CanaryStatus `json:"canary"`
		}
		if err := json.Unmarshal(raw, &out); err == nil {
			log.Printf("canary probe run=%s status=%s gate_passed=%v consecutive_failures=%d trace_id=%s",
				out.Run.ID, out.Run.Status, out.Run.GatePassed, out.Canary.ConsecutiveFailures, out.Run.TraceID)
		} else {
			log.Printf("canary probe HTTP %d (invalid JSON response: %v)", resp.StatusCode, err)
		}
	}

	// Short startup delay for runner readiness, then run immediately and on schedule
	select {
	case <-ctx.Done():
		return
	case <-time.After(4 * time.Second):
	}
	triggerProbe()

	ticker := time.NewTicker(cfg.CanaryInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			triggerProbe()
		}
	}
}
