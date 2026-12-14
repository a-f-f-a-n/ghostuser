package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/ghostuser/control-plane/internal/remediation"
)

var errInvalidArgs = errors.New("invalid CLI arguments")

func remEnvOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func remEnvInt(key string, fallback int) int {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return fallback
}

func remEnvFloat(key string, fallback float64) float64 {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil {
			return f
		}
	}
	return fallback
}

func runRemediate(args []string) error {
	fs := flag.NewFlagSet("remediate", flag.ContinueOnError)

	statusOnly := fs.Bool("status", false, "Inspect remediation circuit breaker status and exit")
	resetBreaker := fs.Bool("reset-breaker", false, "Reset remediation circuit breaker state to closed and exit")
	dryRun := fs.Bool("dry-run", false, "Simulate remediation flow and print signed webhook preview without mutating containers")
	force := fs.Bool("force", false, "Bypass an open circuit breaker check")
	bypass := fs.Bool("bypass-circuit-breaker", false, "Alias of --force")
	resetDemoChaos := fs.Bool("reset-demo-chaos", false, "Reset demo-target chaos flags after restart before verifying recovery")

	target := fs.String("target", remEnvOr("REMEDIATION_TARGET", "demo-target"), "Logical target identifier for circuit breaker tracking")
	targetURL := fs.String("target-url", remEnvOr("TARGET_URL", "http://127.0.0.1:3000"), "Target base URL")
	targetContainer := fs.String("target-container", remEnvOr("TARGET_CONTAINER", "ghostuser-demo-target-1"), "Target Docker container name")
	controlPlaneURL := fs.String("control-plane", remEnvOr("CONTROL_PLANE_URL", "http://127.0.0.1:8080"), "Control plane base URL")
	failureThreshold := fs.Int("failure-threshold", remEnvInt("FAILURE_THRESHOLD", 3), "Consecutive canary failures required before remediating")
	webhookURL := fs.String("webhook-url", remEnvOr("WEBHOOK_URL", ""), "Signed webhook receiver URL (defaults to <control-plane>/api/v1/webhook/test-receiver)")
	webhookSecret := fs.String("webhook-secret", remEnvOr("WEBHOOK_SECRET", "ghostuser-sre-webhook-secret-2026"), "HMAC-SHA256 webhook signing secret")
	apiKey := fs.String("api-key", remEnvOr("CONTROL_PLANE_API_KEY", ""), "Control plane API key")
	rollbackImage := fs.String("rollback-image", remEnvOr("ROLLBACK_IMAGE", ""), "Optional container image tag to roll back to instead of restarting")
	diagnosticsScript := fs.String("diagnostics-script", "./runbooks/capture_diagnostics.sh", "Path to diagnostics bundle capture script")
	stateFile := fs.String("state-file", remEnvOr("CIRCUIT_BREAKER_STATE_FILE", ""), "Optional local circuit breaker JSON file instead of Control Plane API")
	maxFailures := fs.Int("max-failures", remEnvInt("CIRCUIT_BREAKER_MAX_FAILURES", 3), "Circuit breaker failure threshold before opening")
	windowSeconds := fs.Float64("window-seconds", remEnvFloat("CIRCUIT_BREAKER_WINDOW_SECONDS", 900.0), "Circuit breaker sliding failure window in seconds")
	cooldownSeconds := fs.Float64("cooldown-seconds", remEnvFloat("CIRCUIT_BREAKER_COOLDOWN_SECONDS", 300.0), "Circuit breaker cooldown period in seconds")
	verifyAttempts := fs.Int("verify-attempts", remEnvInt("REMEDIATION_VERIFY_ATTEMPTS", 2), "Number of canary verification probes after remediation")
	verifyDelaySeconds := fs.Float64("verify-delay", remEnvFloat("REMEDIATION_VERIFY_DELAY_SECONDS", 2.0), "Delay in seconds between recovery verification probes")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return fmt.Errorf("%w: %v", errInvalidArgs, err)
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("%w: unexpected positional arguments %v", errInvalidArgs, fs.Args())
	}

	policy := remediation.Policy{
		MaxFailures: *maxFailures,
		Window:      time.Duration(*windowSeconds * float64(time.Second)),
		Cooldown:    time.Duration(*cooldownSeconds * float64(time.Second)),
	}
	if err := remediation.ValidatePolicy(policy); err != nil {
		return fmt.Errorf("%w: %v", errInvalidArgs, err)
	}
	if *failureThreshold < 1 {
		return fmt.Errorf("%w: --failure-threshold must be >= 1", errInvalidArgs)
	}
	if *verifyAttempts < 1 {
		return fmt.Errorf("%w: --verify-attempts must be >= 1", errInvalidArgs)
	}
	if *verifyDelaySeconds < 0 {
		return fmt.Errorf("%w: --verify-delay must be >= 0", errInvalidArgs)
	}

	opts := remediation.Options{
		ControlPlaneURL:   *controlPlaneURL,
		TargetURL:         *targetURL,
		Target:            *target,
		TargetContainer:   *targetContainer,
		FailureThreshold:  *failureThreshold,
		WebhookURL:        *webhookURL,
		WebhookSecret:     *webhookSecret,
		APIKey:            *apiKey,
		RollbackImage:     *rollbackImage,
		BindAddr:          remEnvOr("GHOSTUSER_BIND_ADDR", "127.0.0.1"),
		OTLPEndpoint:      remEnvOr("OTEL_EXPORTER_OTLP_ENDPOINT", "http://otel-collector:4318"),
		DiagnosticsScript: *diagnosticsScript,
		StateFile:         *stateFile,
		Policy:            policy,
		DryRun:            *dryRun,
		Force:             *force || *bypass,
		ResetDemoChaos:    *resetDemoChaos,
		VerifyAttempts:    *verifyAttempts,
		VerifyDelay:       time.Duration(*verifyDelaySeconds * float64(time.Second)),
	}

	rem := remediation.NewRemediator(opts)
	ctx := context.Background()

	if *resetBreaker {
		view, err := rem.ResetBreaker(ctx)
		if err != nil {
			return err
		}
		raw, _ := json.MarshalIndent(view, "", "  ")
		fmt.Println(string(raw))
		return nil
	}
	if *statusOnly {
		view, err := rem.GetBreakerStatus(ctx)
		if err != nil {
			return err
		}
		raw, _ := json.MarshalIndent(view, "", "  ")
		fmt.Println(string(raw))
		return nil
	}

	_, err := rem.Run(ctx)
	return err
}
