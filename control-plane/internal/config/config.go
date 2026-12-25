package config

import (
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	ListenAddr              string
	DatabaseURL             string
	TargetURL               string
	PersonasURL             string
	APISuiteURL             string
	ArtifactsDir            string
	OTLPEndpoint            string
	JaegerUIURL             string
	CanaryEnabled           bool
	CanaryInterval          time.Duration
	CanaryFailureThreshold  int
	WebhookURL              string
	WebhookSecret           string
	APIKey                  string
	RunnerAPIKey            string
	ControlPlaneURL         string
	ArtifactsRetentionRuns  int
	AllowTargetResetData    bool
	StaleRunReapAfter       time.Duration
}

func Load() Config {
	interval, err := time.ParseDuration(getEnv("CANARY_INTERVAL", "60s"))
	if err != nil || interval <= 0 {
		interval = 60 * time.Second
	}
	threshold, err := strconv.Atoi(getEnv("CANARY_FAILURE_THRESHOLD", "3"))
	if err != nil || threshold <= 0 {
		threshold = 3
	}
	retention, err := strconv.Atoi(getEnv("ARTIFACTS_RETENTION_RUNS", "50"))
	if err != nil || retention <= 0 {
		retention = 50
	}
	var staleReapAfter time.Duration
	if rawReap := strings.TrimSpace(os.Getenv("STALE_RUN_REAP_AFTER")); rawReap != "" {
		if d, dErr := time.ParseDuration(rawReap); dErr == nil && d > 0 {
			staleReapAfter = d
		}
	}
	apiKey := os.Getenv("CONTROL_PLANE_API_KEY")
	return Config{
		ListenAddr:             getEnv("LISTEN_ADDR", ":8080"),
		DatabaseURL:            os.Getenv("DATABASE_URL"),
		TargetURL:              getEnv("TARGET_URL", "http://demo-target:3000"),
		PersonasURL:            getEnv("PERSONAS_URL", "http://personas-runner:8091"),
		APISuiteURL:            getEnv("API_SUITE_URL", "http://api-fuzzer:8092"),
		ArtifactsDir:           getEnv("ARTIFACTS_DIR", "/data/artifacts"),
		OTLPEndpoint:           os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT"),
		JaegerUIURL:            getEnv("JAEGER_UI_URL", "http://localhost:16686"),
		CanaryEnabled:          envBool("CANARY_ENABLED", false),
		CanaryInterval:         interval,
		CanaryFailureThreshold: threshold,
		WebhookURL:             os.Getenv("WEBHOOK_URL"),
		WebhookSecret:          os.Getenv("WEBHOOK_SECRET"),
		APIKey:                 apiKey,
		RunnerAPIKey:           getEnv("RUNNER_API_KEY", apiKey),
		ControlPlaneURL:        getEnv("CONTROL_PLANE_URL", "http://control-plane:8080"),
		ArtifactsRetentionRuns: retention,
		AllowTargetResetData:   envBool("ALLOW_TARGET_RESET_DATA", false),
		StaleRunReapAfter:      staleReapAfter,
	}
}

func envBool(key string, fallback bool) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	switch strings.ToLower(v) {
	case "true", "1", "yes":
		return true
	case "false", "0", "no":
		return false
	default:
		return fallback
	}
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
