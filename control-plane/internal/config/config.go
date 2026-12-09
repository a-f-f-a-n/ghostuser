package config

import (
	"os"
	"strconv"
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
	ControlPlaneURL         string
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
	return Config{
		ListenAddr:             getEnv("LISTEN_ADDR", ":8080"),
		DatabaseURL:            os.Getenv("DATABASE_URL"),
		TargetURL:              getEnv("TARGET_URL", "http://demo-target:3000"),
		PersonasURL:            getEnv("PERSONAS_URL", "http://personas-runner:8091"),
		APISuiteURL:            getEnv("API_SUITE_URL", "http://api-fuzzer:8092"),
		ArtifactsDir:           getEnv("ARTIFACTS_DIR", "/data/artifacts"),
		OTLPEndpoint:           os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT"),
		JaegerUIURL:            getEnv("JAEGER_UI_URL", "http://localhost:16686"),
		CanaryEnabled:          getEnv("CANARY_ENABLED", "false") == "true",
		CanaryInterval:         interval,
		CanaryFailureThreshold: threshold,
		WebhookURL:             os.Getenv("WEBHOOK_URL"),
		WebhookSecret:          getEnv("WEBHOOK_SECRET", "ghostuser-sre-webhook-secret-2026"),
		ControlPlaneURL:        getEnv("CONTROL_PLANE_URL", "http://control-plane:8080"),
	}
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
