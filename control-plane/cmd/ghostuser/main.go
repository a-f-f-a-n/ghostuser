package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/ghostuser/control-plane/internal/canary"
	"github.com/ghostuser/control-plane/internal/config"
	"github.com/ghostuser/control-plane/internal/db"
	"github.com/ghostuser/control-plane/internal/models"
	"github.com/ghostuser/control-plane/internal/orchestrator"
	"github.com/ghostuser/control-plane/internal/sse"
	"github.com/ghostuser/control-plane/internal/telemetry"
	"github.com/ghostuser/control-plane/internal/triage"
	"github.com/ghostuser/control-plane/internal/web"
)

func main() {
	sub := "serve"
	args := os.Args[1:]
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		args = args[1:]
	}

	switch sub {
	case "serve":
		runServe()
	case "canary":
		runCanaryDaemon()
	case "gate":
		if err := runGate(args); err != nil {
			log.Printf("ghostuser gate failed: %v", err)
			os.Exit(1)
		}
	case "replay":
		if err := runReplay(args); err != nil {
			log.Printf("ghostuser replay failed: %v", err)
			os.Exit(1)
		}
	default:
		log.Fatalf("unknown subcommand %q (expected serve | canary | gate | replay)", sub)
	}
}

func runServe() {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	cfg := config.Load()
	shutdownOTel, err := telemetry.InitOTel(ctx, "ghostuser-control-plane", cfg.OTLPEndpoint)
	if err != nil {
		log.Printf("otel init warning (continuing without OTLP exporter): %v", err)
	} else {
		defer func() { _ = shutdownOTel(context.Background()) }()
	}

	var store db.Store
	if cfg.DatabaseURL != "" {
		pg, err := db.OpenPostgres(ctx, cfg.DatabaseURL)
		if err != nil {
			log.Fatalf("postgres init failed: %v", err)
		}
		store = pg
		log.Printf("connected to PostgreSQL 17 store")
	} else {
		store = db.NewMemoryStore()
		log.Printf("using in-memory store (DATABASE_URL unset)")
	}
	defer store.Close()

	_ = os.MkdirAll(cfg.ArtifactsDir, 0o755)
	metrics := telemetry.NewMetrics()
	broker := sse.NewBroker()
	orch := orchestrator.New(cfg, store, metrics, broker)
	sched := canary.NewScheduler(cfg, orch, metrics, broker)

	if cfg.CanaryEnabled {
		go sched.Start(ctx)
		log.Printf("embedded canary scheduler enabled (interval=%s, threshold=%d)", cfg.CanaryInterval, cfg.CanaryFailureThreshold)
	}

	srv := web.NewServer(cfg, store, orch, sched, metrics, broker)
	httpSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	go func() {
		<-ctx.Done()
		shCtx, shCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shCancel()
		_ = httpSrv.Shutdown(shCtx)
	}()

	log.Printf("ghostuser control plane listening on %s", cfg.ListenAddr)
	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("http server error: %v", err)
	}
}

func runCanaryDaemon() {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	cfg := config.Load()
	cpURL := strings.TrimRight(cfg.ControlPlaneURL, "/")
	client := &http.Client{Timeout: 120 * time.Second}

	log.Printf("ghostuser canary daemon starting (control_plane=%s, interval=%s)", cpURL, cfg.CanaryInterval)

	// Wait for Control Plane readiness
	for i := 0; i < 30; i++ {
		if ctx.Err() != nil {
			return
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, cpURL+"/healthz", nil)
		if resp, err := client.Do(req); err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		time.Sleep(1 * time.Second)
	}

	triggerProbe := func() {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, cpURL+"/api/v1/canary/probe", strings.NewReader("{}"))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			log.Printf("canary probe request failed: %v", err)
			return
		}
		defer resp.Body.Close()
		var out struct {
			Run    models.RunRecord    `json:"run"`
			Canary models.CanaryStatus `json:"canary"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&out); err == nil {
			log.Printf("canary probe run=%s status=%s gate_passed=%v consecutive_failures=%d trace_id=%s",
				out.Run.ID, out.Run.Status, out.Run.GatePassed, out.Canary.ConsecutiveFailures, out.Run.TraceID)
		} else {
			log.Printf("canary probe HTTP %d", resp.StatusCode)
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

func runGate(args []string) error {
	fs := flag.NewFlagSet("gate", flag.ContinueOnError)
	personasPath := fs.String("personas-report", "", "Path to Playwright personas JSON report")
	apiPath := fs.String("api-report", "", "Path to Python API fuzzer JSON report")
	baselinePath := fs.String("baseline", "", "Path to golden main baseline JSON file")
	branch := fs.String("branch", "pr-head", "Branch name")
	targetURL := fs.String("target", "http://localhost:3000", "Target URL")
	jaegerURL := fs.String("jaeger-url", "", "Jaeger UI URL for trace deep links")
	mdOut := fs.String("markdown-out", "triage-report.md", "Output path for Markdown PR triage report")
	planOut := fs.String("testplan-out", "qa-test-plan.md", "Output path for QA Test Plan Markdown")
	exportBaseline := fs.String("export-baseline", "", "Optional path to export run as golden baseline JSON")

	if err := fs.Parse(args); err != nil {
		return err
	}

	run := models.RunRecord{
		ID:        fmt.Sprintf("gate-%d", time.Now().UTC().Unix()),
		Branch:    *branch,
		Mode:      models.ModePRGate,
		TargetURL: *targetURL,
		CreatedAt: time.Now().UTC(),
	}

	var allSteps []models.StepResult
	var rawDefects []models.DefectFinding

	if *personasPath != "" {
		raw, err := os.ReadFile(*personasPath)
		if err != nil {
			return fmt.Errorf("read personas report: %w", err)
		}
		var prResp models.PersonasRunnerResponse
		if err := json.Unmarshal(raw, &prResp); err != nil {
			return fmt.Errorf("parse personas report: %w", err)
		}
		run.PersonaResults = prResp.Results
		run.TraceID = prResp.TraceID
		for _, pr := range prResp.Results {
			allSteps = append(allSteps, pr.Steps...)
			run.ConsoleErrors += pr.ConsoleErrors
			if pr.Vitals.LCPMs > run.LCPMs {
				run.LCPMs = pr.Vitals.LCPMs
			}
			if pr.Vitals.CLS > run.CLS {
				run.CLS = pr.Vitals.CLS
			}
			if pr.Vitals.INPMs > run.INPMs {
				run.INPMs = pr.Vitals.INPMs
			}
			rawDefects = append(rawDefects, pr.Defects...)
		}
		run.DurationMs += prResp.DurationMs
	}

	if *apiPath != "" {
		raw, err := os.ReadFile(*apiPath)
		if err != nil {
			return fmt.Errorf("read api report: %w", err)
		}
		var apiResp models.APISuiteResponse
		if err := json.Unmarshal(raw, &apiResp); err != nil {
			return fmt.Errorf("parse api report: %w", err)
		}
		run.APIResult = &apiResp
		run.SchemaDrift = apiResp.SchemaDriftCount
		if run.TraceID == "" {
			run.TraceID = apiResp.TraceID
		}
		if run.Traceparent == "" {
			run.Traceparent = apiResp.Traceparent
		}
		allSteps = append(allSteps, apiResp.Steps...)
		rawDefects = append(rawDefects, apiResp.Defects...)
		run.DurationMs += apiResp.DurationMs
	}

	run.Defects = triage.DeduplicateFindings(rawDefects)
	if run.Defects == nil {
		run.Defects = make([]models.DefectFinding, 0)
	}
	run.P95LatencyMs = triage.ComputeEndpointP95Ms(allSteps)
	if len(run.Defects) == 0 {
		run.Status = "passed"
	} else {
		run.Status = "failed"
	}

	var baselines []models.BaselineMetric
	if *baselinePath != "" {
		if rawBase, err := os.ReadFile(*baselinePath); err == nil {
			_ = json.Unmarshal(rawBase, &baselines)
		}
	}

	run.GateReport = triage.EvaluateGate(&run, baselines)
	run.GatePassed = run.GateReport.Passed

	if *exportBaseline != "" {
		exported := triage.BuildBaselinesFromRun(run, "main")
		if bBytes, err := json.MarshalIndent(exported, "", "  "); err == nil {
			_ = os.MkdirAll(filepath.Dir(*exportBaseline), 0o755)
			_ = os.WriteFile(*exportBaseline, bBytes, 0o644)
		}
	}

	md := triage.RenderMarkdownReport(run, *jaegerURL)
	if *mdOut != "" {
		_ = os.MkdirAll(filepath.Dir(*mdOut), 0o755)
		if err := os.WriteFile(*mdOut, []byte(md), 0o644); err != nil {
			return fmt.Errorf("write markdown report: %w", err)
		}
	}

	if *planOut != "" {
		var pb strings.Builder
		pb.WriteString("# GhostUser QA Test Plan\n\n")
		for _, item := range run.GateReport.TestPlan {
			pb.WriteString(fmt.Sprintf("- [ ] **[%s] %s** (`%s`): %s — _%s_\n",
				item.Priority, item.Area, item.Endpoint, item.Scenario, item.Verification))
		}
		_ = os.MkdirAll(filepath.Dir(*planOut), 0o755)
		if err := os.WriteFile(*planOut, []byte(pb.String()), 0o644); err != nil {
			return fmt.Errorf("write test plan: %w", err)
		}
	}

	summary, _ := json.Marshal(map[string]any{
		"run_id":       run.ID,
		"status":       run.Status,
		"gate_passed":  run.GatePassed,
		"defects":      len(run.Defects),
		"schema_drift": run.SchemaDrift,
		"p95_ms":       run.P95LatencyMs,
		"cls":          run.CLS,
		"reasons":      run.GateReport.Reasons,
	})
	fmt.Println(string(summary))

	if !run.GatePassed {
		return fmt.Errorf("PR gate blocked: %s", strings.Join(run.GateReport.Reasons, "; "))
	}
	return nil
}

func sanitizeArtifactSegment(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

func runReplay(args []string) error {
	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	runID := fs.String("run-id", "", "Run ID whose failure should be replayed (e.g., run-123)")
	persona := fs.String("persona", "", "Persona name to replay (e.g., subway-tunnel)")
	artifactsDir := fs.String("artifacts-dir", os.Getenv("ARTIFACTS_DIR"), "Artifacts root directory")
	targetOverride := fs.String("target", "", "Optional target URL override")
	personasURL := fs.String("personas-url", os.Getenv("PERSONAS_URL"), "Personas runner base URL")
	restoreChaos := fs.Bool("restore-chaos", true, "Reset target test data and restore captured chaos flags before replay")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*runID) == "" || strings.TrimSpace(*persona) == "" {
		return fmt.Errorf("both --run-id and --persona are required")
	}
	if strings.TrimSpace(*artifactsDir) == "" {
		*artifactsDir = "/data/artifacts"
	}
	if strings.TrimSpace(*personasURL) == "" {
		*personasURL = "http://127.0.0.1:8091"
	}

	manifestPath := filepath.Join(
		*artifactsDir,
		sanitizeArtifactSegment(*runID),
		sanitizeArtifactSegment(*persona)+"_replay.json",
	)
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return fmt.Errorf("read replay manifest %s: %w", manifestPath, err)
	}

	var manifest map[string]any
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return fmt.Errorf("parse replay manifest: %w", err)
	}

	targetURL := strings.TrimSpace(*targetOverride)
	if targetURL == "" {
		if tu, ok := manifest["target_url"].(string); ok && tu != "" {
			targetURL = tu
		} else {
			targetURL = "http://demo-target:3000"
		}
	}
	targetURL = strings.TrimRight(targetURL, "/")

	client := &http.Client{Timeout: 120 * time.Second}
	if *restoreChaos {
		resetReq, _ := http.NewRequest(http.MethodPost, targetURL+"/api/reset-data", nil)
		if resp, err := client.Do(resetReq); err == nil {
			_ = resp.Body.Close()
		}
		if initState, ok := manifest["initial_test_state"].(map[string]any); ok {
			if chaosFlags, ok := initState["chaos_flags"].(map[string]any); ok && len(chaosFlags) > 0 {
				if cBytes, err := json.Marshal(chaosFlags); err == nil {
					putReq, _ := http.NewRequest(http.MethodPut, targetURL+"/api/chaos/flags", bytes.NewReader(cBytes))
					putReq.Header.Set("Content-Type", "application/json")
					if resp, err := client.Do(putReq); err == nil {
						_ = resp.Body.Close()
					}
				}
			}
		}
	}

	replayRunID := fmt.Sprintf("replay-%s-%d", sanitizeArtifactSegment(*runID), time.Now().UTC().Unix())
	reqBody := map[string]any{
		"run_id":          replayRunID,
		"target_url":      targetURL,
		"personas":        []string{*persona},
		"artifacts_dir":   *artifactsDir,
		"seed":            manifest["random_seed"],
		"record_replay":   true,
		"replay_manifest": manifest,
	}
	payloadBytes, err := json.Marshal(reqBody)
	if err != nil {
		return err
	}

	endpoint := strings.TrimRight(*personasURL, "/") + "/run"
	resp, err := client.Post(endpoint, "application/json", bytes.NewReader(payloadBytes))
	if err != nil {
		return fmt.Errorf("call personas runner %s: %w", endpoint, err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		return fmt.Errorf("personas runner returned HTTP %d: %s", resp.StatusCode, string(respBytes))
	}

	var parsed models.PersonasRunnerResponse
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return fmt.Errorf("parse replay response: %w", err)
	}

	summary := map[string]any{
		"original_run_id":   *runID,
		"replay_run_id":     replayRunID,
		"persona":           *persona,
		"manifest_path":     manifestPath,
		"original_trace_id": manifest["trace_id"],
		"random_seed":       manifest["random_seed"],
		"replay_status":     parsed.Status,
		"replay_trace_id":   parsed.TraceID,
		"results":           parsed.Results,
	}
	out, _ := json.MarshalIndent(summary, "", "  ")
	fmt.Println(string(out))
	return nil
}
