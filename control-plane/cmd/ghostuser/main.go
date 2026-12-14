package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ghostuser/control-plane/internal/canary"
	"github.com/ghostuser/control-plane/internal/config"
	"github.com/ghostuser/control-plane/internal/db"
	"github.com/ghostuser/control-plane/internal/models"
	"github.com/ghostuser/control-plane/internal/orchestrator"
	"github.com/ghostuser/control-plane/internal/remediation"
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
	case "remediate":
		if err := runRemediate(args); err != nil {
			log.Printf("ghostuser remediate failed: %v", err)
			switch {
			case errors.Is(err, remediation.ErrCircuitOpen):
				os.Exit(3)
			case errors.Is(err, errInvalidArgs):
				os.Exit(2)
			default:
				os.Exit(1)
			}
		}
	default:
		log.Fatalf("unknown subcommand %q (expected serve | canary | gate | replay | remediate)", sub)
	}
}

func runServe() {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	cfg := config.Load()
	shutdownOTel, err := telemetry.InitOTel(ctx, "ghostuser-control-plane", cfg.OTLPEndpoint)
	if err != nil {
		log.Printf("otel init warning (continuing without OTLP exporter): %v", err)
	}
	if shutdownOTel != nil {
		defer func() {
			shCtx, shCancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer shCancel()
			_ = shutdownOTel(shCtx)
		}()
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

	if reaped, err := store.ReapStaleRuns(ctx, "interrupted by control-plane restart"); err != nil {
		log.Printf("warning: failed to reap stale running runs on startup: %v", err)
	} else if reaped > 0 {
		log.Printf("reaped %d stale running run(s) left over from prior shutdown", reaped)
	}

	_ = os.MkdirAll(cfg.ArtifactsDir, 0o755)
	metrics := telemetry.NewMetrics()
	broker := sse.NewBroker()
	orch := orchestrator.New(cfg, store, metrics, broker)
	sched := canary.NewScheduler(cfg, orch, metrics, broker)

	var wg sync.WaitGroup
	if cfg.CanaryEnabled {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sched.Start(ctx)
		}()
		log.Printf("embedded canary scheduler enabled (interval=%s, threshold=%d)", cfg.CanaryInterval, cfg.CanaryFailureThreshold)
	}

	srv := web.NewServer(cfg, store, orch, sched, metrics, broker)
	// Do NOT set WriteTimeout because /events SSE streams must stay open indefinitely.
	httpSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		<-ctx.Done()
		broker.Close()
		shCtx, shCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer shCancel()
		if err := httpSrv.Shutdown(shCtx); err != nil {
			log.Printf("http server shutdown warning: %v", err)
		}
		wg.Wait()
	}()

	log.Printf("ghostuser control plane listening on %s", cfg.ListenAddr)
	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		cancel()
		<-shutdownDone
		log.Fatalf("http server error: %v", err)
	}
	<-shutdownDone
}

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
	if strings.TrimSpace(*personasPath) == "" && strings.TrimSpace(*apiPath) == "" {
		return fmt.Errorf("at least one of --personas-report or --api-report is required")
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

	var baselines []models.BaselineMetric
	if *baselinePath != "" {
		rawBase, err := os.ReadFile(*baselinePath)
		if err != nil {
			return fmt.Errorf("read baseline %s: %w", *baselinePath, err)
		}
		if err := json.Unmarshal(rawBase, &baselines); err != nil {
			return fmt.Errorf("parse baseline %s: %w", *baselinePath, err)
		}
	}

	run.GateReport = triage.EvaluateGate(&run, baselines)
	run.GatePassed = run.GateReport.Passed
	hasFailedStep := false
	for _, st := range allSteps {
		if st.Status == "failed" {
			hasFailedStep = true
			break
		}
	}
	if len(run.Defects) == 0 && run.GatePassed && !hasFailedStep {
		run.Status = "passed"
	} else {
		run.Status = "failed"
	}

	if *exportBaseline != "" {
		if err := triage.ValidateRunForBaseline(run); err != nil {
			return fmt.Errorf("cannot export baseline: %w", err)
		}
		exported := triage.BuildBaselinesFromRun(run, "main")
		bBytes, err := json.MarshalIndent(exported, "", "  ")
		if err != nil {
			return fmt.Errorf("marshal exported baseline: %w", err)
		}
		if err := os.MkdirAll(filepath.Dir(*exportBaseline), 0o755); err != nil {
			return fmt.Errorf("create baseline dir: %w", err)
		}
		if err := os.WriteFile(*exportBaseline, bBytes, 0o644); err != nil {
			return fmt.Errorf("write exported baseline: %w", err)
		}
	}

	md := triage.RenderMarkdownReport(run, *jaegerURL)
	if *mdOut != "" {
		if err := os.MkdirAll(filepath.Dir(*mdOut), 0o755); err != nil {
			return fmt.Errorf("create markdown dir: %w", err)
		}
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
		if err := os.MkdirAll(filepath.Dir(*planOut), 0o755); err != nil {
			return fmt.Errorf("create test plan dir: %w", err)
		}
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

func doTargetJSONRequest(client *http.Client, method, endpoint string, body []byte) error {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, endpoint, reader)
	if err != nil {
		return fmt.Errorf("%s %s: %w", method, endpoint, err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("%s %s: %w", method, endpoint, err)
	}
	defer resp.Body.Close()
	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%s %s returned HTTP %d: %s", method, endpoint, resp.StatusCode, string(respBytes))
	}
	return nil
}

type replayExpectations struct {
	HasExpectedDefectsField bool
	ExpectedFingerprints    []string
	ExpectedCategories      []string
	ExpectedActions         []string
	ExpectedStatus          string
}

func extractReplayExpectations(manifest map[string]any) replayExpectations {
	var exp replayExpectations
	fpSeen := make(map[string]bool)
	catSeen := make(map[string]bool)

	if rawDefects, ok := manifest["expected_defects"]; ok {
		if list, isList := rawDefects.([]any); isList {
			exp.HasExpectedDefectsField = true
			for _, item := range list {
				m, ok := item.(map[string]any)
				if !ok {
					continue
				}
				df := models.DefectFinding{
					Code:       stringField(m, "code"),
					Persona:    stringField(m, "persona"),
					Category:   stringField(m, "category"),
					Severity:   stringField(m, "severity"),
					Title:      stringField(m, "title"),
					Endpoint:   stringField(m, "endpoint"),
					Selector:   stringField(m, "selector"),
					StackTrace: stringField(m, "stack_trace"),
				}
				fp := triage.ComputeFingerprint(df)
				if !fpSeen[fp] {
					fpSeen[fp] = true
					exp.ExpectedFingerprints = append(exp.ExpectedFingerprints, fp)
				}
				cat := strings.ToLower(strings.TrimSpace(df.Category))
				if cat != "" && !catSeen[cat] {
					catSeen[cat] = true
					exp.ExpectedCategories = append(exp.ExpectedCategories, cat)
				}
			}
		}
	}
	sort.Strings(exp.ExpectedFingerprints)
	sort.Strings(exp.ExpectedCategories)

	anyActionFailed := false
	if rawActions, ok := manifest["browser_actions"].([]any); ok {
		for _, item := range rawActions {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if stepName := stringField(m, "step_name"); stepName != "" {
				exp.ExpectedActions = append(exp.ExpectedActions, stepName)
			}
			if strings.EqualFold(stringField(m, "status"), "failed") {
				anyActionFailed = true
			}
		}
	}

	if len(exp.ExpectedFingerprints) > 0 || anyActionFailed {
		exp.ExpectedStatus = "failed"
	} else {
		exp.ExpectedStatus = "passed"
	}
	return exp
}

func stringField(m map[string]any, key string) string {
	v, _ := m[key].(string)
	return v
}

func getTargetJSON(client *http.Client, endpoint string) (map[string]any, error) {
	resp, err := client.Get(endpoint)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var out map[string]any
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return nil, err
	}
	return out, nil
}

func checkEnvironmentMatch(client *http.Client, targetURL string, manifest map[string]any) bool {
	if appVer, ok := manifest["application_version"].(map[string]any); ok {
		expService := strings.TrimSpace(stringField(appVer, "service"))
		expVersion := strings.TrimSpace(stringField(appVer, "version"))
		needService := expService != "" && expService != "unknown"
		needVersion := expVersion != "" && expVersion != "unknown"
		if needService || needVersion {
			health, err := getTargetJSON(client, targetURL+"/api/health")
			if err != nil {
				return false
			}
			if needService && strings.TrimSpace(stringField(health, "service")) != expService {
				return false
			}
			if needVersion && strings.TrimSpace(stringField(health, "version")) != expVersion {
				return false
			}
		}
	}

	if initState, ok := manifest["initial_test_state"].(map[string]any); ok {
		if chaosFlags, ok := initState["chaos_flags"].(map[string]any); ok && len(chaosFlags) > 0 {
			liveFlags, err := getTargetJSON(client, targetURL+"/api/chaos/flags")
			if err != nil {
				return false
			}
			for k, v := range chaosFlags {
				expBool, okExp := v.(bool)
				liveBool, okLive := liveFlags[k].(bool)
				if !okExp || !okLive || liveBool != expBool {
					return false
				}
			}
		}
	}
	return true
}

func runReplay(args []string) error {
	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	runID := fs.String("run-id", "", "Run ID whose failure should be replayed (e.g., run-123)")
	persona := fs.String("persona", "", "Persona name to replay (e.g., subway-tunnel)")
	artifactsDir := fs.String("artifacts-dir", os.Getenv("ARTIFACTS_DIR"), "Artifacts root directory")
	targetOverride := fs.String("target", "", "Optional target URL override")
	personasURL := fs.String("personas-url", os.Getenv("PERSONAS_URL"), "Personas runner base URL")
	restoreChaos := fs.Bool("restore-chaos", true, "Reset target test data and restore captured chaos flags before replay")
	verify := fs.Bool("verify", false, "Verify replay fidelity against manifest expectations and exit non-zero below --min-success-rate")
	iterations := fs.Int("iterations", 1, "Number of replay iterations to execute")
	minSuccessRate := fs.Float64("min-success-rate", 1.0, "Minimum replay success rate [0.0-1.0] required when --verify is enabled")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*runID) == "" || strings.TrimSpace(*persona) == "" {
		return fmt.Errorf("both --run-id and --persona are required")
	}
	if *iterations < 1 {
		return fmt.Errorf("--iterations must be >= 1, got %d", *iterations)
	}
	if math.IsNaN(*minSuccessRate) || *minSuccessRate < 0 || *minSuccessRate > 1 {
		return fmt.Errorf("--min-success-rate must be between 0.0 and 1.0, got %v", *minSuccessRate)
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
	parsedTarget, err := url.Parse(targetURL)
	if err != nil || (parsedTarget.Scheme != "http" && parsedTarget.Scheme != "https") || parsedTarget.Host == "" {
		return fmt.Errorf("invalid target URL %q", targetURL)
	}

	exp := extractReplayExpectations(manifest)
	schemaVersion := stringField(manifest, "schema_version")
	if schemaVersion == "" {
		schemaVersion = "1.0"
	}

	client := &http.Client{Timeout: 120 * time.Second}
	endpoint := strings.TrimRight(*personasURL, "/") + "/run"
	baseUnix := time.Now().UTC().Unix()

	var (
		lastParsed      models.PersonasRunnerResponse
		lastReplayRunID string
		perIteration    = make([]map[string]any, 0, *iterations)
		reproducedCount = 0
		exactFPMatches  = 0
		behavioralHits  = 0
		actionHits      = 0
		envHits         = 0
	)

	for i := 1; i <= *iterations; i++ {
		if *restoreChaos {
			// Always reset chaos flags first so partial/clean manifests do not inherit stale flags
			if err := doTargetJSONRequest(client, http.MethodPost, targetURL+"/api/chaos/reset", nil); err != nil {
				return fmt.Errorf("reset target chaos flags: %w", err)
			}
			if err := doTargetJSONRequest(client, http.MethodPost, targetURL+"/api/reset-data", nil); err != nil {
				return fmt.Errorf("reset target test data: %w", err)
			}
			if initState, ok := manifest["initial_test_state"].(map[string]any); ok {
				if chaosFlags, ok := initState["chaos_flags"].(map[string]any); ok && len(chaosFlags) > 0 {
					cBytes, err := json.Marshal(chaosFlags)
					if err != nil {
						return fmt.Errorf("marshal chaos_flags: %w", err)
					}
					if err := doTargetJSONRequest(client, http.MethodPut, targetURL+"/api/chaos/flags", cBytes); err != nil {
						return fmt.Errorf("restore chaos flags: %w", err)
					}
				}
			}
		}

		envMatch := checkEnvironmentMatch(client, targetURL, manifest)

		var iterRunID string
		if *iterations == 1 {
			iterRunID = fmt.Sprintf("replay-%s-%d", sanitizeArtifactSegment(*runID), baseUnix)
		} else {
			iterRunID = fmt.Sprintf("replay-%s-%d-%d", sanitizeArtifactSegment(*runID), baseUnix, i)
		}

		reqBody := map[string]any{
			"run_id":          iterRunID,
			"target_url":      targetURL,
			"personas":        []string{*persona},
			"artifacts_dir":   *artifactsDir,
			"seed":            manifest["random_seed"],
			"record_replay":   true,
			"replay_manifest": manifest,
		}
		if envMap, ok := manifest["environment"].(map[string]any); ok {
			if modeVal, ok := envMap["mode"].(string); ok && modeVal != "" {
				reqBody["mode"] = modeVal
			}
		}
		if tp, ok := manifest["traceparent"].(string); ok && tp != "" {
			reqBody["traceparent"] = tp
		}

		payloadBytes, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}

		resp, err := client.Post(endpoint, "application/json", bytes.NewReader(payloadBytes))
		if err != nil {
			return fmt.Errorf("call personas runner %s: %w", endpoint, err)
		}
		respBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		resp.Body.Close()
		if readErr != nil {
			return readErr
		}
		if resp.StatusCode >= 300 {
			return fmt.Errorf("personas runner returned HTTP %d: %s", resp.StatusCode, string(respBytes))
		}

		var parsed models.PersonasRunnerResponse
		if err := json.Unmarshal(respBytes, &parsed); err != nil {
			return fmt.Errorf("parse replay response: %w", err)
		}

		lastParsed = parsed
		lastReplayRunID = iterRunID

		actualFPSet := make(map[string]bool)
		actualFPs := make([]string, 0)
		actualCatSet := make(map[string]bool)
		var actualActions []string
		for _, res := range parsed.Results {
			if len(actualActions) == 0 && (res.Persona == *persona || len(parsed.Results) == 1) {
				actualActions = make([]string, 0, len(res.Steps))
				for _, st := range res.Steps {
					if st.StepName != "" {
						actualActions = append(actualActions, st.StepName)
					}
				}
			}
			for _, d := range res.Defects {
				fp := d.Fingerprint
				if fp == "" {
					fp = triage.ComputeFingerprint(d)
				}
				if !actualFPSet[fp] {
					actualFPSet[fp] = true
					actualFPs = append(actualFPs, fp)
				}
				if cat := strings.ToLower(strings.TrimSpace(d.Category)); cat != "" {
					actualCatSet[cat] = true
				}
			}
		}
		sort.Strings(actualFPs)

		missingFPs := make([]string, 0)
		for _, efp := range exp.ExpectedFingerprints {
			if !actualFPSet[efp] {
				missingFPs = append(missingFPs, efp)
			}
		}

		exactFPMatch := false
		if len(exp.ExpectedFingerprints) > 0 {
			exactFPMatch = len(missingFPs) == 0
		} else {
			exactFPMatch = len(actualFPSet) == 0 && parsed.Status == exp.ExpectedStatus
		}

		behavioralMatch := true
		if len(exp.ExpectedCategories) > 0 {
			for _, ec := range exp.ExpectedCategories {
				if !actualCatSet[ec] {
					behavioralMatch = false
					break
				}
			}
		} else {
			behavioralMatch = parsed.Status == exp.ExpectedStatus
		}

		actionMatch := true
		if len(exp.ExpectedActions) > 0 {
			actionMatch = slices.Equal(actualActions, exp.ExpectedActions)
		}

		reproduced := behavioralMatch
		if exp.HasExpectedDefectsField {
			reproduced = exactFPMatch
		}

		if reproduced {
			reproducedCount++
		}
		if exactFPMatch {
			exactFPMatches++
		}
		if behavioralMatch {
			behavioralHits++
		}
		if actionMatch {
			actionHits++
		}
		if envMatch {
			envHits++
		}

		perIteration = append(perIteration, map[string]any{
			"iteration":               i,
			"replay_run_id":           iterRunID,
			"status":                  parsed.Status,
			"trace_id":                parsed.TraceID,
			"duration_ms":             parsed.DurationMs,
			"exact_fingerprint_match": exactFPMatch,
			"behavioral_match":        behavioralMatch,
			"action_sequence_match":   actionMatch,
			"environment_match":       envMatch,
			"reproduced":              reproduced,
			"actual_fingerprints":     actualFPs,
			"missing_fingerprints":    missingFPs,
		})
	}

	summary := map[string]any{
		"schema_version":    schemaVersion,
		"original_run_id":   *runID,
		"replay_run_id":     lastReplayRunID,
		"persona":           *persona,
		"manifest_path":     manifestPath,
		"original_trace_id": manifest["trace_id"],
		"random_seed":       manifest["random_seed"],
		"replay_status":     lastParsed.Status,
		"replay_trace_id":   lastParsed.TraceID,
		"results":           lastParsed.Results,
	}

	totalFloat := float64(*iterations)
	replaySuccessRate := math.Round((float64(reproducedCount)/totalFloat)*10000) / 10000
	exactFPRate := math.Round((float64(exactFPMatches)/totalFloat)*10000) / 10000
	behavioralRate := math.Round((float64(behavioralHits)/totalFloat)*10000) / 10000
	actionRate := math.Round((float64(actionHits)/totalFloat)*10000) / 10000
	envRate := math.Round((float64(envHits)/totalFloat)*10000) / 10000

	if *verify || *iterations > 1 {
		summary["verification"] = map[string]any{
			"iterations":                *iterations,
			"has_expected_fingerprints": exp.HasExpectedDefectsField,
			"expected_fingerprints":     exp.ExpectedFingerprints,
			"expected_categories":       exp.ExpectedCategories,
			"reproduced_count":          reproducedCount,
			"exact_fingerprint_matches": exactFPMatches,
			"behavioral_matches":        behavioralHits,
			"action_sequence_matches":   actionHits,
			"environment_matches":       envHits,
			"replay_success_rate":       replaySuccessRate,
			"exact_fingerprint_rate":    exactFPRate,
			"behavioral_match_rate":     behavioralRate,
			"action_sequence_rate":      actionRate,
			"environment_match_rate":    envRate,
			"min_success_rate":          *minSuccessRate,
			"verified":                  replaySuccessRate >= *minSuccessRate,
			"per_iteration":             perIteration,
		}
	}

	out, _ := json.MarshalIndent(summary, "", "  ")
	fmt.Println(string(out))

	if *verify && replaySuccessRate < *minSuccessRate {
		return fmt.Errorf(
			"replay verification failed: replay_success_rate=%.4f < min_success_rate=%.4f (%d/%d reproduced)",
			replaySuccessRate, *minSuccessRate, reproducedCount, *iterations,
		)
	}
	return nil
}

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
