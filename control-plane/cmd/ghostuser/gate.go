package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ghostuser/control-plane/internal/models"
	"github.com/ghostuser/control-plane/internal/triage"
)

func runGate(args []string) error {
	fs := flag.NewFlagSet("gate", flag.ContinueOnError)
	personasPath := fs.String("personas-report", "", "Path to Playwright personas JSON report")
	apiPath := fs.String("api-report", "", "Path to Python API fuzzer JSON report")
	baselinePath := fs.String("baseline", "", "Path to golden main baseline JSON file")
	baselineBranch := fs.String("baseline-branch", "main", "Expected branch in golden baseline JSON")
	allowEmptyBaseline := fs.Bool("allow-empty-baseline", false, "Allow empty [] baseline collection when bootstrapping a new target")
	branch := fs.String("branch", "pr-head", "Branch name")
	targetURL := fs.String("target", "http://localhost:3000", "Target URL")
	jaegerURL := fs.String("jaeger-url", "", "Jaeger UI URL for trace deep links")
	mdOut := fs.String("markdown-out", "triage-report.md", "Output path for Markdown PR triage report")
	planOut := fs.String("testplan-out", "qa-test-plan.md", "Output path for QA Test Plan Markdown")
	exportBaseline := fs.String("export-baseline", "", "Optional path to export run as golden baseline JSON")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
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
	var (
		hasPersonas             bool
		hasAPI                  bool
		personasAggregateFailed bool
		personasRunID           string
		personasTargetURL       string
		apiRunID                string
		apiTargetURL            string
	)

	if *personasPath != "" {
		raw, err := os.ReadFile(*personasPath)
		if err != nil {
			return fmt.Errorf("read personas report: %w", err)
		}
		var prResp models.PersonasRunnerResponse
		if err := json.Unmarshal(raw, &prResp); err != nil {
			return fmt.Errorf("parse personas report: %w", err)
		}
		if err := triage.ValidatePersonasReport(prResp); err != nil {
			return fmt.Errorf("invalid personas report: %w", err)
		}
		hasPersonas = true
		personasAggregateFailed = prResp.Status != "passed"
		personasRunID = strings.TrimSpace(prResp.RunID)
		personasTargetURL = strings.TrimRight(strings.TrimSpace(prResp.TargetURL), "/")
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
		if err := triage.ValidateAPISuiteReport(apiResp); err != nil {
			return fmt.Errorf("invalid api report: %w", err)
		}
		hasAPI = true
		apiRunID = strings.TrimSpace(apiResp.RunID)
		apiTargetURL = strings.TrimRight(strings.TrimSpace(apiResp.TargetURL), "/")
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

	if hasPersonas && hasAPI {
		if personasRunID != apiRunID {
			return fmt.Errorf("mismatched run_id between personas report (%q) and api report (%q)", personasRunID, apiRunID)
		}
		if personasTargetURL != apiTargetURL {
			return fmt.Errorf("mismatched target_url between personas report (%q) and api report (%q)", personasTargetURL, apiTargetURL)
		}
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
		trimmedBase := bytes.TrimSpace(rawBase)
		if len(trimmedBase) == 0 || bytes.Equal(trimmedBase, []byte("null")) {
			return fmt.Errorf("invalid baseline %s: must be a JSON array, not null or empty", *baselinePath)
		}
		if err := json.Unmarshal(trimmedBase, &baselines); err != nil {
			return fmt.Errorf("parse baseline %s: %w", *baselinePath, err)
		}
		if baselines == nil {
			return fmt.Errorf("invalid baseline %s: decoded nil baseline collection", *baselinePath)
		}
		expectedKeys := make([]string, 0, len(run.PersonaResults)+1)
		for _, pr := range run.PersonaResults {
			expectedKeys = append(expectedKeys, "persona:"+strings.TrimSpace(pr.Persona))
		}
		if run.APIResult != nil {
			expectedKeys = append(expectedKeys, "suite:api-fuzzer")
		}
		if !(*allowEmptyBaseline && len(baselines) == 0) {
			if err := triage.ValidateBaselines(baselines, expectedKeys, strings.TrimSpace(*baselineBranch)); err != nil {
				return fmt.Errorf("invalid baseline %s: %w", *baselinePath, err)
			}
			if err := triage.ValidateRunCoversBaselines(baselines, expectedKeys); err != nil {
				return fmt.Errorf("incomplete run coverage for baseline %s: %w", *baselinePath, err)
			}
		}
	}

	run.GateReport = triage.EvaluateGate(&run, baselines)
	if personasAggregateFailed {
		run.GateReport.Passed = false
		run.GateReport.Reasons = append(run.GateReport.Reasons, `personas report declared aggregate status "failed"`)
	}
	run.GatePassed = run.GateReport.Passed
	hasFailedComponent := personasAggregateFailed
	if run.APIResult != nil && run.APIResult.Status != "passed" {
		hasFailedComponent = true
	}
	for _, pr := range run.PersonaResults {
		if pr.Status != "passed" {
			hasFailedComponent = true
			break
		}
	}
	if !hasFailedComponent {
		for _, st := range allSteps {
			if st.Status != "passed" {
				hasFailedComponent = true
				break
			}
		}
	}
	if run.GatePassed && !hasFailedComponent && !triage.HasBlockingDefect(run.Defects) {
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
	if run.Status != "passed" {
		return fmt.Errorf("run failed with %d defect(s) (status=%q)", len(run.Defects), run.Status)
	}
	return nil
}
