package orchestrator

import (
	"bytes"
	"container/heap"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ghostuser/control-plane/internal/config"
	"github.com/ghostuser/control-plane/internal/db"
	"github.com/ghostuser/control-plane/internal/models"
	"github.com/ghostuser/control-plane/internal/sse"
	"github.com/ghostuser/control-plane/internal/telemetry"
	"github.com/ghostuser/control-plane/internal/triage"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
)

type Orchestrator struct {
	cfg           config.Config
	store         db.Store
	metrics       *telemetry.Metrics
	broker        *sse.Broker
	runnerClient  *http.Client
	controlClient *http.Client
	runMu         sync.Mutex
}

func New(cfg config.Config, store db.Store, metrics *telemetry.Metrics, broker *sse.Broker) *Orchestrator {
	transport := &http.Transport{
		MaxIdleConns:        50,
		MaxIdleConnsPerHost: 20,
		IdleConnTimeout:     60 * time.Second,
	}
	return &Orchestrator{
		cfg:           cfg,
		store:         store,
		metrics:       metrics,
		broker:        broker,
		runnerClient:  &http.Client{Timeout: 120 * time.Second, Transport: transport},
		controlClient: &http.Client{Timeout: 10 * time.Second, Transport: transport},
	}
}

type TriggerOptions struct {
	Branch   string
	Mode     models.RunMode
	Personas []string
}

func (o *Orchestrator) TriggerRun(ctx context.Context, opts TriggerOptions) (models.RunRecord, error) {
	o.runMu.Lock()
	defer o.runMu.Unlock()

	if opts.Branch == "" {
		opts.Branch = "main"
	}
	if opts.Mode == "" {
		opts.Mode = models.ModeFull
	}

	// Reset target test balances/orders cleanly before probe while keeping chaos flags intact
	resetReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(o.cfg.TargetURL, "/")+"/api/reset-data", nil)
	if rResp, rErr := o.controlClient.Do(resetReq); rErr == nil {
		rResp.Body.Close()
	}

	runID := fmt.Sprintf("run-%d", time.Now().UTC().UnixNano()/1e6)
	spanCtx, span, traceID, tp := telemetry.StartRunSpan(ctx, fmt.Sprintf("ghostuser.%s", opts.Mode))
	defer span.End()

	span.SetAttributes(
		attribute.String("ghostuser.run_id", runID),
		attribute.String("ghostuser.mode", string(opts.Mode)),
		attribute.String("ghostuser.branch", opts.Branch),
	)

	start := time.Now().UTC()
	run := models.RunRecord{
		ID:          runID,
		Branch:      opts.Branch,
		Mode:        opts.Mode,
		TargetURL:   o.cfg.TargetURL,
		Status:      "running",
		TraceID:     traceID,
		Traceparent: tp,
		CreatedAt:   start,
	}
	_ = o.store.SaveRun(spanCtx, run)
	if o.broker != nil {
		o.broker.Publish("run-started", runID)
	}

	// Execute Personas Runner then API Fuzzer sequentially under runMu so balance assertions never collide
	type pOut struct {
		res models.PersonasRunnerResponse
		err error
	}
	type aOut struct {
		res models.APISuiteResponse
		err error
	}

	var pResult pOut
	if o.cfg.PersonasURL == "" {
		pResult = pOut{err: fmt.Errorf("PERSONAS_URL not configured")}
	} else {
		pResult.res, pResult.err = o.callPersonasRunner(spanCtx, runID, tp, opts)
	}

	var aResult aOut
	if o.cfg.APISuiteURL == "" {
		aResult = aOut{err: fmt.Errorf("API_SUITE_URL not configured")}
	} else {
		aResult.res, aResult.err = o.callAPIFuzzer(spanCtx, runID, tp)
	}

	var allSteps []models.StepResult
	var rawDefects []models.DefectFinding

	if pResult.err != nil {
		rawDefects = append(rawDefects, models.DefectFinding{
			RunID:       runID,
			Persona:     "personas-runner",
			Category:    "reliability",
			Severity:    "critical",
			Title:       "Playwright personas runner unreachable or failed",
			Description: pResult.err.Error(),
			Endpoint:    o.cfg.PersonasURL,
			StackTrace:  pResult.err.Error(),
			TraceID:     traceID,
			Traceparent: tp,
		})
	} else {
		run.PersonaResults = pResult.res.Results
		for _, pr := range pResult.res.Results {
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
			for _, d := range pr.Defects {
				d.RunID = runID
				rawDefects = append(rawDefects, d)
			}
		}
	}

	if aResult.err != nil {
		rawDefects = append(rawDefects, models.DefectFinding{
			RunID:       runID,
			Persona:     "api-fuzzer",
			Category:    "reliability",
			Severity:    "critical",
			Title:       "Python OpenAPI fuzzer unreachable or failed",
			Description: aResult.err.Error(),
			Endpoint:    o.cfg.APISuiteURL,
			StackTrace:  aResult.err.Error(),
			TraceID:     traceID,
			Traceparent: tp,
		})
	} else {
		apiCopy := aResult.res
		run.APIResult = &apiCopy
		run.SchemaDrift += aResult.res.SchemaDriftCount
		allSteps = append(allSteps, aResult.res.Steps...)
		for _, d := range aResult.res.Defects {
			d.RunID = runID
			rawDefects = append(rawDefects, d)
		}
	}

	deduped := triage.DeduplicateFindings(rawDefects)
	if deduped == nil {
		deduped = make([]models.DefectFinding, 0)
	}
	run.Defects = deduped
	run.P95LatencyMs = triage.ComputeEndpointP95Ms(allSteps)
	run.DurationMs = time.Since(start).Milliseconds()

	baselines, _ := o.store.ListBaselines(spanCtx, "main")
	run.GateReport = triage.EvaluateGate(&run, baselines)
	run.GatePassed = run.GateReport.Passed
	if len(run.Defects) == 0 && pResult.err == nil && aResult.err == nil {
		run.Status = "passed"
	} else {
		run.Status = "failed"
	}
	now := time.Now().UTC()
	run.CompletedAt = &now

	// Upsert deduplicated defects into global defect table and refresh occurrences
	for i := range run.Defects {
		if saved, err := o.store.UpsertDefect(spanCtx, run.Defects[i]); err == nil {
			run.Defects[i].Occurrences = saved.Occurrences
			run.Defects[i].FirstSeenAt = saved.FirstSeenAt
			run.Defects[i].LastSeenAt = saved.LastSeenAt
		}
	}

	if err := o.store.SaveRun(spanCtx, run); err != nil {
		return run, err
	}
	o.PruneOldArtifacts(spanCtx)

	if o.metrics != nil {
		o.metrics.RecordRun(run)
	}
	if run.Status == "passed" && run.GatePassed {
		span.SetStatus(codes.Ok, "passed")
	} else {
		span.SetStatus(codes.Error, "defects or regression detected")
	}
	if o.broker != nil {
		o.broker.Publish("run-completed", run.ID)
	}

	return run, nil
}

type runDirEntry struct {
	name    string
	modTime time.Time
}

func runDirNewer(a, b runDirEntry) bool {
	if a.modTime.Equal(b.modTime) {
		return a.name > b.name
	}
	return a.modTime.After(b.modTime)
}

type runDirMinHeap []runDirEntry

func (h runDirMinHeap) Len() int           { return len(h) }
func (h runDirMinHeap) Less(i, j int) bool { return runDirNewer(h[j], h[i]) }
func (h runDirMinHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *runDirMinHeap) Push(x any)        { *h = append(*h, x.(runDirEntry)) }
func (h *runDirMinHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	*h = old[:n-1]
	return item
}

func (o *Orchestrator) PruneOldArtifacts(ctx context.Context) {
	if o.cfg.ArtifactsDir == "" || o.cfg.ArtifactsRetentionRuns <= 0 {
		return
	}
	entries, err := os.ReadDir(o.cfg.ArtifactsDir)
	if err != nil {
		return
	}
	pinned := make(map[string]bool)
	if baselines, err := o.store.ListBaselines(ctx, ""); err == nil {
		for _, b := range baselines {
			if b.SourceRunID != "" {
				pinned[b.SourceRunID] = true
			}
		}
	}

	keep := make(runDirMinHeap, 0, o.cfg.ArtifactsRetentionRuns)
	for _, entry := range entries {
		if !entry.IsDir() || !strings.HasPrefix(entry.Name(), "run-") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		cand := runDirEntry{name: entry.Name(), modTime: info.ModTime()}
		if len(keep) < o.cfg.ArtifactsRetentionRuns {
			heap.Push(&keep, cand)
			continue
		}
		if runDirNewer(cand, keep[0]) {
			evicted := keep[0]
			keep[0] = cand
			heap.Fix(&keep, 0)
			if !pinned[evicted.name] {
				_ = os.RemoveAll(filepath.Join(o.cfg.ArtifactsDir, evicted.name))
			}
		} else if !pinned[cand.name] {
			_ = os.RemoveAll(filepath.Join(o.cfg.ArtifactsDir, cand.name))
		}
	}
}

func (o *Orchestrator) PromoteBaseline(ctx context.Context, runID, branch string) ([]models.BaselineMetric, error) {
	if branch == "" {
		branch = "main"
	}
	run, err := o.store.GetRun(ctx, runID)
	if err != nil {
		return nil, err
	}
	baselines := triage.BuildBaselinesFromRun(run, branch)
	for _, b := range baselines {
		if err := o.store.SaveBaseline(ctx, b); err != nil {
			return nil, err
		}
	}
	if o.broker != nil {
		o.broker.Publish("baseline-promoted", runID)
	}
	return baselines, nil
}

func (o *Orchestrator) callPersonasRunner(
	ctx context.Context,
	runID, traceparent string,
	opts TriggerOptions,
) (models.PersonasRunnerResponse, error) {
	payload := map[string]any{
		"run_id":        runID,
		"target_url":    o.cfg.TargetURL,
		"traceparent":   traceparent,
		"mode":          string(opts.Mode),
		"artifacts_dir": o.cfg.ArtifactsDir,
	}
	if len(opts.Personas) > 0 {
		payload["personas"] = opts.Personas
	}
	var out models.PersonasRunnerResponse
	err := o.postJSON(ctx, strings.TrimRight(o.cfg.PersonasURL, "/")+"/run", traceparent, payload, &out)
	return out, err
}

func (o *Orchestrator) callAPIFuzzer(
	ctx context.Context,
	runID, traceparent string,
) (models.APISuiteResponse, error) {
	payload := map[string]any{
		"run_id":      runID,
		"target_url":  o.cfg.TargetURL,
		"traceparent": traceparent,
	}
	var out models.APISuiteResponse
	err := o.postJSON(ctx, strings.TrimRight(o.cfg.APISuiteURL, "/")+"/run", traceparent, payload, &out)
	return out, err
}

func (o *Orchestrator) postJSON(ctx context.Context, endpoint, traceparent string, body any, out any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if traceparent != "" {
		req.Header.Set("traceparent", traceparent)
	}
	resp, err := o.runnerClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		return fmt.Errorf("runner returned HTTP %d: %s", resp.StatusCode, string(respBytes))
	}
	return json.Unmarshal(respBytes, out)
}

func (o *Orchestrator) GetChaosFlags(ctx context.Context) (models.ChaosFlags, error) {
	var flags models.ChaosFlags
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(o.cfg.TargetURL, "/")+"/api/chaos/flags", nil)
	if err != nil {
		return flags, err
	}
	resp, err := o.controlClient.Do(req)
	if err != nil {
		return flags, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return flags, fmt.Errorf("target /api/chaos/flags HTTP %d", resp.StatusCode)
	}
	err = json.NewDecoder(resp.Body).Decode(&flags)
	return flags, err
}

func (o *Orchestrator) SetChaosFlags(ctx context.Context, patch map[string]bool) (models.ChaosFlags, error) {
	var flags models.ChaosFlags
	raw, err := json.Marshal(patch)
	if err != nil {
		return flags, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, strings.TrimRight(o.cfg.TargetURL, "/")+"/api/chaos/flags", bytes.NewReader(raw))
	if err != nil {
		return flags, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := o.controlClient.Do(req)
	if err != nil {
		return flags, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return flags, fmt.Errorf("target PUT /api/chaos/flags HTTP %d", resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(&flags); err != nil {
		return flags, err
	}
	if o.broker != nil {
		o.broker.Publish("chaos-updated", "updated")
	}
	return flags, nil
}

func (o *Orchestrator) ResetChaosFlags(ctx context.Context) (models.ChaosFlags, error) {
	var flags models.ChaosFlags
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(o.cfg.TargetURL, "/")+"/api/chaos/reset", nil)
	if err != nil {
		return flags, err
	}
	resp, err := o.controlClient.Do(req)
	if err != nil {
		return flags, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return flags, fmt.Errorf("target POST /api/chaos/reset HTTP %d", resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(&flags); err != nil {
		return flags, err
	}

	resetReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(o.cfg.TargetURL, "/")+"/api/reset-data", nil)
	if rResp, rErr := o.controlClient.Do(resetReq); rErr == nil {
		rResp.Body.Close()
	}
	if o.broker != nil {
		o.broker.Publish("chaos-updated", "reset")
	}
	return flags, nil
}
