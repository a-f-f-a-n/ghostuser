package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/a-h/templ"

	"github.com/ghostuser/control-plane/internal/canary"
	"github.com/ghostuser/control-plane/internal/config"
	"github.com/ghostuser/control-plane/internal/db"
	"github.com/ghostuser/control-plane/internal/models"
	"github.com/ghostuser/control-plane/internal/orchestrator"
	"github.com/ghostuser/control-plane/internal/sse"
	"github.com/ghostuser/control-plane/internal/telemetry"
	"github.com/ghostuser/control-plane/internal/triage"
	"github.com/ghostuser/control-plane/templates"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

type Server struct {
	cfg     config.Config
	store   db.Store
	orch    *orchestrator.Orchestrator
	canary  *canary.Scheduler
	metrics *telemetry.Metrics
	broker  *sse.Broker

	webhookMu       sync.Mutex
	webhookMessages []map[string]any
}

func NewServer(
	cfg config.Config,
	store db.Store,
	orch *orchestrator.Orchestrator,
	sched *canary.Scheduler,
	metrics *telemetry.Metrics,
	broker *sse.Broker,
) *Server {
	return &Server{
		cfg:             cfg,
		store:           store,
		orch:            orch,
		canary:          sched,
		metrics:         metrics,
		broker:          broker,
		webhookMessages: make([]map[string]any, 0),
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	staticSub, _ := fs.Sub(StaticFS, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(staticSub))))
	mux.HandleFunc("GET /artifacts/{runID}/{file}", s.handleServeArtifact)

	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.Handle("GET /metrics", promhttp.HandlerFor(s.metrics.Registry, promhttp.HandlerOpts{}))
	mux.Handle("GET /events", s.broker)

	// HTML UI & HTMX Partials
	mux.HandleFunc("GET /{$}", s.handleDashboard)
	mux.HandleFunc("GET /runs/{id}", s.handleRunDetail)
	mux.HandleFunc("GET /partials/overview", s.handleOverviewPartial)
	mux.HandleFunc("GET /partials/chaos", s.handleChaosPartial)
	mux.HandleFunc("POST /partials/chaos/toggle", s.handleChaosTogglePartial)
	mux.HandleFunc("POST /partials/chaos/reset", s.handleChaosResetPartial)
	mux.HandleFunc("GET /partials/runs", s.handleRunsPartial)
	mux.HandleFunc("POST /partials/runs/trigger", s.handleTriggerRunPartial)
	mux.HandleFunc("POST /partials/canary/probe", s.handleCanaryProbePartial)
	mux.HandleFunc("GET /partials/defects", s.handleDefectsPartial)
	mux.HandleFunc("GET /partials/baselines", s.handleBaselinesPartial)
	mux.HandleFunc("POST /partials/baselines/promote", s.handlePromoteBaselinePartial)
	mux.HandleFunc("GET /partials/remediations", s.handleRemediationsPartial)

	// REST JSON / Markdown APIs
	mux.HandleFunc("GET /api/v1/runs", s.handleListRunsAPI)
	mux.HandleFunc("POST /api/v1/runs/trigger", s.handleTriggerRunAPI)
	mux.HandleFunc("GET /api/v1/runs/{id}", s.handleGetRunAPI)
	mux.HandleFunc("GET /api/v1/runs/{id}/report.md", s.handleGetRunMarkdownAPI)
	mux.HandleFunc("GET /api/v1/baselines", s.handleListBaselinesAPI)
	mux.HandleFunc("POST /api/v1/baselines/promote", s.handlePromoteBaselineAPI)
	mux.HandleFunc("GET /api/v1/defects", s.handleListDefectsAPI)
	mux.HandleFunc("GET /api/v1/canary/status", s.handleCanaryStatusAPI)
	mux.HandleFunc("POST /api/v1/canary/probe", s.handleCanaryProbeAPI)
	mux.HandleFunc("GET /api/v1/chaos/flags", s.handleGetChaosAPI)
	mux.HandleFunc("PUT /api/v1/chaos/flags", s.handlePutChaosAPI)
	mux.HandleFunc("POST /api/v1/chaos/reset", s.handleResetChaosAPI)
	mux.HandleFunc("GET /api/v1/remediations", s.handleListRemediationsAPI)
	mux.HandleFunc("POST /api/v1/remediations", s.handleCreateRemediationAPI)
	mux.HandleFunc("POST /api/v1/webhook/test-receiver", s.handleWebhookReceiver)
	mux.HandleFunc("GET /api/v1/webhook/test-receiver", s.handleListWebhooks)

	return mux
}

func (s *Server) renderHTML(w http.ResponseWriter, r *http.Request, comp templ.Component) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := comp.Render(r.Context(), w); err != nil {
		log.Printf("template render error (%s %s): %v", r.Method, r.URL.Path, err)
	}
}

func (s *Server) buildOverview(ctx context.Context, latestOverride *models.RunRecord) (templates.OverviewData, error) {
	totalRuns, err := s.store.CountRuns(ctx)
	if err != nil {
		return templates.OverviewData{}, err
	}
	uniqueDefects, err := s.store.CountDefects(ctx)
	if err != nil {
		return templates.OverviewData{}, err
	}
	latest := latestOverride
	if latest == nil {
		runs, err := s.store.ListRuns(ctx, 1)
		if err != nil {
			return templates.OverviewData{}, err
		}
		if len(runs) > 0 {
			latest = &runs[0]
		}
	}
	return templates.OverviewData{
		Canary:        s.canary.Status(),
		TotalRuns:     totalRuns,
		UniqueDefects: uniqueDefects,
		LatestRun:     latest,
		JaegerURL:     s.cfg.JaegerUIURL,
	}, nil
}

func (s *Server) safeChaosFlags(ctx context.Context) models.ChaosFlags {
	flags, err := s.orch.GetChaosFlags(ctx)
	if err != nil {
		log.Printf("warning: failed to fetch chaos flags from target: %v", err)
		return models.ChaosFlags{}
	}
	return flags
}

func isValidChaosFlag(flag string) bool {
	switch flag {
	case "idempotency_broken",
		"race_condition",
		"idor_bypass",
		"a11y_breaks",
		"layout_shift_and_broken_assets",
		"slow_queries",
		"schema_drift",
		"intermittent_500",
		"xss_and_csrf_bypass":
		return true
	default:
		return false
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"service": "ghostuser-control-plane",
	})
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	runs, err := s.store.ListRuns(ctx, 20)
	if err != nil {
		http.Error(w, "failed to load runs: "+err.Error(), http.StatusInternalServerError)
		return
	}
	var latest *models.RunRecord
	if len(runs) > 0 {
		latest = &runs[0]
	}
	overview, err := s.buildOverview(ctx, latest)
	if err != nil {
		http.Error(w, "failed to build overview: "+err.Error(), http.StatusInternalServerError)
		return
	}
	flags := s.safeChaosFlags(ctx)
	defects, err := s.store.ListDefects(ctx, 50)
	if err != nil {
		http.Error(w, "failed to load defects: "+err.Error(), http.StatusInternalServerError)
		return
	}
	baselines, err := s.store.ListBaselines(ctx, "main")
	if err != nil {
		http.Error(w, "failed to load baselines: "+err.Error(), http.StatusInternalServerError)
		return
	}
	rems, err := s.store.ListRemediations(ctx, 15)
	if err != nil {
		http.Error(w, "failed to load remediations: "+err.Error(), http.StatusInternalServerError)
		return
	}

	s.renderHTML(w, r, templates.DashboardPage(overview, flags, runs, defects, baselines, rems))
}

func (s *Server) handleRunDetail(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	run, err := s.store.GetRun(ctx, id)
	if errors.Is(err, db.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	artViews := buildArtifactViews(s.cfg.ArtifactsDir, run)
	md := triage.RenderMarkdownReport(run, s.cfg.JaegerUIURL)
	s.renderHTML(w, r, templates.RunDetailPage(run, artViews, md, s.cfg.JaegerUIURL))
}

func (s *Server) handleOverviewPartial(w http.ResponseWriter, r *http.Request) {
	overview, err := s.buildOverview(r.Context(), nil)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.renderHTML(w, r, templates.OverviewPartial(overview))
}

func (s *Server) handleChaosPartial(w http.ResponseWriter, r *http.Request) {
	s.renderHTML(w, r, templates.ChaosSwitchboardPartial(s.safeChaosFlags(r.Context()), ""))
}

func (s *Server) handleChaosTogglePartial(w http.ResponseWriter, r *http.Request) {
	flag := r.URL.Query().Get("flag")
	if !isValidChaosFlag(flag) {
		s.renderHTML(w, r, templates.ChaosSwitchboardPartial(s.safeChaosFlags(r.Context()), "Unsupported chaos flag"))
		return
	}
	val := r.URL.Query().Get("value") == "true"
	flags, err := s.orch.SetChaosFlags(r.Context(), map[string]bool{flag: val})
	notice := fmt.Sprintf("Set %s=%v on demo-target", flag, val)
	if err != nil {
		notice = "Failed to update demo-target chaos flag: " + err.Error()
	}
	s.renderHTML(w, r, templates.ChaosSwitchboardPartial(flags, notice))
}

func (s *Server) handleChaosResetPartial(w http.ResponseWriter, r *http.Request) {
	flags, err := s.orch.ResetChaosFlags(r.Context())
	notice := "Reset all chaos flags to clean baseline and seeded demo-target store"
	if err != nil {
		notice = "Reset error: " + err.Error()
	}
	s.renderHTML(w, r, templates.ChaosSwitchboardPartial(flags, notice))
}

func (s *Server) handleRunsPartial(w http.ResponseWriter, r *http.Request) {
	runs, err := s.store.ListRuns(r.Context(), 20)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.renderHTML(w, r, templates.RunsTablePartial(runs, s.cfg.JaegerUIURL))
}

func (s *Server) handleTriggerRunPartial(w http.ResponseWriter, r *http.Request) {
	if _, err := s.orch.TriggerRun(r.Context(), orchestrator.TriggerOptions{Branch: "main", Mode: models.ModeFull}); err != nil {
		http.Error(w, "trigger run failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	runs, err := s.store.ListRuns(r.Context(), 20)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.renderHTML(w, r, templates.RunsTablePartial(runs, s.cfg.JaegerUIURL))
}

func (s *Server) handleCanaryProbePartial(w http.ResponseWriter, r *http.Request) {
	if _, err := s.canary.RunOnce(r.Context()); err != nil {
		log.Printf("canary probe partial warning: %v", err)
	}
	runs, err := s.store.ListRuns(r.Context(), 20)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.renderHTML(w, r, templates.RunsTablePartial(runs, s.cfg.JaegerUIURL))
}

func (s *Server) handleDefectsPartial(w http.ResponseWriter, r *http.Request) {
	defects, err := s.store.ListDefects(r.Context(), 50)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.renderHTML(w, r, templates.DefectsTablePartial(defects, s.cfg.JaegerUIURL))
}

func (s *Server) handleBaselinesPartial(w http.ResponseWriter, r *http.Request) {
	baselines, err := s.store.ListBaselines(r.Context(), "main")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.renderHTML(w, r, templates.BaselinesPartial(baselines))
}

func (s *Server) handlePromoteBaselinePartial(w http.ResponseWriter, r *http.Request) {
	runID := r.URL.Query().Get("run_id")
	if runID == "" {
		http.Error(w, "run_id is required", http.StatusBadRequest)
		return
	}
	if _, err := s.orch.PromoteBaseline(r.Context(), runID, "main"); err != nil {
		if errors.Is(err, db.ErrNotFound) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	baselines, err := s.store.ListBaselines(r.Context(), "main")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.renderHTML(w, r, templates.BaselinesPartial(baselines))
}

func (s *Server) handleRemediationsPartial(w http.ResponseWriter, r *http.Request) {
	rems, err := s.store.ListRemediations(r.Context(), 15)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.renderHTML(w, r, templates.RemediationsPartial(rems))
}

func (s *Server) handleServeArtifact(w http.ResponseWriter, r *http.Request) {
	runID := r.PathValue("runID")
	file := r.PathValue("file")
	rel := filepath.Join(runID, file)
	fullPath, ok := safeJoinArtifact(s.cfg.ArtifactsDir, rel)
	if !ok {
		http.Error(w, "invalid artifact path", http.StatusBadRequest)
		return
	}
	fi, err := os.Stat(fullPath)
	if err != nil || fi.IsDir() {
		http.NotFound(w, r)
		return
	}
	http.ServeFile(w, r, fullPath)
}

// REST JSON API handlers

func (s *Server) handleListRunsAPI(w http.ResponseWriter, r *http.Request) {
	runs, err := s.store.ListRuns(r.Context(), 50)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, runs)
}

func (s *Server) handleTriggerRunAPI(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var body struct {
		Branch   string         `json:"branch"`
		Mode     models.RunMode `json:"mode"`
		Personas []string       `json:"personas"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON request body"})
		return
	}
	run, err := s.orch.TriggerRun(r.Context(), orchestrator.TriggerOptions{
		Branch:   body.Branch,
		Mode:     body.Mode,
		Personas: body.Personas,
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, run)
}

func (s *Server) handleGetRunAPI(w http.ResponseWriter, r *http.Request) {
	run, err := s.store.GetRun(r.Context(), r.PathValue("id"))
	if errors.Is(err, db.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "run not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, run)
}

func (s *Server) handleGetRunMarkdownAPI(w http.ResponseWriter, r *http.Request) {
	run, err := s.store.GetRun(r.Context(), r.PathValue("id"))
	if errors.Is(err, db.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	md := triage.RenderMarkdownReport(run, s.cfg.JaegerUIURL)
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	if _, err := io.WriteString(w, md); err != nil {
		log.Printf("markdown response write error: %v", err)
	}
}

func (s *Server) handleListBaselinesAPI(w http.ResponseWriter, r *http.Request) {
	branch := r.URL.Query().Get("branch")
	baselines, err := s.store.ListBaselines(r.Context(), branch)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, baselines)
}

func (s *Server) handlePromoteBaselineAPI(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var body struct {
		RunID  string `json:"run_id"`
		Branch string `json:"branch"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON request body"})
		return
	}
	if body.RunID == "" {
		body.RunID = r.URL.Query().Get("run_id")
	}
	if body.RunID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "run_id is required"})
		return
	}
	baselines, err := s.orch.PromoteBaseline(r.Context(), body.RunID, body.Branch)
	if errors.Is(err, db.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "run not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, baselines)
}

func (s *Server) handleListDefectsAPI(w http.ResponseWriter, r *http.Request) {
	defects, err := s.store.ListDefects(r.Context(), 100)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, defects)
}

func (s *Server) handleCanaryStatusAPI(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.canary.Status())
}

func (s *Server) handleCanaryProbeAPI(w http.ResponseWriter, r *http.Request) {
	run, err := s.canary.RunOnce(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"error":  err.Error(),
			"canary": s.canary.Status(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"run":    run,
		"canary": s.canary.Status(),
	})
}

func (s *Server) handleGetChaosAPI(w http.ResponseWriter, r *http.Request) {
	flags, err := s.orch.GetChaosFlags(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, flags)
}

func (s *Server) handlePutChaosAPI(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var patch map[string]bool
	if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "expected JSON boolean map"})
		return
	}
	flags, err := s.orch.SetChaosFlags(r.Context(), patch)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, flags)
}

func (s *Server) handleResetChaosAPI(w http.ResponseWriter, r *http.Request) {
	flags, err := s.orch.ResetChaosFlags(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, flags)
}

func (s *Server) handleListRemediationsAPI(w http.ResponseWriter, r *http.Request) {
	rems, err := s.store.ListRemediations(r.Context(), 50)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, rems)
}

func (s *Server) handleCreateRemediationAPI(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var body struct {
		Trigger string `json:"trigger"`
		Action  string `json:"action"`
		Outcome string `json:"outcome"`
		Detail  string `json:"detail"`
		TraceID string `json:"trace_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	ev := models.RemediationEvent{
		ID:        fmt.Sprintf("rem-%d", time.Now().UTC().UnixNano()/1e6),
		Trigger:   body.Trigger,
		Action:    body.Action,
		Outcome:   body.Outcome,
		Detail:    body.Detail,
		TraceID:   body.TraceID,
		CreatedAt: time.Now().UTC(),
	}
	if err := s.store.SaveRemediation(r.Context(), ev); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if s.broker != nil {
		s.broker.Publish("remediation-event", ev.ID)
	}
	writeJSON(w, http.StatusCreated, ev)
}

func (s *Server) handleWebhookReceiver(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "cannot read body"})
		return
	}
	sig := strings.TrimSpace(r.Header.Get("X-GhostUser-Signature"))
	if !canary.VerifySignature(raw, s.cfg.WebhookSecret, sig) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid HMAC signature"})
		return
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	payload["verified_signature"] = true
	payload["received_at"] = time.Now().UTC().Format(time.RFC3339)

	s.webhookMu.Lock()
	s.webhookMessages = append([]map[string]any{payload}, s.webhookMessages...)
	if len(s.webhookMessages) > 50 {
		s.webhookMessages = s.webhookMessages[:50]
	}
	s.webhookMu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{"accepted": true, "verified": true})
}

func (s *Server) handleListWebhooks(w http.ResponseWriter, _ *http.Request) {
	s.webhookMu.Lock()
	defer s.webhookMu.Unlock()
	writeJSON(w, http.StatusOK, s.webhookMessages)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(payload); err != nil {
		log.Printf("json encode error: %v", err)
	}
}
