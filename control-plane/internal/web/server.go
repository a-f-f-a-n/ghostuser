package web

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"io/fs"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/a-h/templ"
	"github.com/ghostuser/control-plane/internal/canary"
	"github.com/ghostuser/control-plane/internal/config"
	"github.com/ghostuser/control-plane/internal/db"
	"github.com/ghostuser/control-plane/internal/models"
	"github.com/ghostuser/control-plane/internal/orchestrator"
	"github.com/ghostuser/control-plane/internal/remediation"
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
	breaker *remediation.CircuitBreaker
	metrics *telemetry.Metrics
	broker  *sse.Broker

	webhookMu       sync.Mutex
	webhookMessages []map[string]any

	noticeMu          sync.Mutex
	lastChaosNotice   string
	lastChaosNoticeAt time.Time

	baseCtx context.Context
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
		breaker:         remediation.NewCircuitBreaker(remediation.NewStoreBackend(store)),
		metrics:         metrics,
		broker:          broker,
		webhookMessages: make([]map[string]any, 0),
		baseCtx:         context.Background(),
	}
}

func (s *Server) SetBaseContext(ctx context.Context) {
	if ctx != nil {
		s.baseCtx = ctx
	}
}

func (s *Server) runBaseContext() context.Context {
	if s.baseCtx != nil {
		return s.baseCtx
	}
	return context.Background()
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	staticSub, _ := fs.Sub(StaticFS, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(staticSub))))
	mux.HandleFunc("GET /artifacts/{runID}/{file}", s.handleServeArtifact)

	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /login", s.handleLoginPage)
	mux.HandleFunc("POST /login", s.handleLoginSubmit)
	mux.HandleFunc("POST /logout", s.handleLogout)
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
	mux.HandleFunc("POST /api/v1/baselines/update", s.handleUpdateBaselinesAPI)
	mux.HandleFunc("GET /api/v1/defects", s.handleListDefectsAPI)
	mux.HandleFunc("GET /api/v1/canary/status", s.handleCanaryStatusAPI)
	mux.HandleFunc("POST /api/v1/canary/probe", s.handleCanaryProbeAPI)
	mux.HandleFunc("GET /api/v1/chaos/flags", s.handleGetChaosAPI)
	mux.HandleFunc("PUT /api/v1/chaos/flags", s.handlePutChaosAPI)
	mux.HandleFunc("POST /api/v1/chaos/reset", s.handleResetChaosAPI)
	mux.HandleFunc("GET /api/v1/remediations", s.handleListRemediationsAPI)
	mux.HandleFunc("POST /api/v1/remediations", s.handleCreateRemediationAPI)
	mux.HandleFunc("GET /api/v1/remediations/circuit-breaker", s.handleGetCircuitBreakerAPI)
	mux.HandleFunc("POST /api/v1/remediations/circuit-breaker/check", s.handleCheckCircuitBreakerAPI)
	mux.HandleFunc("POST /api/v1/remediations/circuit-breaker/record", s.handleRecordCircuitBreakerAPI)
	mux.HandleFunc("POST /api/v1/remediations/circuit-breaker/reset", s.handleResetCircuitBreakerAPI)
	mux.HandleFunc("POST /api/v1/webhook/test-receiver", s.handleWebhookReceiver)
	mux.HandleFunc("GET /api/v1/webhook/test-receiver", s.handleListWebhooks)

	return s.securityMiddleware(mux)
}

const sessionCookieName = "ghostuser_session"

func (s *Server) sessionToken() string {
	return canary.SignPayload([]byte("ghostuser-ui-session-v1"), s.cfg.APIKey)
}

func (s *Server) isAuthenticated(r *http.Request) bool {
	if s.cfg.APIKey == "" {
		return true
	}
	provided := strings.TrimSpace(r.Header.Get("X-API-Key"))
	if provided == "" {
		authHdr := strings.TrimSpace(r.Header.Get("Authorization"))
		if len(authHdr) > 7 && strings.EqualFold(authHdr[:7], "Bearer ") {
			provided = strings.TrimSpace(authHdr[7:])
		}
	}
	if provided != "" && subtle.ConstantTimeCompare([]byte(provided), []byte(s.cfg.APIKey)) == 1 {
		return true
	}
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		expected := s.sessionToken()
		if subtle.ConstantTimeCompare([]byte(c.Value), []byte(expected)) == 1 {
			return true
		}
	}
	return false
}

func renderLoginHTML(w http.ResponseWriter, status int, errMsg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	errBlock := ""
	if errMsg != "" {
		errBlock = `<p style="color:#b91c1c;background:#fef2f2;border:1px solid #fecaca;padding:8px 12px;border-radius:6px;font-size:13px;">` + html.EscapeString(errMsg) + `</p>`
	}
	_, _ = io.WriteString(w, `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Sign In — GhostUser</title></head><body style="font-family:system-ui,-apple-system,sans-serif;background:#f8fafc;color:#0f172a;display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0"><form method="post" action="/login" style="background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:28px;width:100%;max-width:340px;box-shadow:0 1px 3px rgba(0,0,0,0.06)"><h1 style="margin:0 0 6px;font-size:18px">GhostUser Control Plane</h1><p style="margin:0 0 16px;font-size:13px;color:#64748b">Enter the configured Control Plane API key.</p>`+errBlock+`<label for="api_key" style="display:block;font-size:12px;font-weight:600;margin-bottom:6px">API Key</label><input id="api_key" name="api_key" type="password" required autocomplete="current-password" style="width:100%;box-sizing:border-box;padding:8px 10px;border:1px solid #cbd5e1;border-radius:6px;margin-bottom:14px"><button type="submit" style="width:100%;padding:9px;background:#0f766e;color:#fff;border:0;border-radius:6px;font-weight:600;cursor:pointer">Sign in</button></form></body></html>`)
}

func (s *Server) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if s.cfg.APIKey == "" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	renderLoginHTML(w, http.StatusOK, "")
}

func (s *Server) handleLoginSubmit(w http.ResponseWriter, r *http.Request) {
	if s.cfg.APIKey == "" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		renderLoginHTML(w, http.StatusBadRequest, "Invalid login form submission.")
		return
	}
	provided := strings.TrimSpace(r.FormValue("api_key"))
	if subtle.ConstantTimeCompare([]byte(provided), []byte(s.cfg.APIKey)) != 1 {
		renderLoginHTML(w, http.StatusUnauthorized, "Invalid API key.")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    s.sessionToken(),
		Path:     "/",
		MaxAge:   86400,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   r.TLS != nil,
	})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   r.TLS != nil,
	})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) securityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'")

		isWebhookIngest := r.Method == http.MethodPost && r.URL.Path == "/api/v1/webhook/test-receiver"
		isMutating := r.Method == http.MethodPost || r.Method == http.MethodPut ||
			r.Method == http.MethodPatch || r.Method == http.MethodDelete

		if isMutating && !isWebhookIngest {
			if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" && sfs != "same-origin" && sfs != "none" {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "cross-site request blocked"})
				return
			}
			if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
				u, err := url.Parse(origin)
				if err != nil || u.Host == "" || !strings.EqualFold(u.Host, r.Host) {
					writeJSON(w, http.StatusForbidden, map[string]string{"error": "cross-origin request blocked"})
					return
				}
			}
		}

		isPublic := isWebhookIngest ||
			(r.Method == http.MethodGet && (r.URL.Path == "/healthz" || strings.HasPrefix(r.URL.Path, "/static/") || r.URL.Path == "/login")) ||
			(r.Method == http.MethodPost && r.URL.Path == "/login")

		if s.cfg.APIKey != "" && !isPublic && !s.isAuthenticated(r) {
			isBrowserPage := r.Method == http.MethodGet &&
				(r.URL.Path == "/" || strings.HasPrefix(r.URL.Path, "/runs/")) &&
				r.Header.Get("HX-Request") == "" &&
				strings.Contains(r.Header.Get("Accept"), "text/html")
			if isBrowserPage {
				http.Redirect(w, r, "/login", http.StatusSeeOther)
				return
			}
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}

		next.ServeHTTP(w, r)
	})
}

func (s *Server) setChaosNotice(notice string) {
	s.noticeMu.Lock()
	s.lastChaosNotice = notice
	s.lastChaosNoticeAt = time.Now()
	s.noticeMu.Unlock()
}

func (s *Server) recentChaosNotice(maxAge time.Duration) string {
	s.noticeMu.Lock()
	defer s.noticeMu.Unlock()
	if s.lastChaosNotice == "" || time.Since(s.lastChaosNoticeAt) > maxAge {
		return ""
	}
	return s.lastChaosNotice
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
	s.renderHTML(w, r, templates.ChaosSwitchboardPartial(s.safeChaosFlags(r.Context()), s.recentChaosNotice(5*time.Second)))
}

func (s *Server) handleChaosTogglePartial(w http.ResponseWriter, r *http.Request) {
	flag := r.URL.Query().Get("flag")
	if !isValidChaosFlag(flag) {
		notice := "Unsupported chaos flag"
		s.setChaosNotice(notice)
		s.renderHTML(w, r, templates.ChaosSwitchboardPartial(s.safeChaosFlags(r.Context()), notice))
		return
	}
	val := r.URL.Query().Get("value") == "true"
	flags, err := s.orch.SetChaosFlags(r.Context(), map[string]bool{flag: val})
	notice := fmt.Sprintf("Set %s=%v on demo-target", flag, val)
	if err != nil {
		notice = "Failed to update demo-target chaos flag: " + err.Error()
		flags = s.safeChaosFlags(r.Context())
	}
	s.setChaosNotice(notice)
	s.renderHTML(w, r, templates.ChaosSwitchboardPartial(flags, notice))
}

func (s *Server) handleChaosResetPartial(w http.ResponseWriter, r *http.Request) {
	flags, err := s.orch.ResetChaosFlags(r.Context())
	notice := "Reset all chaos flags to clean baseline and seeded demo-target store"
	if err != nil {
		notice = "Reset error: " + err.Error()
		flags = s.safeChaosFlags(r.Context())
	}
	s.setChaosNotice(notice)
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
	runCtx, cancel := context.WithTimeout(s.runBaseContext(), 5*time.Minute)
	defer cancel()
	if _, err := s.orch.TriggerRun(runCtx, orchestrator.TriggerOptions{Branch: "main", Mode: models.ModeFull}); err != nil {
		if errors.Is(err, orchestrator.ErrRunQueueFull) {
			http.Error(w, err.Error(), http.StatusTooManyRequests)
			return
		}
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
	runCtx, cancel := context.WithTimeout(s.runBaseContext(), 5*time.Minute)
	defer cancel()
	if _, err := s.canary.RunOnce(runCtx); err != nil {
		if errors.Is(err, orchestrator.ErrRunQueueFull) {
			http.Error(w, err.Error(), http.StatusTooManyRequests)
			return
		}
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
		if errors.Is(err, orchestrator.ErrRunNotEligibleForBaseline) {
			http.Error(w, err.Error(), http.StatusConflict)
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
	if !isSafeArtifactSegment(runID) || !isSafeArtifactSegment(file) {
		http.Error(w, "invalid artifact path", http.StatusBadRequest)
		return
	}
	runDir, err := safeJoinArtifact(s.cfg.ArtifactsDir, runID)
	if err != nil {
		if errors.Is(err, errInvalidArtifactPath) {
			http.Error(w, "invalid artifact path", http.StatusBadRequest)
			return
		}
		http.NotFound(w, r)
		return
	}
	fullPath, err := safeJoinArtifact(runDir, file)
	if err != nil {
		if errors.Is(err, errInvalidArtifactPath) {
			http.Error(w, "invalid artifact path", http.StatusBadRequest)
			return
		}
		http.NotFound(w, r)
		return
	}
	fi, err := os.Stat(fullPath)
	if err != nil || fi.IsDir() {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if !strings.EqualFold(filepath.Ext(fullPath), ".png") {
		base := strings.ReplaceAll(filepath.Base(fullPath), `"`, "_")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, base))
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

func isValidRunMode(mode models.RunMode) bool {
	return mode == "" || mode == models.ModeFull || mode == models.ModeCanary || mode == models.ModePRGate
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
	if !isValidRunMode(body.Mode) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "mode must be full, canary, or pr_gate"})
		return
	}
	runCtx, cancel := context.WithTimeout(s.runBaseContext(), 5*time.Minute)
	defer cancel()
	run, err := s.orch.TriggerRun(runCtx, orchestrator.TriggerOptions{
		Branch:   body.Branch,
		Mode:     body.Mode,
		Personas: body.Personas,
	})
	if err != nil {
		if errors.Is(err, orchestrator.ErrRunQueueFull) {
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": err.Error()})
			return
		}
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
	s.handleBaselineMutationAPI(w, r, s.orch.PromoteBaseline)
}

func (s *Server) handleUpdateBaselinesAPI(w http.ResponseWriter, r *http.Request) {
	s.handleBaselineMutationAPI(w, r, s.orch.UpsertBaselineFromRun)
}

func (s *Server) handleBaselineMutationAPI(
	w http.ResponseWriter,
	r *http.Request,
	fn func(ctx context.Context, runID, branch string) ([]models.BaselineMetric, error),
) {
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
	baselines, err := fn(r.Context(), body.RunID, body.Branch)
	if errors.Is(err, db.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "run not found"})
		return
	}
	if errors.Is(err, orchestrator.ErrRunNotEligibleForBaseline) {
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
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
	runCtx, cancel := context.WithTimeout(s.runBaseContext(), 5*time.Minute)
	defer cancel()
	run, err := s.canary.RunOnce(runCtx)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, orchestrator.ErrRunQueueFull) {
			status = http.StatusTooManyRequests
		}
		writeJSON(w, status, map[string]any{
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

func newRemediationID() string {
	buf := make([]byte, 3)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("rem-%d", time.Now().UTC().UnixNano())
	}
	return fmt.Sprintf("rem-%d-%s", time.Now().UTC().UnixNano()/1e6, hex.EncodeToString(buf))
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
		ID:        newRemediationID(),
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
	if strings.TrimSpace(s.cfg.WebhookSecret) == "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "webhook receiver disabled: WEBHOOK_SECRET not configured"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "payload exceeds 1 MiB limit"})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "cannot read body"})
		return
	}
	sig := strings.TrimSpace(r.Header.Get("X-GhostUser-Signature"))
	if !canary.VerifySignature(raw, s.cfg.WebhookSecret, sig) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid HMAC signature"})
		return
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil || payload == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "expected JSON object"})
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
	cp := make([]map[string]any, len(s.webhookMessages))
	copy(cp, s.webhookMessages)
	s.webhookMu.Unlock()
	writeJSON(w, http.StatusOK, cp)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(payload); err != nil {
		log.Printf("json encode error: %v", err)
	}
}

type breakerPolicyReq struct {
	Target          string   `json:"target"`
	Outcome         string   `json:"outcome,omitempty"`
	MaxFailures     *int     `json:"max_failures,omitempty"`
	WindowSeconds   *float64 `json:"window_seconds,omitempty"`
	CooldownSeconds *float64 `json:"cooldown_seconds,omitempty"`
}

func buildBreakerPolicy(maxFailures *int, windowSec, cooldownSec *float64) (remediation.Policy, error) {
	p := remediation.DefaultPolicy()
	if maxFailures != nil {
		p.MaxFailures = *maxFailures
	}
	if windowSec != nil {
		p.Window = time.Duration(*windowSec * float64(time.Second))
	}
	if cooldownSec != nil {
		p.Cooldown = time.Duration(*cooldownSec * float64(time.Second))
	}
	if err := remediation.ValidatePolicy(p); err != nil {
		return remediation.Policy{}, err
	}
	return p, nil
}

func (s *Server) handleGetCircuitBreakerAPI(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	target := strings.TrimSpace(q.Get("target"))

	var maxF *int
	if q.Has("max_failures") {
		v, err := strconv.Atoi(q.Get("max_failures"))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid max_failures"})
			return
		}
		maxF = &v
	}
	var winS *float64
	if q.Has("window_seconds") {
		v, err := strconv.ParseFloat(q.Get("window_seconds"), 64)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid window_seconds"})
			return
		}
		winS = &v
	}
	var coolS *float64
	if q.Has("cooldown_seconds") {
		v, err := strconv.ParseFloat(q.Get("cooldown_seconds"), 64)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid cooldown_seconds"})
			return
		}
		coolS = &v
	}

	policy, err := buildBreakerPolicy(maxF, winS, coolS)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	view, err := s.breaker.Status(r.Context(), target, policy)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, view)
}

func decodeBreakerReq(w http.ResponseWriter, r *http.Request) (breakerPolicyReq, error) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req breakerPolicyReq
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		return req, err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return req, nil
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		return req, err
	}
	return req, nil
}

func (s *Server) handleCheckCircuitBreakerAPI(w http.ResponseWriter, r *http.Request) {
	req, err := decodeBreakerReq(w, r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	policy, err := buildBreakerPolicy(req.MaxFailures, req.WindowSeconds, req.CooldownSeconds)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	allowed, view, err := s.breaker.Check(r.Context(), strings.TrimSpace(req.Target), policy)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if !allowed {
		writeJSON(w, http.StatusTooManyRequests, view)
		return
	}
	writeJSON(w, http.StatusOK, view)
}

func (s *Server) handleRecordCircuitBreakerAPI(w http.ResponseWriter, r *http.Request) {
	req, err := decodeBreakerReq(w, r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	policy, err := buildBreakerPolicy(req.MaxFailures, req.WindowSeconds, req.CooldownSeconds)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if req.Outcome != "success" && req.Outcome != "failure" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "outcome must be 'success' or 'failure'"})
		return
	}
	view, err := s.breaker.Record(r.Context(), strings.TrimSpace(req.Target), req.Outcome, policy)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, view)
}

func (s *Server) handleResetCircuitBreakerAPI(w http.ResponseWriter, r *http.Request) {
	req, err := decodeBreakerReq(w, r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	policy, err := buildBreakerPolicy(req.MaxFailures, req.WindowSeconds, req.CooldownSeconds)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	view, err := s.breaker.Reset(r.Context(), strings.TrimSpace(req.Target), policy)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, view)
}
