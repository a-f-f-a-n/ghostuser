package telemetry

import (
	"github.com/ghostuser/control-plane/internal/models"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
)

type Metrics struct {
	Registry *prometheus.Registry

	ProbeSuccess        *prometheus.GaugeVec
	StepDurationSeconds *prometheus.HistogramVec
	ConsoleErrorsTotal  *prometheus.CounterVec
	CLSScore            *prometheus.GaugeVec
	APISchemaDriftTotal prometheus.Counter

	CanaryConsecutiveFailures prometheus.Gauge
	LCPMilliseconds           *prometheus.GaugeVec
	INPMilliseconds           *prometheus.GaugeVec
	ActiveDefects             *prometheus.GaugeVec
}

func NewMetrics() *Metrics {
	reg := prometheus.NewRegistry()
	reg.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)

	m := &Metrics{
		Registry: reg,
		ProbeSuccess: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "ghostuser_probe_success",
			Help: "1 if the latest GhostUser probe/persona succeeded, 0 if failed",
		}, []string{"persona", "mode"}),
		StepDurationSeconds: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "ghostuser_step_duration_seconds",
			Help:    "Duration of GhostUser persona/API steps in seconds",
			Buckets: []float64{0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0},
		}, []string{"persona", "step", "status"}),
		ConsoleErrorsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "ghostuser_console_errors_total",
			Help: "Cumulative browser console errors and unhandled promise rejections observed by GhostUser",
		}, []string{"persona"}),
		CLSScore: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "ghostuser_cls_score",
			Help: "Latest Cumulative Layout Shift (CLS) measured per persona",
		}, []string{"persona"}),
		APISchemaDriftTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "ghostuser_api_schema_drift_total",
			Help: "Cumulative OpenAPI schema drift violations detected by GhostUser API fuzzer",
		}),
		CanaryConsecutiveFailures: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "ghostuser_canary_consecutive_failures",
			Help: "Number of consecutive failed synthetic canary probes",
		}),
		LCPMilliseconds: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "ghostuser_lcp_milliseconds",
			Help: "Latest Largest Contentful Paint (LCP) in milliseconds",
		}, []string{"persona"}),
		INPMilliseconds: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "ghostuser_inp_milliseconds",
			Help: "Latest Interaction to Next Paint (INP) in milliseconds",
		}, []string{"persona"}),
		ActiveDefects: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "ghostuser_active_defects",
			Help: "Defects detected in latest run by severity",
		}, []string{"severity"}),
	}

	reg.MustRegister(
		m.ProbeSuccess,
		m.StepDurationSeconds,
		m.ConsoleErrorsTotal,
		m.CLSScore,
		m.APISchemaDriftTotal,
		m.CanaryConsecutiveFailures,
		m.LCPMilliseconds,
		m.INPMilliseconds,
		m.ActiveDefects,
	)

	// Initialize default label series so Prometheus/Grafana sees 0 baselines on startup
	for _, p := range []string{"subway-tunnel", "keyboard-a11y", "boundary-safety", "race-auth", "visual-stability", "api-fuzzer"} {
		m.ProbeSuccess.WithLabelValues(p, "full").Set(1)
		m.CLSScore.WithLabelValues(p).Set(0)
		m.LCPMilliseconds.WithLabelValues(p).Set(0)
		m.INPMilliseconds.WithLabelValues(p).Set(0)
		m.ConsoleErrorsTotal.WithLabelValues(p).Add(0)
	}
	for _, sev := range []string{"critical", "high", "medium", "low"} {
		m.ActiveDefects.WithLabelValues(sev).Set(0)
	}
	return m
}

var knownModes = []string{string(models.ModeFull), string(models.ModeCanary), string(models.ModePRGate)}
var defaultPersonas = []string{"subway-tunnel", "keyboard-a11y", "boundary-safety", "race-auth", "visual-stability"}

func (m *Metrics) setProbeStatus(persona, activeMode string, val float64) {
	for _, other := range knownModes {
		if other != activeMode {
			m.ProbeSuccess.DeleteLabelValues(persona, other)
		}
	}
	m.ProbeSuccess.WithLabelValues(persona, activeMode).Set(val)
}

func (m *Metrics) RecordRun(run models.RunRecord) {
	mode := string(run.Mode)
	if mode == "" {
		mode = string(models.ModeFull)
	}

	regressedSubjects := make(map[string]bool)
	for _, diff := range run.GateReport.Diffs {
		if diff.Regressed {
			regressedSubjects[diff.Subject] = true
		}
	}

	if len(run.PersonaResults) == 0 {
		for _, p := range defaultPersonas {
			m.setProbeStatus(p, mode, 0.0)
		}
	} else {
		for _, pr := range run.PersonaResults {
			val := 1.0
			if pr.Status != "passed" || regressedSubjects["persona:"+pr.Persona] {
				val = 0.0
			}
			m.setProbeStatus(pr.Persona, mode, val)
			m.CLSScore.WithLabelValues(pr.Persona).Set(pr.Vitals.CLS)
			m.LCPMilliseconds.WithLabelValues(pr.Persona).Set(pr.Vitals.LCPMs)
			m.INPMilliseconds.WithLabelValues(pr.Persona).Set(pr.Vitals.INPMs)
			if pr.ConsoleErrors > 0 {
				m.ConsoleErrorsTotal.WithLabelValues(pr.Persona).Add(float64(pr.ConsoleErrors))
			}
			for _, s := range pr.Steps {
				m.StepDurationSeconds.WithLabelValues(pr.Persona, s.StepName, s.Status).Observe(float64(s.DurationMs) / 1000.0)
			}
		}
	}

	if run.APIResult != nil {
		val := 1.0
		if run.APIResult.Status != "passed" || regressedSubjects["suite:api-fuzzer"] {
			val = 0.0
		}
		m.setProbeStatus("api-fuzzer", mode, val)
		if run.APIResult.SchemaDriftCount > 0 {
			m.APISchemaDriftTotal.Add(float64(run.APIResult.SchemaDriftCount))
		}
		for _, s := range run.APIResult.Steps {
			m.StepDurationSeconds.WithLabelValues("api-fuzzer", s.StepName, s.Status).Observe(float64(s.DurationMs) / 1000.0)
		}
	} else {
		m.setProbeStatus("api-fuzzer", mode, 0.0)
	}

	sevCounts := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0}
	for _, d := range run.Defects {
		sevCounts[d.Severity]++
	}
	for sev, cnt := range sevCounts {
		m.ActiveDefects.WithLabelValues(sev).Set(float64(cnt))
	}
}
