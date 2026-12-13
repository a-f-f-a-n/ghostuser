package templates

import (
	"fmt"
	"strings"

	"github.com/ghostuser/control-plane/internal/models"
)

type ChaosFlagItem struct {
	Key         string
	Label       string
	Description string
	Active      bool
}

type HAREntryView struct {
	Method     string
	URL        string
	Status     int
	MimeType   string
	DurationMs int
}

type ConsoleEntryView struct {
	Timestamp string
	Type      string
	Text      string
}

type PersonaArtifactView struct {
	Persona        string
	ScreenshotURL  string
	TraceZipURL    string
	HarURL         string
	ConsoleLogURL  string
	ReplayURL      string
	HarEntries     []HAREntryView
	ConsoleEntries []ConsoleEntryView
}

type OverviewData struct {
	Canary        models.CanaryStatus
	TotalRuns     int
	UniqueDefects int
	LatestRun     *models.RunRecord
	JaegerURL     string
}

func ChaosItemsFromFlags(f models.ChaosFlags) []ChaosFlagItem {
	return []ChaosFlagItem{
		{Key: "idempotency_broken", Label: "Idempotency Broken", Description: "Skips Idempotency-Key deduplication on POST /api/transfers", Active: f.IdempotencyBroken},
		{Key: "race_condition", Label: "Race Condition", Description: "60ms read-modify-write race & skips version lock", Active: f.RaceCondition},
		{Key: "idor_bypass", Label: "Cross-Tenant IDOR", Description: "Exposes Globex orders to Acme tenant on API & UI", Active: f.IDORBypass},
		{Key: "a11y_breaks", Label: "A11y Violations & Focus Trap", Description: "Unlabeled controls, low contrast & keyboard trap", Active: f.A11yBreaks},
		{Key: "layout_shift_and_broken_assets", Label: "CLS + 404 + Console Errors", Description: "Late banner CLS > 0.15, 404 image, 360px overflow & unhandled rejection", Active: f.LayoutShiftAndBrokenAsset},
		{Key: "slow_queries", Label: "Slow DB Queries (+280ms)", Description: "Injects 280ms per query latency regression on orders/transfers", Active: f.SlowQueries},
		{Key: "schema_drift", Label: "OpenAPI Schema Drift", Description: "Returns string amount_cents, omits currency & invalid status", Active: f.SchemaDrift},
		{Key: "intermittent_500", Label: "Intermittent HTTP 500", Description: "Fails every 2nd request on /api/orders & /api/transfers", Active: f.Intermittent500},
		{Key: "xss_and_csrf_bypass", Label: "Reflected XSS & CSRF Bypass", Description: "Renders unescaped search input & disables CSRF checks", Active: f.XSSAndCSRFBypass},
	}
}

func FmtFloat(v float64, decimals int) string {
	return fmt.Sprintf("%.*f", decimals, v)
}

func FmtInt(v int) string {
	return fmt.Sprintf("%d", v)
}

func FmtInt64(v int64) string {
	return fmt.Sprintf("%d", v)
}

func TraceURL(jaegerURL, traceID string) string {
	return strings.TrimRight(jaegerURL, "/") + "/trace/" + traceID
}
