package triage

import (
	"fmt"
	"strings"

	"github.com/ghostuser/control-plane/internal/models"
)

func escapeMDCell(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "|", `\|`)
	return s
}

func safeCodeBlock(lang, body string) string {
	maxRun := 2
	run := 0
	for i := 0; i < len(body); i++ {
		if body[i] == '`' {
			run++
			if run > maxRun {
				maxRun = run
			}
		} else {
			run = 0
		}
	}
	fence := strings.Repeat("`", maxRun+1)
	return fence + lang + "\n" + body + "\n" + fence + "\n"
}

func RenderMarkdownReport(run models.RunRecord, jaegerUIURL string) string {
	var b strings.Builder
	b.WriteString("<!-- ghostuser-pr-gate -->\n")

	badge := "PASSED"
	if !run.GateReport.Passed {
		badge = "FAILED (Regression Gate Blocked)"
	} else if len(run.Defects) > 0 {
		badge = "PASSED (Known Baselined Defects Only)"
	}

	b.WriteString(fmt.Sprintf("## GhostUser Autonomous QA & Reliability Report — **%s**\n\n", badge))
	b.WriteString(fmt.Sprintf("- **Run ID:** `%s` | **Branch:** `%s` | **Mode:** `%s` | **Duration:** `%dms`\n",
		escapeMDCell(run.ID), escapeMDCell(run.Branch), escapeMDCell(string(run.Mode)), run.DurationMs))
	if run.TraceID != "" {
		if jaegerUIURL != "" {
			b.WriteString(fmt.Sprintf("- **Trace ID:** [`%s`](%s/trace/%s)\n",
				escapeMDCell(run.TraceID), strings.TrimRight(jaegerUIURL, "/"), escapeMDCell(run.TraceID)))
		} else {
			b.WriteString(fmt.Sprintf("- **Trace ID:** `%s`\n", escapeMDCell(run.TraceID)))
		}
	}
	b.WriteString(fmt.Sprintf("- **Summary:** P95 Step Latency `%.1fms` · LCP `%.0fms` · CLS `%.4f` · Console Errors `%d` · Schema Drift `%d`\n\n",
		run.P95LatencyMs, run.LCPMs, run.CLS, run.ConsoleErrors, run.SchemaDrift))

	if len(run.GateReport.Reasons) > 0 {
		b.WriteString("### Gate Failure Reasons\n")
		for _, r := range run.GateReport.Reasons {
			b.WriteString(fmt.Sprintf("- %s\n", escapeMDCell(r)))
		}
		b.WriteString("\n")
	}

	if len(run.GateReport.Diffs) > 0 {
		b.WriteString("### Baseline vs Current Diff\n")
		b.WriteString("| Subject | Metric | Baseline | Current | Delta | Rule | Status |\n")
		b.WriteString("| --- | --- | ---: | ---: | ---: | --- | --- |\n")
		for _, d := range run.GateReport.Diffs {
			st := "PASS"
			if d.Regressed {
				st = "REGRESSED"
			}
			b.WriteString(fmt.Sprintf("| `%s` | `%s` | %.2f | %.2f | %+.1f%% | %s | **%s** |\n",
				escapeMDCell(d.Subject), escapeMDCell(d.Metric), d.BaselineValue, d.CurrentValue, d.DeltaPercent, escapeMDCell(d.ThresholdRule), st))
		}
		b.WriteString("\n")
	}

	b.WriteString(fmt.Sprintf("### Deduplicated Defect Triage (%d unique)\n", len(run.Defects)))
	if len(run.Defects) == 0 {
		b.WriteString("No defects detected across browser chaos personas or stateful OpenAPI fuzzing.\n\n")
	} else {
		b.WriteString("| Fingerprint | Severity | Category | Persona | Endpoint | Title | Hits |\n")
		b.WriteString("| --- | --- | --- | --- | --- | --- | ---: |\n")
		for _, d := range run.Defects {
			b.WriteString(fmt.Sprintf("| `%s` | **%s** | `%s` | `%s` | `%s` | %s | %d |\n",
				escapeMDCell(d.Fingerprint), escapeMDCell(strings.ToUpper(d.Severity)), escapeMDCell(d.Category), escapeMDCell(d.Persona), escapeMDCell(d.Endpoint), escapeMDCell(d.Title), d.Occurrences))
		}
		b.WriteString("\n<details>\n<summary>Minimal Reproduction Snippets (curl & Playwright)</summary>\n\n")
		for _, d := range run.Defects {
			b.WriteString(fmt.Sprintf("#### `%s` — %s\n", escapeMDCell(d.Fingerprint), escapeMDCell(d.Title)))
			b.WriteString(fmt.Sprintf("- **Trace:** `%s` (`traceparent`: `%s`)\n", escapeMDCell(d.TraceID), escapeMDCell(d.Traceparent)))
			if d.Selector != "" {
				b.WriteString(fmt.Sprintf("- **Selector:** `%s`\n", escapeMDCell(d.Selector)))
			}
			if d.ReproCurl != "" {
				b.WriteString(safeCodeBlock("bash", d.ReproCurl))
			}
			if d.ReproPlaywright != "" {
				b.WriteString(safeCodeBlock("ts", d.ReproPlaywright))
			}
		}
		b.WriteString("</details>\n\n")
	}

	if len(run.GateReport.TestPlan) > 0 {
		b.WriteString("### Generated QA Test Plan\n")
		for _, item := range run.GateReport.TestPlan {
			b.WriteString(fmt.Sprintf("- [ ] **[%s] %s** (`%s`): %s — _%s_\n",
				escapeMDCell(item.Priority), escapeMDCell(item.Area), escapeMDCell(item.Endpoint), escapeMDCell(item.Scenario), escapeMDCell(item.Verification)))
		}
		b.WriteString("\n")
	}

	return b.String()
}
