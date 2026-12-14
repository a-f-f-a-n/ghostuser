package triage

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"

	"github.com/ghostuser/control-plane/internal/models"
)

var (
	uuidRe      = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)
	isoTimeRe   = regexp.MustCompile(`\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z?`)
	orderIDRe   = regexp.MustCompile(`/(ord|tx)-[a-zA-Z0-9_-]+`)
	lineColRe   = regexp.MustCompile(`:\d+:\d+`)
	hexTokenRe  = regexp.MustCompile(`\b[0-9a-fA-F]{16,64}\b`)
	multiNumRe  = regexp.MustCompile(`\b\d{4,}\b`)
	multiSpcRe  = regexp.MustCompile(`\s+`)
)

func NormalizeEndpoint(ep string) string {
	ep = strings.TrimSpace(ep)
	if ep == "" {
		return "/"
	}
	if idx := strings.Index(ep, "?"); idx >= 0 {
		ep = ep[:idx]
	}
	ep = orderIDRe.ReplaceAllString(ep, "/:id")
	ep = uuidRe.ReplaceAllString(ep, ":uuid")
	return ep
}

func NormalizeStackTrace(st string) string {
	s := strings.TrimSpace(st)
	s = orderIDRe.ReplaceAllString(s, "/:id")
	s = uuidRe.ReplaceAllString(s, "<uuid>")
	s = isoTimeRe.ReplaceAllString(s, "<ts>")
	s = lineColRe.ReplaceAllString(s, ":<line>:<col>")
	s = hexTokenRe.ReplaceAllString(s, "<hex>")
	s = multiNumRe.ReplaceAllString(s, "<num>")
	s = multiSpcRe.ReplaceAllString(s, " ")
	if len(s) > 240 {
		s = s[:240]
	}
	return s
}

func NormalizeSelector(sel string) string {
	return strings.TrimSpace(multiSpcRe.ReplaceAllString(sel, " "))
}

func NormalizeTitle(title string) string {
	s := strings.ToLower(strings.TrimSpace(title))
	s = orderIDRe.ReplaceAllString(s, "/:id")
	s = uuidRe.ReplaceAllString(s, "<uuid>")
	s = multiSpcRe.ReplaceAllString(s, " ")
	return s
}

func ComputeFingerprint(d models.DefectFinding) string {
	var canonical string
	if code := strings.ToUpper(strings.TrimSpace(d.Code)); code != "" {
		canonical = strings.Join([]string{
			strings.ToLower(strings.TrimSpace(d.Category)),
			code,
			NormalizeEndpoint(d.Endpoint),
			NormalizeSelector(d.Selector),
		}, "|")
	} else {
		canonical = strings.Join([]string{
			strings.ToLower(strings.TrimSpace(d.Category)),
			NormalizeEndpoint(d.Endpoint),
			NormalizeSelector(d.Selector),
			NormalizeStackTrace(d.StackTrace),
			NormalizeTitle(d.Title),
		}, "|")
	}
	sum := sha256.Sum256([]byte(canonical))
	return "fp_" + hex.EncodeToString(sum[:8])
}

func severityRank(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func DeduplicateFindings(findings []models.DefectFinding) []models.DefectFinding {
	byFP := make(map[string]int)
	out := make([]models.DefectFinding, 0, len(findings))
	for _, f := range findings {
		if f.Fingerprint == "" {
			f.Fingerprint = ComputeFingerprint(f)
		}
		if f.Occurrences <= 0 {
			f.Occurrences = 1
		}
		if idx, exists := byFP[f.Fingerprint]; exists {
			out[idx].Occurrences += f.Occurrences
			if severityRank(f.Severity) > severityRank(out[idx].Severity) {
				out[idx].Severity = f.Severity
			}
			if out[idx].Code == "" && f.Code != "" {
				out[idx].Code = f.Code
			}
			if len(out[idx].Evidence) == 0 && len(f.Evidence) > 0 {
				out[idx].Evidence = f.Evidence
			}
			if out[idx].ReproCurl == "" && f.ReproCurl != "" {
				out[idx].ReproCurl = f.ReproCurl
			}
			if out[idx].ReproPlaywright == "" && f.ReproPlaywright != "" {
				out[idx].ReproPlaywright = f.ReproPlaywright
			}
			if out[idx].ScreenshotPath == "" && f.ScreenshotPath != "" {
				out[idx].ScreenshotPath = f.ScreenshotPath
			}
			if out[idx].TraceZipPath == "" && f.TraceZipPath != "" {
				out[idx].TraceZipPath = f.TraceZipPath
			}
			if out[idx].HarPath == "" && f.HarPath != "" {
				out[idx].HarPath = f.HarPath
			}
			if out[idx].ConsoleLogPath == "" && f.ConsoleLogPath != "" {
				out[idx].ConsoleLogPath = f.ConsoleLogPath
			}
			continue
		}
		byFP[f.Fingerprint] = len(out)
		out = append(out, f)
	}
	return out
}
