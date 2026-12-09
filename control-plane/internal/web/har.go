package web

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"github.com/ghostuser/control-plane/internal/models"
	"github.com/ghostuser/control-plane/templates"
)

type rawHAR struct {
	Log struct {
		Entries []struct {
			Time    float64 `json:"time"`
			Request struct {
				Method string `json:"method"`
				URL    string `json:"url"`
			} `json:"request"`
			Response struct {
				Status  int `json:"status"`
				Content struct {
					MimeType string `json:"mimeType"`
				} `json:"content"`
			} `json:"response"`
		} `json:"entries"`
	} `json:"log"`
}

type rawConsoleEntry struct {
	TS   string `json:"ts"`
	Type string `json:"type"`
	Text string `json:"text"`
}

func buildArtifactViews(artifactsDir string, run models.RunRecord) []templates.PersonaArtifactView {
	out := make([]templates.PersonaArtifactView, 0, len(run.PersonaResults))
	for _, pr := range run.PersonaResults {
		view := templates.PersonaArtifactView{
			Persona: pr.Persona,
		}
		if pr.ScreenshotPath != "" {
			view.ScreenshotURL = "/artifacts/" + strings.TrimLeft(pr.ScreenshotPath, "/")
		}
		if pr.TraceZipPath != "" {
			view.TraceZipURL = "/artifacts/" + strings.TrimLeft(pr.TraceZipPath, "/")
		}
		if pr.HarPath != "" {
			view.HarURL = "/artifacts/" + strings.TrimLeft(pr.HarPath, "/")
			view.HarEntries = parseHAREntries(artifactsDir, pr.HarPath)
		}
		if pr.ConsoleLogPath != "" {
			view.ConsoleLogURL = "/artifacts/" + strings.TrimLeft(pr.ConsoleLogPath, "/")
			view.ConsoleEntries = parseConsoleEntries(artifactsDir, pr.ConsoleLogPath)
		}
		if pr.ReplayPath != "" {
			view.ReplayURL = "/artifacts/" + strings.TrimLeft(pr.ReplayPath, "/")
		}
		out = append(out, view)
	}
	return out
}

func parseHAREntries(artifactsDir, relPath string) []templates.HAREntryView {
	fullPath, ok := safeJoinArtifact(artifactsDir, relPath)
	if !ok {
		return nil
	}
	raw, err := os.ReadFile(fullPath)
	if err != nil {
		return nil
	}
	var parsed rawHAR
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil
	}
	maxEntries := len(parsed.Log.Entries)
	if maxEntries > 60 {
		maxEntries = 60
	}
	out := make([]templates.HAREntryView, 0, maxEntries)
	for i := 0; i < maxEntries; i++ {
		e := parsed.Log.Entries[i]
		out = append(out, templates.HAREntryView{
			Method:     e.Request.Method,
			URL:        e.Request.URL,
			Status:     e.Response.Status,
			MimeType:   e.Response.Content.MimeType,
			DurationMs: int(e.Time),
		})
	}
	return out
}

func parseConsoleEntries(artifactsDir, relPath string) []templates.ConsoleEntryView {
	fullPath, ok := safeJoinArtifact(artifactsDir, relPath)
	if !ok {
		return nil
	}
	raw, err := os.ReadFile(fullPath)
	if err != nil {
		return nil
	}
	var entries []rawConsoleEntry
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil
	}
	out := make([]templates.ConsoleEntryView, 0, len(entries))
	for _, ce := range entries {
		out = append(out, templates.ConsoleEntryView{
			Timestamp: ce.TS,
			Type:      ce.Type,
			Text:      ce.Text,
		})
	}
	return out
}

func safeJoinArtifact(root, rel string) (string, bool) {
	if root == "" || rel == "" {
		return "", false
	}
	cleanRoot := filepath.Clean(root)
	cleanRel := filepath.Clean(strings.TrimLeft(rel, "/"))
	if cleanRel == "." || strings.HasPrefix(cleanRel, "..") {
		return "", false
	}
	joined := filepath.Join(cleanRoot, cleanRel)
	if !strings.HasPrefix(joined, cleanRoot+string(filepath.Separator)) {
		return "", false
	}
	return joined, true
}
