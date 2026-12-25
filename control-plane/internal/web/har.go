package web

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/ghostuser/control-plane/internal/models"
	"github.com/ghostuser/control-plane/templates"
)

const (
	maxArtifactParseBytes = 10 << 20 // 10 MiB
	maxConsoleEntriesView = 200
)

var errInvalidArtifactPath = errors.New("invalid artifact path")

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

func readBoundedArtifact(fullPath string, maxBytes int64) ([]byte, bool) {
	f, err := os.Open(fullPath)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || fi.IsDir() || fi.Size() > maxBytes {
		return nil, false
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || int64(len(raw)) > maxBytes {
		return nil, false
	}
	return raw, true
}

func parseHAREntries(artifactsDir, relPath string) []templates.HAREntryView {
	fullPath, err := safeJoinArtifact(artifactsDir, relPath)
	if err != nil {
		return nil
	}
	raw, ok := readBoundedArtifact(fullPath, maxArtifactParseBytes)
	if !ok {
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
	fullPath, err := safeJoinArtifact(artifactsDir, relPath)
	if err != nil {
		return nil
	}
	raw, ok := readBoundedArtifact(fullPath, maxArtifactParseBytes)
	if !ok {
		return nil
	}
	var entries []rawConsoleEntry
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil
	}
	if len(entries) > maxConsoleEntriesView {
		entries = entries[:maxConsoleEntriesView]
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

func isSafeArtifactSegment(seg string) bool {
	if seg == "" || seg == "." || seg == ".." {
		return false
	}
	return !strings.ContainsAny(seg, `/\`+"\x00")
}

func safeJoinArtifact(root, rel string) (string, error) {
	if root == "" || rel == "" {
		return "", errInvalidArtifactPath
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", errInvalidArtifactPath
	}
	cleanRel := filepath.Clean(strings.TrimLeft(rel, "/"))
	if cleanRel == "." || cleanRel == "" || strings.HasPrefix(cleanRel, "..") || filepath.IsAbs(cleanRel) {
		return "", errInvalidArtifactPath
	}
	joined := filepath.Join(absRoot, cleanRel)
	lexRel, err := filepath.Rel(absRoot, joined)
	if err != nil || lexRel == "." || strings.HasPrefix(lexRel, "..") {
		return "", errInvalidArtifactPath
	}

	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return "", err
	}
	realTarget, err := filepath.EvalSymlinks(joined)
	if err != nil {
		// Detect dangling symlinks or symlinked parent dirs pointing outside realRoot
		if info, lerr := os.Lstat(joined); lerr == nil && info.Mode()&os.ModeSymlink != 0 {
			return "", errInvalidArtifactPath
		}
		if realParent, perr := filepath.EvalSymlinks(filepath.Dir(joined)); perr == nil {
			if pRel, rerr := filepath.Rel(realRoot, realParent); rerr != nil || strings.HasPrefix(pRel, "..") {
				return "", errInvalidArtifactPath
			}
		}
		return "", err
	}
	realRel, err := filepath.Rel(realRoot, realTarget)
	if err != nil || realRel == "." || strings.HasPrefix(realRel, "..") {
		return "", errInvalidArtifactPath
	}
	return realTarget, nil
}
