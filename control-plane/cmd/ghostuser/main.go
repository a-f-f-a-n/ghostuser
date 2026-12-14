package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"

	"github.com/ghostuser/control-plane/internal/remediation"
)

func main() {
	sub := "serve"
	args := os.Args[1:]
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		args = args[1:]
	}

	switch sub {
	case "serve":
		runServe()
	case "canary":
		runCanaryDaemon()
	case "gate":
		if err := runGate(args); err != nil {
			log.Printf("ghostuser gate failed: %v", err)
			os.Exit(1)
		}
	case "replay":
		if err := runReplay(args); err != nil {
			log.Printf("ghostuser replay failed: %v", err)
			os.Exit(1)
		}
	case "remediate":
		if err := runRemediate(args); err != nil {
			log.Printf("ghostuser remediate failed: %v", err)
			switch {
			case errors.Is(err, remediation.ErrCircuitOpen):
				os.Exit(3)
			case errors.Is(err, errInvalidArgs):
				os.Exit(2)
			default:
				os.Exit(1)
			}
		}
	default:
		log.Fatalf("unknown subcommand %q (expected serve | canary | gate | replay | remediate)", sub)
	}
}

func sanitizeArtifactSegment(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

func doTargetJSONRequest(client *http.Client, method, endpoint string, body []byte) error {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, endpoint, reader)
	if err != nil {
		return fmt.Errorf("%s %s: %w", method, endpoint, err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("%s %s: %w", method, endpoint, err)
	}
	defer resp.Body.Close()
	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%s %s returned HTTP %d: %s", method, endpoint, resp.StatusCode, string(respBytes))
	}
	return nil
}

func stringField(m map[string]any, key string) string {
	v, _ := m[key].(string)
	return v
}
