package llm

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/example/pry/go-client/pkg/engine"
)

type Summary struct {
	Category string `json:"category"`
	Reason   string `json:"reason"`
}

func Summarize(endpoint string, report *engine.Report) (string, error) {
	if endpoint == "" {
		return "", nil
	}

	var triggered []map[string]any
	for _, t := range report.Triggered {
		for _, f := range t.Findings {
			for _, a := range f.Anomalies {
				triggered = append(triggered, map[string]any{
					"step_index": a.StepIndex,
					"class":      a.Class,
					"severity":   a.Severity,
					"detail":     a.Detail,
				})
			}
		}
	}

	body := map[string]any{
		"model": "gpt-4o-mini",
		"messages": []map[string]any{
			{
				"role": "user",
				"content": fmt.Sprintf(
					"Summarize the following security anomalies into one short category name and reason. JSON only. %s",
					encode(triggered),
				),
			},
		},
	}

	req, err := http.NewRequest("POST", endpoint, bytes.NewReader(mustMarshal(body)))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}

	var parsed struct {
		Content string `json:"content"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return "", err
	}

	var s Summary
	if err := json.Unmarshal([]byte(parsed.Content), &s); err != nil {
		return parsed.Content, nil
	}
	return fmt.Sprintf("%s: %s", s.Category, s.Reason), nil
}

func SummarizeRaw(endpoint, raw string) (string, error) {
	if endpoint == "" {
		return "", fmt.Errorf("endpoint is required")
	}
	content := fmt.Sprintf(
		"Summarize the following security anomalies into one short category name and reason. JSON only. %s",
		raw,
	)
	body := map[string]any{
		"model": "gpt-4o-mini",
		"messages": []map[string]any{
			{"role": "user", "content": content},
		},
	}
	req, err := http.NewRequest("POST", endpoint, bytes.NewReader(mustMarshal(body)))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	var parsed struct {
		Content string `json:"content"`
	}
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return "", err
	}
	var s Summary
	if err := json.Unmarshal([]byte(parsed.Content), &s); err != nil {
		return parsed.Content, nil
	}
	return fmt.Sprintf("%s: %s", s.Category, s.Reason), nil
}

func mustMarshal(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

func encode(v []map[string]any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
