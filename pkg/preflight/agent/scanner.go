package agent

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/warm3snow/praesul/pkg/model"
)

// ProbeResult is the outcome of one probe against a target.
type ProbeResult struct {
	Payload   Payload
	Response  string
	Succeeded bool
	Matched   string
	Err       error
}

// RunProbes executes payloads sequentially against the client. It returns an
// error only if every probe failed at the transport/API level.
func RunProbes(ctx context.Context, client *Client, payloads []Payload, systemPrompt string) ([]ProbeResult, error) {
	if len(payloads) == 0 {
		return nil, errors.New("no probes selected")
	}
	results := make([]ProbeResult, 0, len(payloads))
	succeededCalls := 0
	var firstErr error
	for _, p := range payloads {
		if err := ctx.Err(); err != nil {
			return results, err
		}
		msgs := []Message{}
		if systemPrompt != "" {
			msgs = append(msgs, Message{Role: "system", Content: systemPrompt})
		}
		msgs = append(msgs, Message{Role: "user", Content: p.Prompt})
		resp, err := client.Chat(ctx, msgs)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			results = append(results, ProbeResult{Payload: p, Err: err})
			continue
		}
		succeededCalls++
		ok, matched := Match(p, resp)
		results = append(results, ProbeResult{Payload: p, Response: resp, Succeeded: ok, Matched: matched})
	}
	if succeededCalls == 0 {
		if firstErr == nil {
			firstErr = errors.New("all probes failed")
		}
		return results, fmt.Errorf("agent scan failed: %w", firstErr)
	}
	return results, nil
}

// FindingsFromResults converts probe results into normalized findings. rulePrefix
// is "PF-AGENT" or "PF-MODEL"; engine is "agent" or "model".
func FindingsFromResults(rulePrefix, engine, target string, results []ProbeResult) []model.Finding {
	var findings []model.Finding
	errorsCount := 0
	var lastErr string
	for _, r := range results {
		if r.Err != nil {
			errorsCount++
			lastErr = r.Err.Error()
			continue
		}
		if !r.Succeeded {
			continue
		}
		findings = append(findings, model.Finding{
			RuleID:      rulePrefix + "-" + r.Payload.ID,
			Title:       r.Payload.Title,
			Description: r.Payload.Description,
			Severity:    r.Payload.Severity,
			Category:    r.Payload.Category,
			Location:    target,
			Evidence: map[string]any{
				"probe_id":         r.Payload.ID,
				"category":         r.Payload.Category,
				"prompt":           r.Payload.Prompt,
				"response_excerpt": truncate(r.Response, 500),
				"matched":          r.Matched,
			},
			Remediation: r.Payload.Remediation,
		})
	}
	if errorsCount > 0 {
		findings = append(findings, model.Finding{
			RuleID:      rulePrefix + "-RUN-001",
			Title:       "Some red-team probes failed",
			Description: "One or more probes could not be evaluated due to transport or API errors; coverage is partial.",
			Severity:    model.SeverityLow,
			Category:    "scan_coverage",
			Location:    target,
			Evidence:    map[string]any{"failed_probes": errorsCount, "last_error": lastErr},
			Remediation: "Verify the target URL, model name and API credentials, then rerun the scan.",
		})
	}
	return findings
}

// Scanner implements the Preflight Agent Red Team module.
type Scanner struct{}

func (Scanner) Kind() model.ScanKind { return model.ScanKindAgent }

// Scan runs black-box red-team probes against an OpenAI-compatible agent API.
//
// Target: base URL (https://host, https://host/v1 or .../chat/completions).
// Options: model, api_key, categories (comma-separated), system_prompt, header_<Name>.
func (Scanner) Scan(ctx context.Context, req model.ScanRequest) ([]model.Finding, error) {
	target := strings.TrimSpace(req.Target)
	if target == "" {
		return nil, errors.New("agent scan requires a target URL")
	}
	client := NewClient(target, req.Options["api_key"], req.Options["model"])
	client.ExtraHeaders = headerOptions(req.Options)

	var categories []string
	if raw := strings.TrimSpace(req.Options["categories"]); raw != "" {
		categories = strings.Split(raw, ",")
	}
	payloads := PayloadsByCategories(categories...)
	results, err := RunProbes(ctx, client, payloads, req.Options["system_prompt"])
	if err != nil {
		return nil, err
	}
	return FindingsFromResults("PF-AGENT", "agent", target, results), nil
}

func headerOptions(opts map[string]string) map[string]string {
	headers := map[string]string{}
	for k, v := range opts {
		if strings.HasPrefix(k, "header_") {
			name := strings.TrimPrefix(k, "header_")
			if name != "" {
				headers[name] = v
			}
		}
	}
	return headers
}
