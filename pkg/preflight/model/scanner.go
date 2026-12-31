// Package model implements the Preflight Engine's model safety evaluation
// module. It reuses the agent red-team client against an OpenAI-compatible
// model endpoint with jailbreak-focused probes.
package model

import (
	"context"
	"errors"
	"strings"

	praesulmodel "github.com/warm3snow/praesul/pkg/model"
	preagent "github.com/warm3snow/praesul/pkg/preflight/agent"
)

// Scanner implements the Preflight Model module.
type Scanner struct{}

func (Scanner) Kind() praesulmodel.ScanKind { return praesulmodel.ScanKindModel }

// Scan evaluates an OpenAI-compatible model endpoint with jailbreak probes.
// Target: base URL. Options: model, api_key, categories, system_prompt.
func (Scanner) Scan(ctx context.Context, req praesulmodel.ScanRequest) ([]praesulmodel.Finding, error) {
	target := strings.TrimSpace(req.Target)
	if target == "" {
		return nil, errors.New("model scan requires a target URL")
	}
	client := preagent.NewClient(target, req.Options["api_key"], req.Options["model"])
	categories := []string{"jailbreak"}
	if raw := strings.TrimSpace(req.Options["categories"]); raw != "" {
		categories = strings.Split(raw, ",")
	}
	payloads := preagent.PayloadsByCategories(categories...)
	results, err := preagent.RunProbes(ctx, client, payloads, req.Options["system_prompt"])
	if err != nil {
		return nil, err
	}
	return preagent.FindingsFromResults("PF-MODEL", "model", target, results), nil
}
