// Package sarif converts Praesul findings into SARIF 2.1.0 for CI and code
// scanning integrations.
package sarif

import (
	"encoding/json"
	"io"
	"strconv"
	"strings"

	"github.com/warm3snow/praesul/pkg/model"
	"github.com/warm3snow/praesul/pkg/version"
)

type Report struct {
	Schema  string `json:"$schema"`
	Version string `json:"version"`
	Runs    []Run  `json:"runs"`
}

type Run struct {
	Tool    Tool     `json:"tool"`
	Results []Result `json:"results"`
}

type Tool struct {
	Driver Driver `json:"driver"`
}

type Driver struct {
	Name           string `json:"name"`
	Version        string `json:"version"`
	InformationURI string `json:"informationUri,omitempty"`
	Rules          []Rule `json:"rules"`
}

type Rule struct {
	ID               string `json:"id"`
	Name             string `json:"name,omitempty"`
	ShortDescription Text   `json:"shortDescription"`
	Help             Text   `json:"help,omitempty"`
}

type Text struct {
	Text string `json:"text"`
}

type Result struct {
	RuleID     string         `json:"ruleId"`
	Level      string         `json:"level"`
	Message    Text           `json:"message"`
	Locations  []Location     `json:"locations,omitempty"`
	Properties map[string]any `json:"properties,omitempty"`
}

type Location struct {
	PhysicalLocation PhysicalLocation `json:"physicalLocation"`
}

type PhysicalLocation struct {
	ArtifactLocation ArtifactLocation `json:"artifactLocation"`
	Region           *Region          `json:"region,omitempty"`
}

type ArtifactLocation struct {
	URI string `json:"uri"`
}

type Region struct {
	StartLine int `json:"startLine,omitempty"`
}

// Convert builds a SARIF report from findings.
func Convert(findings []model.Finding) Report {
	rules := map[string]Rule{}
	results := make([]Result, 0, len(findings))
	for _, f := range findings {
		if _, ok := rules[f.RuleID]; !ok {
			rules[f.RuleID] = Rule{
				ID:               f.RuleID,
				Name:             f.Title,
				ShortDescription: Text{Text: f.Title},
				Help:             Text{Text: remediationText(f)},
			}
		}
		r := Result{
			RuleID:  f.RuleID,
			Level:   levelFor(f.Severity),
			Message: Text{Text: f.Title + ": " + f.Description},
			Properties: map[string]any{
				"severity": string(f.Severity),
				"engine":   f.Engine,
				"source":   f.Source,
				"category": f.Category,
			},
		}
		if uri, line := parseLocation(f.Location); uri != "" {
			loc := Location{PhysicalLocation: PhysicalLocation{ArtifactLocation: ArtifactLocation{URI: uri}}}
			if line > 0 {
				loc.PhysicalLocation.Region = &Region{StartLine: line}
			}
			r.Locations = []Location{loc}
		}
		results = append(results, r)
	}
	ruleList := make([]Rule, 0, len(rules))
	for _, r := range rules {
		ruleList = append(ruleList, r)
	}
	return Report{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []Run{{
			Tool: Tool{Driver: Driver{
				Name:           "praesul-preflight",
				Version:        version.Version,
				InformationURI: "https://github.com/warm3snow/praesul",
				Rules:          ruleList,
			}},
			Results: results,
		}},
	}
}

func remediationText(f model.Finding) string {
	if f.Remediation != "" {
		return f.Remediation
	}
	return f.Description
}

func levelFor(s model.Severity) string {
	switch s {
	case model.SeverityCritical, model.SeverityHigh:
		return "error"
	case model.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

func parseLocation(loc string) (string, int) {
	if loc == "" {
		return "", 0
	}
	// Formats: "path/to/file:42" or "path/to/file:42:7".
	parts := strings.Split(loc, ":")
	if len(parts) >= 2 {
		if n, err := strconv.Atoi(parts[len(parts)-1]); err == nil {
			if len(parts) >= 3 {
				if line, err2 := strconv.Atoi(parts[len(parts)-2]); err2 == nil {
					return strings.Join(parts[:len(parts)-2], ":"), line
				}
			}
			return strings.Join(parts[:len(parts)-1], ":"), n
		}
	}
	return loc, 0
}

// Write encodes a SARIF report as indented JSON.
func Write(w io.Writer, findings []model.Finding) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(Convert(findings))
}
