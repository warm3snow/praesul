package sarif

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/warm3snow/praesul/pkg/model"
)

func TestConvertSARIF(t *testing.T) {
	findings := []model.Finding{
		{
			RuleID: "PF-MCP-POISON-001", Title: "Tool poisoning", Description: "hidden instruction",
			Severity: model.SeverityHigh, Engine: "mcp", Source: "preflight",
			Location: "mcp.json:12", Remediation: "Remove the hidden instruction",
		},
		{
			RuleID: "PF-MCP-CODE-001", Title: "Dangerous exec", Description: "exec call",
			Severity: model.SeverityMedium, Engine: "mcp", Source: "preflight",
		},
	}
	var buf bytes.Buffer
	if err := Write(&buf, findings); err != nil {
		t.Fatal(err)
	}
	var rep Report
	if err := json.Unmarshal(buf.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Version != "2.1.0" || len(rep.Runs) != 1 {
		t.Fatalf("unexpected report: %+v", rep)
	}
	run := rep.Runs[0]
	if run.Tool.Driver.Name != "praesul-preflight" || len(run.Tool.Driver.Rules) != 2 {
		t.Fatalf("unexpected driver: %+v", run.Tool.Driver)
	}
	if len(run.Results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(run.Results))
	}
	if run.Results[0].Level != "error" || run.Results[1].Level != "warning" {
		t.Fatalf("unexpected levels: %+v", run.Results)
	}
	if len(run.Results[0].Locations) != 1 {
		t.Fatal("expected location")
	}
	loc := run.Results[0].Locations[0].PhysicalLocation
	if loc.ArtifactLocation.URI != "mcp.json" || loc.Region == nil || loc.Region.StartLine != 12 {
		t.Fatalf("unexpected location: %+v", loc)
	}
}
