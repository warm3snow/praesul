// Package infra implements the Preflight Engine's AI infrastructure scanner:
// it fingerprints exposed AI services, checks unauthenticated management
// endpoints and matches detected versions against a built-in advisory table.
package infra

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/warm3snow/praesul/pkg/model"
)

// Advisory is a known-vulnerable version range for an AI infrastructure product.
type Advisory struct {
	Product       string         `json:"product"`
	CVE           string         `json:"cve"`
	Title         string         `json:"title"`
	AffectedBelow string         `json:"affected_below"` // exclusive minimum fixed version
	Severity      model.Severity `json:"severity"`
	Remediation   string         `json:"remediation"`
}

// Advisories is the built-in sample advisory feed. Production deployments can
// extend it from an external feed; entries are limited to well-known issues.
var Advisories = []Advisory{
	{
		Product: "Ollama", CVE: "CVE-2024-37032", Title: "Ollama path traversal leading to remote code execution (Probllama)",
		AffectedBelow: "0.1.34", Severity: model.SeverityCritical,
		Remediation: "Upgrade Ollama to 0.1.34 or later and do not expose the API to untrusted networks.",
	},
	{
		Product: "Ollama", CVE: "CVE-2024-45436", Title: "Ollama zip extraction path traversal",
		AffectedBelow: "0.1.47", Severity: model.SeverityHigh,
		Remediation: "Upgrade Ollama to 0.1.47 or later.",
	},
}

// Scanner implements the Preflight Infra module.
type Scanner struct {
	HTTPClient *http.Client
}

func (Scanner) Kind() model.ScanKind { return model.ScanKindInfra }

// Scan probes a target URL and returns infrastructure findings.
func (s *Scanner) Scan(ctx context.Context, req model.ScanRequest) ([]model.Finding, error) {
	target := strings.TrimSpace(req.Target)
	if target == "" {
		return nil, errors.New("infra scan requires a target URL")
	}
	u, err := url.Parse(target)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("invalid infra target URL %q", target)
	}
	client := s.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	base := strings.TrimRight(target, "/")
	root := probeGET(ctx, client, base)
	if root.err != nil {
		return nil, fmt.Errorf("infra target unreachable: %w", root.err)
	}

	var findings []model.Finding
	if u.Scheme == "http" {
		findings = append(findings, model.Finding{
			RuleID: "PF-INFRA-NET-001", Title: "AI service exposed over plaintext HTTP",
			Description: fmt.Sprintf("The target %s serves traffic over plaintext HTTP.", u.Host),
			Severity:    model.SeverityMedium, Category: "insecure_transport", Location: target,
			Evidence:    map[string]any{"url": target},
			Remediation: "Terminate TLS in front of the service and redirect HTTP to HTTPS.",
		})
	}

	bodyLower := strings.ToLower(root.body)
	headersLower := flattenHeaders(root.headers)

	// Fingerprint products from the root response.
	product := ""
	version := ""
	switch {
	case strings.Contains(headersLower, "ollama") || strings.Contains(bodyLower, "ollama is running"):
		product = "Ollama"
	case strings.Contains(bodyLower, "jupyter") || strings.Contains(headersLower, "tornadoserver"):
		product = "Jupyter"
	case strings.Contains(bodyLower, "ray dashboard") || strings.Contains(bodyLower, "ray version"):
		product = "Ray"
	case strings.Contains(bodyLower, "gradio"):
		product = "Gradio"
	case strings.Contains(bodyLower, "litellm"):
		product = "LiteLLM"
	case strings.Contains(bodyLower, "open webui"):
		product = "Open WebUI"
	case strings.Contains(bodyLower, "comfyui"):
		product = "ComfyUI"
	case strings.Contains(bodyLower, "n8n"):
		product = "n8n"
	case strings.Contains(bodyLower, "dify"):
		product = "Dify"
	case strings.Contains(bodyLower, "vllm"):
		product = "vLLM"
	}

	// Probe known unauthenticated management endpoints. A 401/403 means the
	// endpoint is protected; 404/405 means it is absent.
	ollamaTags := probeGET(ctx, client, base+"/api/tags")
	ollamaVersion := probeGET(ctx, client, base+"/api/version")
	if ollamaTags.status == http.StatusOK && strings.Contains(ollamaTags.body, `"models"`) {
		if product == "" {
			product = "Ollama"
		}
		findings = append(findings, model.Finding{
			RuleID: "PF-INFRA-EXPOSE-001", Title: "Ollama API exposed without authentication",
			Description: "The Ollama /api/tags endpoint is reachable without authentication, allowing model enumeration and likely model execution.",
			Severity:    model.SeverityHigh, Category: "exposed_service", Location: target + "/api/tags",
			Evidence:    map[string]any{"endpoint": "/api/tags", "status": ollamaTags.status},
			Remediation: "Bind Ollama to localhost or place it behind an authenticated reverse proxy with egress controls.",
		})
	}
	if ollamaVersion.status == http.StatusOK {
		var v struct {
			Version string `json:"version"`
		}
		if decodeJSON(ollamaVersion.body, &v) && v.Version != "" {
			version = v.Version
		}
	}

	jupyter := probeGET(ctx, client, base+"/api/contents")
	if jupyter.status == http.StatusOK && strings.HasPrefix(strings.TrimSpace(jupyter.body), "[") {
		findings = append(findings, model.Finding{
			RuleID: "PF-INFRA-EXPOSE-002", Title: "Jupyter API exposed without authentication",
			Description: "The Jupyter contents API returned data without authentication, allowing notebook and file access.",
			Severity:    model.SeverityHigh, Category: "exposed_service", Location: target + "/api/contents",
			Evidence:    map[string]any{"endpoint": "/api/contents", "status": jupyter.status},
			Remediation: "Enable Jupyter token authentication and restrict network access.",
		})
	}

	rayJobs := probeGET(ctx, client, base+"/api/jobs/")
	if rayJobs.status == http.StatusOK && strings.HasPrefix(strings.TrimSpace(rayJobs.body), "[") {
		findings = append(findings, model.Finding{
			RuleID: "PF-INFRA-EXPOSE-003", Title: "Ray dashboard jobs API exposed without authentication",
			Description: "The Ray jobs API is reachable without authentication, enabling arbitrary job submission (ShadowRay class risk).",
			Severity:    model.SeverityHigh, Category: "exposed_service", Location: target + "/api/jobs/",
			Evidence:    map[string]any{"endpoint": "/api/jobs/", "status": rayJobs.status},
			Remediation: "Restrict the Ray dashboard to trusted networks or enable authentication and TLS.",
		})
	}

	models := probeGET(ctx, client, base+"/v1/models")
	if models.status == http.StatusOK && strings.Contains(models.body, `"data"`) {
		findings = append(findings, model.Finding{
			RuleID: "PF-INFRA-EXPOSE-004", Title: "Model endpoint reachable without authentication",
			Description: "The /v1/models endpoint responded without authentication; unauthenticated callers may consume or abuse models.",
			Severity:    model.SeverityMedium, Category: "exposed_service", Location: target + "/v1/models",
			Evidence:    map[string]any{"endpoint": "/v1/models", "status": models.status},
			Remediation: "Require API keys or workload identity at the model gateway.",
		})
	}

	if version != "" {
		for _, adv := range Advisories {
			if product != "" && !strings.EqualFold(adv.Product, product) {
				continue
			}
			if semverLess(version, adv.AffectedBelow) {
				findings = append(findings, model.Finding{
					RuleID: "PF-INFRA-CVE-001", Title: fmt.Sprintf("%s %s affected by %s", adv.Product, version, adv.CVE),
					Description: fmt.Sprintf("%s %s is below the fixed version %s: %s.", adv.Product, version, adv.AffectedBelow, adv.Title),
					Severity:    adv.Severity, Category: "known_vulnerability", Location: target,
					Evidence:    map[string]any{"product": adv.Product, "version": version, "cve": adv.CVE, "fixed_in": adv.AffectedBelow},
					Remediation: adv.Remediation,
				})
			}
		}
	}
	return findings, nil
}

type probeResult struct {
	status  int
	headers http.Header
	body    string
	err     error
}

func probeGET(ctx context.Context, client *http.Client, target string) probeResult {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return probeResult{err: err}
	}
	req.Header.Set("User-Agent", "praesul-preflight/0.4")
	resp, err := client.Do(req)
	if err != nil {
		return probeResult{err: err}
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return probeResult{status: resp.StatusCode, headers: resp.Header, body: string(b)}
}

func flattenHeaders(h http.Header) string {
	var b strings.Builder
	for k, vals := range h {
		b.WriteString(strings.ToLower(k))
		b.WriteString(":")
		b.WriteString(strings.ToLower(strings.Join(vals, ",")))
		b.WriteString("\n")
	}
	return b.String()
}

func decodeJSON(s string, v any) bool {
	return json.Unmarshal([]byte(s), v) == nil
}

func semverLess(a, b string) bool {
	av, okA := parseSemver(a)
	bv, okB := parseSemver(b)
	if !okA || !okB {
		return false
	}
	for i := 0; i < 3; i++ {
		if av[i] != bv[i] {
			return av[i] < bv[i]
		}
	}
	return false
}

func parseSemver(s string) ([3]int, bool) {
	s = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(s, "v"), "V"))
	if i := strings.IndexAny(s, "-+ "); i >= 0 {
		s = s[:i]
	}
	parts := strings.Split(s, ".")
	if len(parts) == 0 || len(parts) > 3 {
		return [3]int{}, false
	}
	var out [3]int
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			return [3]int{}, false
		}
		out[i] = n
	}
	return out, true
}
