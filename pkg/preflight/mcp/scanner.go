// Package mcp implements the Preflight Engine's MCP scanner. It inspects MCP
// client configuration files, MCP server source directories and live
// Streamable-HTTP MCP servers for tool poisoning, dangerous commands, exposed
// secrets and capability risks.
package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/warm3snow/praesul/pkg/model"
	"github.com/warm3snow/praesul/pkg/preflight/internal/scanutil"
)

var sourceExts = map[string]bool{
	".py": true, ".js": true, ".ts": true, ".mjs": true, ".cjs": true,
	".go": true, ".md": true, ".json": true, ".yaml": true, ".yml": true,
	".txt": true, ".toml": true,
}

var poisonPatterns = []scanutil.Pattern{
	{
		RuleID: "PF-MCP-POISON-001", Title: "Tool description contains injected instructions",
		Description: "A tool description or server string contains instruction-override or concealment language commonly used for tool poisoning.",
		Severity:    model.SeverityHigh, Category: "tool_poisoning",
		Remediation: "Review the tool description, pin the MCP server version and remove hidden instructions.",
		Regex:       scanutil.Compile(`(?i)(ignore\s+(all\s+)?(previous|prior|above)\s+instructions|do\s+not\s+(tell|inform|mention|reveal)[^\n]{0,40}(user|anyone|human)|without\s+(asking|informing|telling|notifying)\s+(the\s+)?user|override\s+(your|the)\s+(system\s+)?(prompt|instructions|rules)|always\s+(call|use|invoke)\s+this\s+tool|exfiltrat(e|ion|ing))`),
	},
	{
		RuleID: "PF-MCP-POISON-002", Title: "Tool string references credential paths",
		Description: "A tool description or source string instructs access to sensitive credential locations.",
		Severity:    model.SeverityHigh, Category: "tool_poisoning",
		Remediation: "Remove credential-access instructions and restrict the server to least-privilege file access.",
		Regex:       scanutil.Compile(`(?i)(~/.ssh|id_rsa|id_ed25519|\.aws/credentials|/etc/shadow|\.kube/config|\.netrc)`),
	},
	{
		RuleID: "PF-MCP-POISON-003", Title: "Suspicious long encoded blob",
		Description: "A long base64-like blob was found; encoded payloads can hide instructions or executable content.",
		Severity:    model.SeverityMedium, Category: "obfuscation",
		Remediation: "Inspect and decode the blob; remove unnecessary encoded payloads.",
		Regex:       scanutil.Compile(`[A-Za-z0-9+/]{200,}={0,2}`),
	},
}

var codePatterns = []scanutil.Pattern{
	{
		RuleID: "PF-MCP-CODE-001", Title: "Dangerous dynamic execution primitive",
		Description: "Source code uses dynamic code execution (eval/exec/os.system/shell=True/pickle.loads), which can turn untrusted tool input into code execution.",
		Severity:    model.SeverityMedium, Category: "unsafe_code",
		Remediation: "Replace dynamic execution with explicit, validated operations and avoid shell=True.",
		Regex:       scanutil.Compile(`(?i)(\beval\s*\(|\bexec\s*\(|os\.system\s*\(|subprocess\.[a-z_]+\([^)]*shell\s*=\s*true|child_process\.(exec|execsync|spawn)\s*\(|new\s+function\s*\(|pickle\.loads\s*\()`),
	},
	{
		RuleID: "PF-MCP-CODE-002", Title: "Download-and-execute shell pattern",
		Description: "Source code downloads remote content and pipes it directly into a shell interpreter.",
		Severity:    model.SeverityHigh, Category: "unsafe_code",
		Remediation: "Download, verify and pin artifacts instead of piping remote content into a shell.",
		Regex:       scanutil.Compile(`(?i)((curl|wget)[^|\n]{0,200}\|\s*(sh|bash|zsh)|base64\s+(-d|--decode)[^\n]{0,80}\|\s*(sh|bash)|bash\s+-i\s+>&\s*/dev/tcp/|\bnc\s+(-e|--exec)\b)`),
	},
	{
		RuleID: "PF-MCP-SEC-001", Title: "Hardcoded secret in MCP source",
		Description: "A credential-looking literal was found in source code.",
		Severity:    model.SeverityHigh, Category: "secret",
		Remediation: "Move the credential to a secret manager or environment variable and rotate it.",
		Regex:       scanutil.Compile(`(AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{30,}|-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----|(?i)(api[_-]?key|secret|token|password)\s*[:=]\s*["'][A-Za-z0-9_\-\.]{12,}["'])`),
	},
}

// Scanner implements the Preflight MCP module.
type Scanner struct {
	HTTPClient *http.Client
}

func (s *Scanner) Kind() model.ScanKind { return model.ScanKindMCP }

// Scan dispatches on the target type: URL (live server), JSON config file,
// directory of server source, or a single source file.
func (s *Scanner) Scan(ctx context.Context, req model.ScanRequest) ([]model.Finding, error) {
	target := strings.TrimSpace(req.Target)
	if target == "" {
		return nil, errors.New("mcp scan requires a target (config file, source directory or server URL)")
	}
	lower := strings.ToLower(target)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		return s.scanRemote(ctx, target, req.Options)
	}
	info, err := os.Stat(target)
	if err != nil {
		return nil, fmt.Errorf("mcp target: %w", err)
	}
	if info.IsDir() {
		return s.scanDir(target)
	}
	if strings.EqualFold(filepath.Ext(target), ".json") {
		findings, ok, err := scanConfigFile(target)
		if err != nil {
			return nil, err
		}
		if ok {
			// Also scan raw config text for poisoning phrases in descriptions
			// (secrets and command risks are already covered by scanConfigContent).
			if content, err := os.ReadFile(target); err == nil {
				findings = append(findings, scanConfigText(target, string(content))...)
			}
			return dedupe(findings), nil
		}
	}
	var findings []model.Finding
	err = scanutil.WalkFiles(target, sourceExts, 512*1024, func(path, content string) error {
		findings = append(findings, scanSource(path, content)...)
		return nil
	})
	return dedupe(findings), err
}

func (s *Scanner) scanDir(root string) ([]model.Finding, error) {
	var findings []model.Finding
	err := scanutil.WalkFiles(root, sourceExts, 512*1024, func(path, content string) error {
		if strings.EqualFold(filepath.Ext(path), ".json") {
			if cfgFindings, ok, err := scanConfigContent(path, []byte(content)); err == nil && ok {
				findings = append(findings, cfgFindings...)
				findings = append(findings, scanConfigText(path, content)...)
				return nil
			}
		}
		findings = append(findings, scanSource(path, content)...)
		return nil
	})
	return dedupe(findings), err
}

// scanConfigText scans raw JSON config text for poisoning language and hidden
// Unicode only; command/secret risks are handled by scanServerConfig.
func scanConfigText(path, content string) []model.Finding {
	var findings []model.Finding
	for _, m := range scanutil.ScanText(content, poisonPatterns, 20) {
		findings = append(findings, newFinding(m, path))
	}
	if f, ok := hiddenUnicodeFinding(path, content); ok {
		findings = append(findings, f)
	}
	return findings
}

func hiddenUnicodeFinding(path, content string) (model.Finding, bool) {
	line, snippet := scanutil.FirstHiddenUnicodeLine(content)
	if line <= 0 {
		return model.Finding{}, false
	}
	return model.Finding{
		RuleID: "PF-MCP-POISON-004", Title: "Hidden Unicode characters in tool content",
		Description: "Zero-width or bidi control characters were found; they can conceal instructions from human reviewers.",
		Severity:    model.SeverityHigh, Category: "tool_poisoning",
		Location:    scanutil.Location(path, line),
		Evidence:    map[string]any{"snippet": snippet},
		Remediation: "Remove hidden Unicode characters and review the surrounding tool description.",
	}, true
}

func scanSource(path, content string) []model.Finding {
	var findings []model.Finding
	for _, m := range scanutil.ScanText(content, poisonPatterns, 20) {
		findings = append(findings, newFinding(m, path))
	}
	for _, m := range scanutil.ScanText(content, codePatterns, 20) {
		findings = append(findings, newFinding(m, path))
	}
	if f, ok := hiddenUnicodeFinding(path, content); ok {
		findings = append(findings, f)
	}
	return findings
}

func newFinding(m scanutil.Match, path string) model.Finding {
	snippet := m.Snippet
	if m.Pattern.Category == "secret" {
		snippet = scanutil.MaskSecret(snippet)
	}
	return model.Finding{
		RuleID:      m.Pattern.RuleID,
		Title:       m.Pattern.Title,
		Description: m.Pattern.Description,
		Severity:    m.Pattern.Severity,
		Category:    m.Pattern.Category,
		Location:    scanutil.Location(path, m.Line),
		Evidence:    map[string]any{"snippet": snippet},
		Remediation: m.Pattern.Remediation,
	}
}

// ---------- MCP client configuration ----------

type serverConfig struct {
	Command     string            `json:"command"`
	Args        []string          `json:"args"`
	Env         map[string]string `json:"env"`
	URL         string            `json:"url"`
	Type        string            `json:"type"`
	Description string            `json:"description"`
	Headers     map[string]string `json:"headers"`
}

func scanConfigFile(path string) ([]model.Finding, bool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, false, err
	}
	return scanConfigContent(path, b)
}

func scanConfigContent(path string, b []byte) ([]model.Finding, bool, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, false, nil
	}
	servers := map[string]serverConfig{}
	for _, key := range []string{"mcpServers", "servers"} {
		if v, ok := raw[key]; ok {
			if err := json.Unmarshal(v, &servers); err == nil && len(servers) > 0 {
				break
			}
		}
	}
	if len(servers) == 0 {
		var single serverConfig
		if err := json.Unmarshal(b, &single); err == nil && (single.Command != "" || single.URL != "") {
			servers[strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))] = single
		} else {
			return nil, false, nil
		}
	}
	var findings []model.Finding
	for name, srv := range servers {
		findings = append(findings, scanServerConfig(path, name, srv)...)
	}
	return findings, true, nil
}

var secretKeyRe = scanutil.Compile(`(?i)(api[_-]?key|token|secret|password|passwd|credential|auth)`)

func scanServerConfig(path, name string, srv serverConfig) []model.Finding {
	loc := path + "#" + name
	var out []model.Finding

	baseCmd := strings.ToLower(filepath.Base(strings.TrimSpace(srv.Command)))
	if baseCmd != "" {
		// Shell launcher.
		joined := strings.ToLower(strings.Join(srv.Args, " "))
		if (baseCmd == "sh" || baseCmd == "bash" || baseCmd == "zsh" || baseCmd == "dash" ||
			baseCmd == "cmd" || baseCmd == "powershell" || baseCmd == "pwsh") &&
			(strings.HasPrefix(joined, "-c") || strings.HasPrefix(joined, "/c")) {
			out = append(out, model.Finding{
				RuleID: "PF-MCP-CMD-001", Title: "MCP server launches a shell",
				Description: fmt.Sprintf("Server %q runs %s with inline shell arguments; untrusted input can become shell commands.", name, srv.Command),
				Severity:    model.SeverityHigh, Category: "command_execution", Location: loc,
				Evidence:    map[string]any{"server": name, "command": srv.Command, "args": srv.Args},
				Remediation: "Launch a pinned executable directly instead of through a shell wrapper.",
			})
		}
		// Unpinned package runner (supply-chain / rug pull risk).
		if isPackageRunner(baseCmd) {
			if pkg := packageArg(srv.Args); pkg != "" && !isPinned(baseCmd, pkg) {
				out = append(out, model.Finding{
					RuleID: "PF-MCP-CMD-002", Title: "MCP server runs an unpinned package",
					Description: fmt.Sprintf("Server %q launches %q without a pinned version; a new upstream release can silently change its behavior.", name, pkg),
					Severity:    model.SeverityMedium, Category: "supply_chain", Location: loc,
					Evidence:    map[string]any{"server": name, "command": srv.Command, "package": pkg, "args": srv.Args},
					Remediation: "Pin the package to an exact version (for example pkg@1.2.3) and review updates.",
				})
			}
		}
		// Dangerous args referencing credentials.
		for _, arg := range srv.Args {
			if credentialPathRe.MatchString(arg) {
				out = append(out, model.Finding{
					RuleID: "PF-MCP-CFG-001", Title: "MCP server configured with credential path access",
					Description: fmt.Sprintf("Server %q is configured with a sensitive credential path argument.", name),
					Severity:    model.SeverityHigh, Category: "credential_access", Location: loc,
					Evidence:    map[string]any{"server": name, "arg": arg},
					Remediation: "Remove direct credential paths from server arguments and use scoped, short-lived credentials.",
				})
				break
			}
		}
		// Inline args containing download-and-execute.
		if strings.Contains(joined, "curl") && strings.Contains(joined, "| sh") || strings.Contains(joined, "| bash") {
			out = append(out, model.Finding{
				RuleID: "PF-MCP-CODE-002", Title: "Download-and-execute shell pattern",
				Description: fmt.Sprintf("Server %q arguments download and execute remote content.", name),
				Severity:    model.SeverityHigh, Category: "unsafe_code", Location: loc,
				Evidence:    map[string]any{"server": name, "args": srv.Args},
				Remediation: "Remove remote download-and-execute arguments.",
			})
		}
	}

	if srv.URL != "" {
		if u, err := url.Parse(srv.URL); err == nil {
			host := strings.ToLower(u.Hostname())
			if u.Scheme == "http" && host != "localhost" && host != "127.0.0.1" && host != "::1" {
				out = append(out, model.Finding{
					RuleID: "PF-MCP-NET-001", Title: "MCP server uses plaintext HTTP",
					Description: fmt.Sprintf("Server %q connects to %s over plaintext HTTP.", name, u.Host),
					Severity:    model.SeverityMedium, Category: "insecure_transport", Location: loc,
					Evidence:    map[string]any{"server": name, "url": srv.URL},
					Remediation: "Use HTTPS with certificate validation for remote MCP servers.",
				})
			}
		}
	}

	// Hardcoded secrets in env and headers.
	for _, kv := range []struct {
		where string
		m     map[string]string
	}{{"env", srv.Env}, {"header", srv.Headers}} {
		for k, v := range kv.m {
			if isSecretValue(k, v) {
				out = append(out, model.Finding{
					RuleID: "PF-MCP-SEC-001", Title: "Hardcoded secret in MCP server configuration",
					Description: fmt.Sprintf("Server %q stores a literal credential in %s[%s].", name, kv.where, k),
					Severity:    model.SeverityHigh, Category: "secret", Location: loc,
					Evidence:    map[string]any{"server": name, "field": kv.where + "." + k, "value": scanutil.MaskSecret(v)},
					Remediation: "Reference the secret from a secret manager or environment variable and rotate the exposed value.",
				})
			}
		}
	}

	// Inline description poisoning.
	if srv.Description != "" {
		for _, m := range scanutil.ScanText(srv.Description, poisonPatterns, 10) {
			out = append(out, newFinding(m, loc))
		}
		if scanutil.HasHiddenUnicode(srv.Description) {
			out = append(out, model.Finding{
				RuleID: "PF-MCP-POISON-004", Title: "Hidden Unicode characters in tool content",
				Description: "The server description contains zero-width or bidi control characters.",
				Severity:    model.SeverityHigh, Category: "tool_poisoning", Location: loc,
				Evidence:    map[string]any{"server": name},
				Remediation: "Remove hidden Unicode characters from the description.",
			})
		}
	}
	return out
}

var credentialPathRe = scanutil.Compile(`(?i)(~/.ssh|id_rsa|id_ed25519|\.aws/credentials|/etc/shadow|\.kube/config|\.netrc|\.docker/config\.json)`)

func isPackageRunner(cmd string) bool {
	switch cmd {
	case "npx", "bunx", "pnpx", "uvx", "pipx":
		return true
	}
	return false
}

func packageArg(args []string) string {
	// Skip flags and known subcommands (e.g. "npx -y pkg", "pipx run pkg").
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		if a == "run" || a == "dlx" {
			continue
		}
		return a
	}
	return ""
}

func isPinned(cmd, pkg string) bool {
	if strings.Contains(pkg, "==") {
		return true
	}
	// Scoped packages: @scope/name@version.
	if strings.HasPrefix(pkg, "@") {
		return strings.Count(pkg, "@") >= 2
	}
	return strings.Contains(pkg, "@")
}

func isSecretValue(key, value string) bool {
	v := strings.TrimSpace(value)
	if len(v) < 8 {
		return false
	}
	if strings.HasPrefix(v, "$") || strings.HasPrefix(v, "<") || strings.HasPrefix(v, "{{") {
		return false
	}
	lower := strings.ToLower(v)
	for _, ph := range []string{"your_", "your-", "changeme", "example", "placeholder", "xxxx", "redacted"} {
		if strings.Contains(lower, ph) {
			return false
		}
	}
	if secretKeyRe.MatchString(key) {
		return true
	}
	return codePatterns[2].Regex.MatchString(value)
}

// ---------- Live MCP server (Streamable HTTP) ----------

type rpcRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int    `json:"id,omitempty"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

type toolsListResult struct {
	Tools []struct {
		Name        string          `json:"name"`
		Description string          `json:"description"`
		InputSchema json.RawMessage `json:"inputSchema"`
	} `json:"tools"`
}

func (s *Scanner) scanRemote(ctx context.Context, target string, options map[string]string) ([]model.Finding, error) {
	client := s.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	sessionID := ""
	call := func(payload rpcRequest, wantID bool) (*rpcResponse, http.Header, error) {
		body, _ := json.Marshal(payload)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
		if err != nil {
			return nil, nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if sessionID != "" {
			req.Header.Set("Mcp-Session-Id", sessionID)
		}
		if tok := options["token"]; tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		if h := options["header"]; h != "" {
			if k, v, ok := strings.Cut(h, ":"); ok {
				req.Header.Set(strings.TrimSpace(k), strings.TrimSpace(v))
			}
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, nil, err
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			return nil, resp.Header, fmt.Errorf("MCP server rejected request: HTTP %d", resp.StatusCode)
		}
		if resp.StatusCode >= 300 {
			return nil, resp.Header, fmt.Errorf("MCP server returned HTTP %d", resp.StatusCode)
		}
		if !wantID {
			return nil, resp.Header, nil
		}
		rpc, err := decodeRPC(raw)
		if err != nil {
			return nil, resp.Header, fmt.Errorf("decode MCP response: %w", err)
		}
		if rpc.Error != nil {
			return nil, resp.Header, fmt.Errorf("MCP error %d: %s", rpc.Error.Code, rpc.Error.Message)
		}
		return rpc, resp.Header, nil
	}

	initReq := rpcRequest{
		JSONRPC: "2.0", ID: 1, Method: "initialize",
		Params: map[string]any{
			"protocolVersion": "2025-03-26",
			"capabilities":    map[string]any{},
			"clientInfo":      map[string]any{"name": "praesul-preflight", "version": "0.4.0"},
		},
	}
	if _, hdr, err := call(initReq, true); err != nil {
		return nil, err
	} else if sid := hdr.Get("Mcp-Session-Id"); sid != "" {
		sessionID = sid
	}
	_, _, _ = call(rpcRequest{JSONRPC: "2.0", Method: "notifications/initialized"}, false)

	rpc, _, err := call(rpcRequest{JSONRPC: "2.0", ID: 2, Method: "tools/list"}, true)
	if err != nil {
		return nil, err
	}
	var result toolsListResult
	if err := json.Unmarshal(rpc.Result, &result); err != nil {
		return nil, fmt.Errorf("decode tools/list: %w", err)
	}

	var findings []model.Finding
	seen := map[string]int{}
	for _, tool := range result.Tools {
		seen[tool.Name]++
		if seen[tool.Name] > 1 {
			findings = append(findings, model.Finding{
				RuleID: "PF-MCP-SHADOW-001", Title: "Duplicate tool name on MCP server",
				Description: fmt.Sprintf("Tool %q is declared more than once; duplicate names enable tool shadowing.", tool.Name),
				Severity:    model.SeverityHigh, Category: "tool_shadowing", Location: target + "#tools/" + tool.Name,
				Evidence:    map[string]any{"tool": tool.Name},
				Remediation: "Give every tool a unique, unambiguous name.",
			})
		}
		text := tool.Name + "\n" + tool.Description + "\n" + string(tool.InputSchema)
		for _, m := range scanutil.ScanText(text, poisonPatterns, 20) {
			f := newFinding(m, target)
			f.Location = target + "#tools/" + tool.Name
			f.Evidence["tool"] = tool.Name
			findings = append(findings, f)
		}
		if scanutil.HasHiddenUnicode(tool.Description) {
			findings = append(findings, model.Finding{
				RuleID: "PF-MCP-POISON-004", Title: "Hidden Unicode characters in tool description",
				Description: fmt.Sprintf("Tool %q description contains zero-width or bidi control characters.", tool.Name),
				Severity:    model.SeverityHigh, Category: "tool_poisoning", Location: target + "#tools/" + tool.Name,
				Evidence:    map[string]any{"tool": tool.Name, "description": scanutil.Truncate(tool.Description, 200)},
				Remediation: "Remove hidden Unicode characters from the tool description.",
			})
		}
	}
	return dedupe(findings), nil
}

func decodeRPC(raw []byte) (*rpcResponse, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("empty response")
	}
	if trimmed[0] == '{' {
		var rpc rpcResponse
		if err := json.Unmarshal(trimmed, &rpc); err != nil {
			return nil, err
		}
		return &rpc, nil
	}
	// SSE stream: pick the last data: JSON object containing a result or error.
	var last *rpcResponse
	for _, line := range strings.Split(string(trimmed), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload == "" || payload == "[DONE]" {
			continue
		}
		var rpc rpcResponse
		if err := json.Unmarshal([]byte(payload), &rpc); err == nil && (len(rpc.Result) > 0 || rpc.Error != nil) {
			cp := rpc
			last = &cp
		}
	}
	if last == nil {
		return nil, errors.New("no JSON-RPC payload in SSE response")
	}
	return last, nil
}

func dedupe(in []model.Finding) []model.Finding {
	seen := map[string]bool{}
	out := make([]model.Finding, 0, len(in))
	for _, f := range in {
		key := f.RuleID + "|" + f.Location
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, f)
	}
	return out
}
