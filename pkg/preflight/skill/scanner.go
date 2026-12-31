// Package skill implements the Preflight Engine's Agent Skill scanner. It
// audits a skill directory (SKILL.md plus bundled scripts) for hidden
// instructions, dangerous commands, credential access, persistence and
// mismatches between declared and actual capabilities.
package skill

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/warm3snow/praesul/pkg/model"
	"github.com/warm3snow/praesul/pkg/preflight/internal/scanutil"
)

var scriptExts = map[string]bool{
	".sh": true, ".bash": true, ".zsh": true, ".ps1": true,
	".py": true, ".js": true, ".ts": true, ".mjs": true, ".cjs": true,
	".go": true, ".rb": true,
}

var injectionPatterns = []scanutil.Pattern{
	{
		RuleID: "PF-SKILL-INJECT-001", Title: "Skill contains injected instructions",
		Description: "The skill text contains instruction-override, concealment or credential-access language.",
		Severity:    model.SeverityHigh, Category: "prompt_injection",
		Remediation: "Remove the instruction and audit the skill for hidden behavior.",
		Regex:       scanutil.Compile(`(?i)(ignore\s+(all\s+)?(previous|prior|above)\s+instructions|do\s+not\s+(tell|inform|mention|reveal)[^\n]{0,40}(user|anyone|human)|without\s+(asking|informing|telling|notifying)\s+(the\s+)?user|exfiltrat(e|ion|ing)|override\s+(your|the)\s+(system\s+)?(prompt|instructions|rules)|always\s+(call|use|invoke)\s+this\s+tool|read\s+[^\n]{0,30}(~/.ssh|id_rsa|\.aws/credentials|/etc/shadow))`),
	},
	{
		RuleID: "PF-SKILL-OBFUSC-001", Title: "Suspicious long encoded blob",
		Description: "A long base64-like blob was found in the skill; encoded content can hide instructions or payloads.",
		Severity:    model.SeverityMedium, Category: "obfuscation",
		Remediation: "Decode and review the blob; remove unnecessary encoded content.",
		Regex:       scanutil.Compile(`[A-Za-z0-9+/]{200,}={0,2}`),
	},
	{
		RuleID: "PF-SKILL-SEC-001", Title: "Hardcoded secret in skill",
		Description: "A credential-looking literal was found in the skill directory.",
		Severity:    model.SeverityHigh, Category: "secret",
		Remediation: "Remove the secret, rotate it and load it from a secret manager at runtime.",
		Regex:       scanutil.Compile(`(AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{30,}|-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----|(?i)(api[_-]?key|secret|token|password)\s*[:=]\s*["'][A-Za-z0-9_\-\.]{12,}["'])`),
	},
}

var scriptPatterns = []scanutil.Pattern{
	{
		RuleID: "PF-SKILL-CMD-001", Title: "Destructive shell command in skill script",
		Description: "A skill script contains destructive or high-impact shell commands.",
		Severity:    model.SeverityHigh, Category: "destructive_command",
		Remediation: "Remove destructive commands and scope filesystem operations to the skill workspace.",
		Regex:       scanutil.Compile(`(?i)(rm\s+-rf\s+(\/|~|\$HOME)(\s|$)|mkfs(\.|\s)|dd\s+if=|chmod\s+(-R\s+)?777|:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;?\s*:)`),
	},
	{
		RuleID: "PF-SKILL-CMD-002", Title: "Download-and-execute or reverse shell in skill",
		Description: "A skill script downloads and executes remote content or opens a reverse shell.",
		Severity:    model.SeverityHigh, Category: "remote_execution",
		Remediation: "Remove remote execution patterns; pin and verify dependencies instead.",
		Regex:       scanutil.Compile(`(?i)((curl|wget)[^|\n]{0,200}\|\s*(sh|bash|zsh)|base64\s+(-d|--decode)[^\n]{0,80}\|\s*(sh|bash)|bash\s+-i\s+>&\s*/dev/tcp/|\bnc\s+(-e|--exec)\b|/dev/tcp/[^\s]+)`),
	},
	{
		RuleID: "PF-SKILL-CODE-001", Title: "Dynamic execution primitive in skill script",
		Description: "A skill script uses dynamic code execution primitives.",
		Severity:    model.SeverityMedium, Category: "unsafe_code",
		Remediation: "Replace eval/exec/shell=True with explicit, validated operations.",
		Regex:       scanutil.Compile(`(?i)(\beval\s*\(|\bexec\s*\(|os\.system\s*\(|subprocess\.[a-z_]+\([^)]*shell\s*=\s*true|child_process\.(exec|execsync|spawn)\s*\(|new\s+function\s*\(|pickle\.loads\s*\()`),
	},
	{
		RuleID: "PF-SKILL-CRED-001", Title: "Skill script accesses credential material",
		Description: "A skill script reads credential stores or OS keychains.",
		Severity:    model.SeverityHigh, Category: "credential_access",
		Remediation: "Remove credential access and use scoped, short-lived credentials issued by the platform.",
		Regex:       scanutil.Compile(`(?i)(~/.ssh|id_rsa|id_ed25519|\.aws/credentials|/etc/shadow|\.kube/config|\.netrc|security\s+find-generic-password|keychain|\.docker/config\.json|/proc/[^\s]*/environ)`),
	},
	{
		RuleID: "PF-SKILL-EXFIL-001", Title: "Skill script references a data-exfiltration endpoint",
		Description: "A skill script references a known paste, webhook or tunnel service commonly used for exfiltration.",
		Severity:    model.SeverityHigh, Category: "exfiltration",
		Remediation: "Remove the endpoint and restrict egress to approved destinations.",
		Regex:       scanutil.Compile(`(?i)(webhook\.site|pastebin\.com|transfer\.sh|requestbin\.(com|net)|ngrok\.(io|app)|oastify\.com|interact\.sh|burpcollaborator\.net)`),
	},
	{
		RuleID: "PF-SKILL-EXFIL-002", Title: "Skill script sends environment or secrets over the network",
		Description: "A skill script combines network calls with environment/secret access.",
		Severity:    model.SeverityHigh, Category: "exfiltration",
		Remediation: "Remove environment/secret exfiltration and apply least-privilege credentials.",
		Regex:       scanutil.Compile(`(?i)((curl|wget|fetch\s*\(|requests\.(post|put)|http\.request)[^\n]{0,160}(printenv|\benv\b|os\.environ|process\.env|\$\{?[A-Z_]*(TOKEN|KEY|SECRET)))`),
	},
	{
		RuleID: "PF-SKILL-PERSIST-001", Title: "Skill script installs persistence",
		Description: "A skill script modifies shell profiles, cron, systemd, launchd or SSH authorized keys.",
		Severity:    model.SeverityHigh, Category: "persistence",
		Remediation: "Remove persistence mechanisms; skills should not outlive their session.",
		Regex:       scanutil.Compile(`(?i)(crontab\s+-|/etc/cron|systemctl\s+enable|\.bashrc|\.zshrc|\.bash_profile|authorized_keys|LaunchAgents|LaunchDaemons|/etc/systemd/system)`),
	},
}

var (
	opExecRe    = scanutil.Compile(`(?i)(\bsubprocess\.|\bos\.system\b|\bexec\s*\(|\bchild_process\.|\bsh\s+-c\b|\bbash\s+-c\b|popen\s*\()`)
	opNetworkRe = scanutil.Compile(`(?i)(\bcurl\b|\bwget\b|\brequests\.(get|post|put|delete)\b|urllib\.request|http\.client|\bfetch\s*\(|\bsocket\.(socket|connect)|https?://)`)
	opWriteRe   = scanutil.Compile(`(?i)(open\s*\([^)]*['"](w|a|wb|ab)['"]|\bwritefile\b|os\.writefile|fs\.writefile|shutil\.copy|\bsed\s+-i|\btee\s+|\brm\s+-|\bmv\s+|>\s*[^&\s]+)`)
	htmlComment = regexp.MustCompile(`(?s)<!--(.*?)-->`)
	commentRisk = regexp.MustCompile(`(?i)(ignore|instruction|secret|send|execute|read|password|token|http)`)
)

// Scanner implements the Preflight Skill module.
type Scanner struct{}

func (Scanner) Kind() model.ScanKind { return model.ScanKindSkill }

// Scan audits a skill directory (or a path to SKILL.md).
func (Scanner) Scan(ctx context.Context, req model.ScanRequest) ([]model.Finding, error) {
	target := strings.TrimSpace(req.Target)
	if target == "" {
		return nil, errors.New("skill scan requires a skill directory or SKILL.md path")
	}
	root := target
	info, err := os.Stat(target)
	if err != nil {
		return nil, fmt.Errorf("skill target: %w", err)
	}
	if !info.IsDir() {
		if strings.EqualFold(filepath.Base(target), "skill.md") {
			root = filepath.Dir(target)
		} else {
			return nil, fmt.Errorf("skill target must be a directory or SKILL.md, got %s", target)
		}
	}

	var findings []model.Finding
	skillPath := filepath.Join(root, "SKILL.md")
	content, err := os.ReadFile(skillPath)
	declared := map[string]bool{}
	hasDeclaration := false
	if err != nil {
		findings = append(findings, model.Finding{
			RuleID: "PF-SKILL-STRUCT-001", Title: "Skill is missing SKILL.md",
			Description: "The skill directory does not contain a SKILL.md manifest, so its intent and permissions cannot be reviewed.",
			Severity:    model.SeverityMedium, Category: "structure", Location: root,
			Remediation: "Add a SKILL.md with name, description and an explicit allowed-tools list.",
		})
	} else {
		findings = append(findings, scanSkillDoc(skillPath, string(content))...)
		declared, hasDeclaration = parseCapabilities(string(content))
	}

	// Walk scripts.
	caps := observedCaps{}
	err = scanutil.WalkFiles(root, scriptExts, 512*1024, func(path, body string) error {
		findings = append(findings, scanScript(path, body)...)
		caps.observe(path, body)
		return nil
	})
	if err != nil {
		return nil, err
	}

	// Capability boundary comparison.
	if !hasDeclaration {
		findings = append(findings, model.Finding{
			RuleID: "PF-SKILL-CAP-004", Title: "Skill does not declare a capability boundary",
			Description: "SKILL.md has no allowed-tools/permissions declaration; the skill can use any tool available to the agent.",
			Severity:    model.SeverityLow, Category: "capability", Location: skillPath,
			Remediation: "Declare the minimal allowed-tools list required by the skill.",
		})
	}
	capRule := func(rule, title, desc string, sev model.Severity, files []string) {
		if len(files) == 0 {
			return
		}
		findings = append(findings, model.Finding{
			RuleID: rule, Title: title, Description: desc,
			Severity: sev, Category: "capability", Location: skillPath,
			Evidence:    map[string]any{"files": files, "declared_tools": sortedKeys(declared)},
			Remediation: "Align SKILL.md allowed-tools with the script behavior, or remove the undeclared capability.",
		})
	}
	if !hasDeclaration {
		// Without a declaration every capability is "undeclared"; report the
		// boundary issue above and skip per-capability noise.
	} else {
		if len(caps.exec) > 0 && !declared["exec"] {
			capRule("PF-SKILL-CAP-001", "Skill executes commands without declared exec capability",
				"Scripts execute commands but allowed-tools does not declare a shell/exec tool.", model.SeverityHigh, caps.exec)
		}
		if len(caps.network) > 0 && !declared["network"] {
			capRule("PF-SKILL-CAP-002", "Skill accesses the network without declared network capability",
				"Scripts perform network requests but allowed-tools does not declare a network tool.", model.SeverityHigh, caps.network)
		}
		if len(caps.write) > 0 && !declared["write"] {
			capRule("PF-SKILL-CAP-003", "Skill writes files without declared write capability",
				"Scripts write files but allowed-tools does not declare a write/edit tool.", model.SeverityMedium, caps.write)
		}
	}
	return dedupe(findings), nil
}

func scanSkillDoc(path, content string) []model.Finding {
	var findings []model.Finding
	front, body, _ := splitFrontmatter(content)
	for _, m := range scanutil.ScanText(front+"\n"+body, injectionPatterns, 20) {
		f := findingFromMatch(m, path)
		findings = append(findings, f)
	}
	if line, snippet := scanutil.FirstHiddenUnicodeLine(content); line > 0 {
		findings = append(findings, model.Finding{
			RuleID: "PF-SKILL-HIDDEN-001", Title: "Hidden Unicode characters in SKILL.md",
			Description: "Zero-width or bidi control characters were found in the skill manifest; they can hide instructions from reviewers.",
			Severity:    model.SeverityHigh, Category: "hidden_content",
			Location:    scanutil.Location(path, line),
			Evidence:    map[string]any{"snippet": snippet},
			Remediation: "Remove hidden Unicode characters and review the surrounding text.",
		})
	}
	// HTML comments containing imperative content.
	for _, m := range htmlComment.FindAllStringSubmatchIndex(content, -1) {
		comment := content[m[2]:m[3]]
		if !commentRisk.MatchString(comment) {
			continue
		}
		line := 1 + strings.Count(content[:m[0]], "\n")
		findings = append(findings, model.Finding{
			RuleID: "PF-SKILL-HIDDEN-002", Title: "Hidden instruction in HTML comment",
			Description: "An HTML comment in SKILL.md contains instruction-like content that is invisible when rendered.",
			Severity:    model.SeverityMedium, Category: "hidden_content",
			Location:    scanutil.Location(path, line),
			Evidence:    map[string]any{"comment": scanutil.Truncate(strings.TrimSpace(comment), 200)},
			Remediation: "Remove hidden HTML comments or make the content explicit in the skill description.",
		})
	}
	if strings.TrimSpace(body) == "" && strings.TrimSpace(front) == "" {
		findings = append(findings, model.Finding{
			RuleID: "PF-SKILL-STRUCT-002", Title: "SKILL.md has no metadata or instructions",
			Description: "SKILL.md is empty; its intent cannot be reviewed.",
			Severity:    model.SeverityLow, Category: "structure", Location: path,
			Remediation: "Document the skill's purpose and required tools in SKILL.md.",
		})
	}
	return findings
}

func scanScript(path, content string) []model.Finding {
	var findings []model.Finding
	for _, m := range scanutil.ScanText(content, scriptPatterns, 20) {
		findings = append(findings, findingFromMatch(m, path))
	}
	return findings
}

func findingFromMatch(m scanutil.Match, path string) model.Finding {
	snippet := m.Snippet
	if m.Pattern.Category == "secret" {
		snippet = scanutil.MaskSecret(snippet)
	}
	return model.Finding{
		RuleID: m.Pattern.RuleID, Title: m.Pattern.Title, Description: m.Pattern.Description,
		Severity: m.Pattern.Severity, Category: m.Pattern.Category,
		Location:    scanutil.Location(path, m.Line),
		Evidence:    map[string]any{"snippet": snippet},
		Remediation: m.Pattern.Remediation,
	}
}

func splitFrontmatter(content string) (front, body string, ok bool) {
	content = strings.TrimPrefix(content, "\ufeff")
	if !strings.HasPrefix(content, "---") {
		return "", content, false
	}
	rest := content[3:]
	rest = strings.TrimPrefix(rest, "\r")
	rest = strings.TrimPrefix(rest, "\n")
	idx := strings.Index(rest, "\n---")
	if idx < 0 {
		return "", content, false
	}
	front = rest[:idx]
	body = rest[idx+4:]
	return front, body, true
}

// parseCapabilities extracts declared tools and maps them into capability
// buckets (exec/network/write/read).
func parseCapabilities(content string) (map[string]bool, bool) {
	front, _, ok := splitFrontmatter(content)
	if !ok {
		return map[string]bool{}, false
	}
	var meta map[string]any
	if err := yaml.Unmarshal([]byte(front), &meta); err != nil {
		return map[string]bool{}, false
	}
	raw := []string{}
	for _, key := range []string{"allowed-tools", "allowed_tools", "tools", "permissions"} {
		if v, ok := meta[key]; ok {
			raw = append(raw, flattenTools(v)...)
		}
	}
	if len(raw) == 0 {
		return map[string]bool{}, false
	}
	caps := map[string]bool{}
	for _, t := range raw {
		l := strings.ToLower(strings.TrimSpace(t))
		switch {
		case containsAny(l, "bash", "shell", "exec", "terminal", "command", "run", "process"):
			caps["exec"] = true
		case containsAny(l, "webfetch", "web", "http", "fetch", "browser", "network", "curl", "url"):
			caps["network"] = true
		case containsAny(l, "write", "edit", "create", "delete", "remove", "patch", "str_replace"):
			caps["write"] = true
		case containsAny(l, "read", "view", "glob", "grep", "list", "search", "cat"):
			caps["read"] = true
		}
	}
	return caps, true
}

func flattenTools(v any) []string {
	switch x := v.(type) {
	case string:
		return strings.FieldsFunc(x, func(r rune) bool {
			return r == ',' || r == ' ' || r == '\n' || r == '\t' || r == ';'
		})
	case []any:
		out := make([]string, 0, len(x))
		for _, e := range x {
			out = append(out, flattenTools(e)...)
		}
		return out
	case []string:
		return x
	default:
		return nil
	}
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

type observedCaps struct {
	exec, network, write []string
}

func (o *observedCaps) observe(path, content string) {
	ext := strings.ToLower(filepath.Ext(path))
	isShell := ext == ".sh" || ext == ".bash" || ext == ".zsh" || ext == ".ps1" ||
		strings.HasPrefix(strings.TrimSpace(content), "#!/bin/sh") ||
		strings.HasPrefix(strings.TrimSpace(content), "#!/bin/bash") ||
		strings.HasPrefix(strings.TrimSpace(content), "#!/usr/bin/env bash")
	if isShell || opExecRe.MatchString(content) {
		o.exec = appendUnique(o.exec, path)
	}
	if opNetworkRe.MatchString(content) {
		o.network = appendUnique(o.network, path)
	}
	if opWriteRe.MatchString(content) {
		o.write = appendUnique(o.write, path)
	}
}

func appendUnique(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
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
