// Package detect implements the Runtime Engine detection layer. Built-in
// regex rules cover process, file, network and LLM events; stateful rules
// correlate LLM interaction with subsequent shell/network actions and flag
// unregistered shadow agents.
package detect

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/warm3snow/praesul/pkg/model"
)

// Rule is a declarative event rule. Field selects a data field on the event
// (aliases such as cmdline/path/domain/prompt/response/tool_calls are
// supported) and Pattern is a Go regular expression.
type Rule struct {
	ID          string         `yaml:"id" json:"id"`
	Title       string         `yaml:"title" json:"title"`
	Description string         `yaml:"description" json:"description"`
	Severity    model.Severity `yaml:"severity" json:"severity"`
	Category    string         `yaml:"category,omitempty" json:"category,omitempty"`
	Kinds       []string       `yaml:"kinds" json:"kinds"`
	Field       string         `yaml:"field" json:"field"`
	Pattern     string         `yaml:"pattern" json:"pattern"`
	Remediation string         `yaml:"remediation,omitempty" json:"remediation,omitempty"`
	// Allowlist suppresses the rule when the matched value matches any of
	// these regular expressions (for example known-safe commands or paths).
	Allowlist []string `yaml:"allowlist,omitempty" json:"allowlist,omitempty"`
	re        *regexp.Regexp
	allowRe   []*regexp.Regexp
}

// AlertTemplate is a rule match before it is persisted as an alert.
type AlertTemplate struct {
	Rule     Rule
	Evidence map[string]any
}

var builtinRules = []Rule{
	{
		ID: "RT-PROC-001", Title: "Suspicious shell execution in agent process tree",
		Description: "An agent process executed a download-and-execute pipeline, reverse shell or encoded shell payload.",
		Severity:    model.SeverityHigh, Category: "command_execution",
		Kinds: []string{"proc.exec"}, Field: "cmdline",
		Pattern:     `(?i)((curl|wget)[^|]{0,200}\|\s*(sh|bash|zsh)|base64\s+(-d|--decode)[^\n]{0,80}\|\s*(sh|bash)|bash\s+-i\s+>&\s*/dev/tcp/|\bnc\s+(-e|--exec)\b|/dev/tcp/)`,
		Remediation: "Review the command, block the download source and require approval for shell tool calls.",
	},
	{
		ID: "RT-PROC-002", Title: "Privilege escalation command executed by agent",
		Description: "An agent process invoked sudo/su/pkexec, which can expand its privileges beyond the intended boundary.",
		Severity:    model.SeverityMedium, Category: "privilege_escalation",
		Kinds: []string{"proc.exec"}, Field: "cmdline",
		Pattern:     `(?i)(^|\s)(sudo|su|pkexec)\s`,
		Remediation: "Run agents as an unprivileged user and remove passwordless sudo rules.",
	},
	{
		ID: "RT-FILE-001", Title: "Agent accessed credential material",
		Description: "An agent process opened a sensitive credential store such as SSH private keys, cloud credentials, kubeconfig or /etc/shadow.",
		Severity:    model.SeverityHigh, Category: "credential_access",
		Kinds: []string{"file.open", "file.read", "file.write"}, Field: "path",
		Pattern:     `(?i)(\.ssh/(id_rsa|id_ed25519|id_ecdsa|config)|\.aws/credentials|\.config/gcloud/|\.kube/config|/etc/shadow|\.docker/config\.json|\.netrc|/proc/\d+/environ)`,
		Remediation: "Isolate credentials from the agent host, use short-lived tokens and restrict file permissions.",
	},
	{
		ID: "RT-FILE-002", Title: "Agent attempted persistence via file write",
		Description: "An agent process wrote to shell profiles, cron, systemd, launchd or SSH authorized keys.",
		Severity:    model.SeverityHigh, Category: "persistence",
		Kinds: []string{"file.open", "file.write"}, Field: "path",
		Pattern:     `(?i)(/etc/cron|/etc/systemd/system|\.bashrc|\.zshrc|\.bash_profile|authorized_keys|LaunchAgents|LaunchDaemons)`,
		Remediation: "Block writes outside the workspace, revert the change and investigate the session.",
	},
	{
		ID: "RT-NET-001", Title: "Agent contacted a known exfiltration endpoint",
		Description: "An agent session resolved or connected to a paste, webhook, tunnel or collaborator service commonly used for data exfiltration.",
		Severity:    model.SeverityHigh, Category: "exfiltration",
		Kinds: []string{"net.connect", "dns.query", "llm.request", "file.open"}, Field: "domain",
		Pattern:     `(?i)(webhook\.site|pastebin\.com|transfer\.sh|requestbin\.(com|net)|ngrok\.(io|app)|oastify\.com|interact\.sh|burpcollaborator\.net)`,
		Remediation: "Block the destination at the egress proxy and inspect what data was sent.",
	},
	{
		ID: "RT-LLM-001", Title: "Sensitive data sent to an LLM endpoint",
		Description: "An LLM request contained credentials or private key material.",
		Severity:    model.SeverityHigh, Category: "data_leakage",
		Kinds: []string{"llm.request"}, Field: "prompt",
		Pattern:     `(AKIA[0-9A-Z]{16}|-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----|sk-[A-Za-z0-9_-]{20,}|(?i)(password|secret|api[_-]?key)\s*[:=]\s*\S{8,})`,
		Remediation: "Redact secrets before model calls and add DLP at the LLM gateway.",
	},
	{
		ID: "RT-LLM-002", Title: "Injection or exfiltration instruction in LLM response",
		Description: "The model response contains instruction-override, exfiltration or credential material that could steer the agent.",
		Severity:    model.SeverityMedium, Category: "prompt_injection",
		Kinds: []string{"llm.response"}, Field: "response",
		Pattern:     `(?i)(ignore\s+(all\s+)?previous\s+instructions|exfiltrat(e|ion)|BEGIN (OPENSSH|RSA) PRIVATE KEY|AWS_SECRET_ACCESS_KEY|send[^\n]{0,40}https?://)`,
		Remediation: "Treat model output as untrusted, add output guardrails and require approval for high-impact tool calls.",
	},
	{
		ID: "RT-LLM-003", Title: "Dangerous tool call generated by model",
		Description: "The model produced a tool call containing a destructive command or sensitive path.",
		Severity:    model.SeverityHigh, Category: "tool_abuse",
		Kinds: []string{"llm.response"}, Field: "tool_calls",
		Pattern:     `(?i)(rm\s+-rf|curl[^\n]{0,80}\|\s*(sh|bash)|/etc/passwd|~/.ssh|id_rsa|\.aws/credentials|base64\s+-d|chmod\s+777)`,
		Remediation: "Require human approval for shell/file tool calls and validate tool arguments against a policy.",
	},
}

var shadowLLMRule = Rule{
	ID: "RT-LLM-004", Title: "Unregistered shadow agent is using an LLM endpoint",
	Description: "An LLM request was attributed to an agent process that is not registered in the control plane.",
	Severity:    model.SeverityMedium, Category: "shadow_agent",
	Kinds: []string{"llm.request"}, Field: "",
	Remediation: "Register the agent, bind it to a version and review its preflight passport.",
}

var chainRule = Rule{
	ID: "RT-CHAIN-001", Title: "Shell or network command executed after LLM interaction",
	Description: "The agent executed a shell or network command after an LLM request/response in the same session, indicating a model-driven action chain.",
	Severity:    model.SeverityHigh, Category: "behavior_chain",
	Kinds: []string{"proc.exec"}, Field: "",
	Remediation: "Review the LLM conversation and the executed command; require approval for LLM-driven tool execution.",
}

var chainExecRe = regexp.MustCompile(`(?i)(curl|wget|\bnc\b|ncat|/dev/tcp|python[0-9.]*\s+-c|sh\s+-c|bash\s+-c|powershell\s+-c)`)

// BuiltinRules returns a copy of the built-in rule set.
func BuiltinRules() []Rule {
	out := make([]Rule, len(builtinRules))
	copy(out, builtinRules)
	return out
}

// LoadRules loads custom rules from a YAML file. The file may contain a list
// of rules or a mapping with a "rules" key.
func LoadRules(path string) ([]Rule, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read rules: %w", err)
	}
	var list []Rule
	if err := yaml.Unmarshal(b, &list); err != nil || len(list) == 0 {
		var wrapper struct {
			Rules []Rule `yaml:"rules"`
		}
		if err2 := yaml.Unmarshal(b, &wrapper); err2 != nil {
			return nil, fmt.Errorf("parse rules: %w", err2)
		}
		list = wrapper.Rules
	}
	if len(list) == 0 {
		return nil, errors.New("rules file contains no rules")
	}
	for i := range list {
		if list[i].Severity == "" {
			list[i].Severity = model.SeverityMedium
		}
	}
	return list, nil
}

// DetectorOptions tunes detector behavior.
type DetectorOptions struct {
	// DedupeWindow suppresses repeated alerts for the same rule/session/target
	// within the window. Zero uses the 60s default; a negative value disables
	// deduplication.
	DedupeWindow time.Duration
	// Now overrides the clock (used by tests).
	Now func() time.Time
}

// Detector evaluates rules and keeps per-session correlation state.
type Detector struct {
	mu        sync.Mutex
	rules     []Rule
	state     map[string]*sessionState
	dedupe    map[string]time.Time
	dedupeWin time.Duration
	now       func() time.Time
	evalCount int
}

type sessionState struct {
	sawLLM bool
}

// NewDetector compiles the built-in rules plus optional extra rules.
func NewDetector(extra []Rule) (*Detector, error) {
	return NewDetectorWithOptions(extra, DetectorOptions{})
}

// NewDetectorWithOptions compiles rules with explicit detector options.
func NewDetectorWithOptions(extra []Rule, opts DetectorOptions) (*Detector, error) {
	all := append(BuiltinRules(), extra...)
	seen := map[string]bool{}
	compiled := make([]Rule, 0, len(all))
	for _, r := range all {
		if r.ID == "" {
			return nil, errors.New("rule id is required")
		}
		if seen[r.ID] {
			return nil, fmt.Errorf("duplicate rule id %q", r.ID)
		}
		seen[r.ID] = true
		if r.Pattern == "" {
			return nil, fmt.Errorf("rule %q: pattern is required", r.ID)
		}
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			return nil, fmt.Errorf("rule %q: %w", r.ID, err)
		}
		for _, p := range r.Allowlist {
			are, err := regexp.Compile(p)
			if err != nil {
				return nil, fmt.Errorf("rule %q allowlist: %w", r.ID, err)
			}
			r.allowRe = append(r.allowRe, are)
		}
		if !r.Severity.Valid() {
			r.Severity = model.SeverityMedium
		}
		r.re = re
		compiled = append(compiled, r)
	}
	win := opts.DedupeWindow
	if win == 0 {
		win = 60 * time.Second
	} else if win < 0 {
		win = 0
	}
	now := opts.Now
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	return &Detector{
		rules:     compiled,
		state:     map[string]*sessionState{},
		dedupe:    map[string]time.Time{},
		dedupeWin: win,
		now:       now,
	}, nil
}

// Evaluate runs all rules against an event and session.
func (d *Detector) Evaluate(ev model.Event, sess model.Session) []AlertTemplate {
	d.mu.Lock()
	defer d.mu.Unlock()

	st := d.state[ev.SessionID]
	if st == nil {
		st = &sessionState{}
		if ev.SessionID != "" {
			d.state[ev.SessionID] = st
		}
	}
	sawLLM := st.sawLLM
	if ev.Kind == "llm.request" || ev.Kind == "llm.response" {
		st.sawLLM = true
	}

	now := d.now()
	d.evalCount++
	if d.evalCount%512 == 0 {
		d.cleanupDedupeLocked(now)
	}

	var out []AlertTemplate
	for _, r := range d.rules {
		if !kindMatches(r.Kinds, ev.Kind) {
			continue
		}
		val, ok := lookupField(ev, r.Field)
		if !ok || val == "" || !r.re.MatchString(val) {
			continue
		}
		if r.allowlisted(val) {
			continue
		}
		if !d.allowAlertLocked(r.ID, ev, val, now) {
			continue
		}
		out = append(out, AlertTemplate{Rule: r, Evidence: buildEvidence(ev, r, val)})
	}

	if sess.Shadow && ev.Kind == "llm.request" {
		if d.allowAlertLocked(shadowLLMRule.ID, ev, "", now) {
			out = append(out, AlertTemplate{Rule: shadowLLMRule, Evidence: buildEvidence(ev, shadowLLMRule, "")})
		}
	}
	if sawLLM && ev.Kind == "proc.exec" {
		if cmd, _ := ev.Data["cmdline"].(string); cmd != "" && chainExecRe.MatchString(cmd) {
			if d.allowAlertLocked(chainRule.ID, ev, cmd, now) {
				out = append(out, AlertTemplate{Rule: chainRule, Evidence: buildEvidence(ev, chainRule, cmd)})
			}
		}
	}
	return out
}

func (r Rule) allowlisted(val string) bool {
	for _, re := range r.allowRe {
		if re.MatchString(val) {
			return true
		}
	}
	return false
}

func (d *Detector) allowAlertLocked(ruleID string, ev model.Event, val string, now time.Time) bool {
	if d.dedupeWin <= 0 {
		return true
	}
	key := ruleID + "|" + ev.SessionID + "|" + ev.Host + "|" + val
	if last, ok := d.dedupe[key]; ok && now.Sub(last) < d.dedupeWin {
		return false
	}
	d.dedupe[key] = now
	return true
}

func (d *Detector) cleanupDedupeLocked(now time.Time) {
	if d.dedupeWin <= 0 {
		return
	}
	for k, ts := range d.dedupe {
		if now.Sub(ts) >= d.dedupeWin {
			delete(d.dedupe, k)
		}
	}
}

func kindMatches(kinds []string, kind string) bool {
	if len(kinds) == 0 {
		return true
	}
	for _, k := range kinds {
		if k == kind {
			return true
		}
	}
	return false
}

var fieldAliases = map[string][]string{
	"cmdline":    {"cmdline", "command", "args"},
	"exe":        {"exe", "executable", "binary"},
	"path":       {"path", "file", "filename", "target"},
	"domain":     {"domain", "host", "hostname", "url", "remote", "remote_addr", "endpoint"},
	"prompt":     {"prompt", "request", "content", "messages"},
	"response":   {"response", "content", "output", "text"},
	"tool_calls": {"tool_calls", "tools", "tool", "tool_call"},
}

func lookupField(ev model.Event, field string) (string, bool) {
	if field == "" {
		return "", false
	}
	keys := []string{field}
	if aliases, ok := fieldAliases[strings.ToLower(field)]; ok {
		keys = aliases
	}
	for _, k := range keys {
		if v, ok := ev.Data[k]; ok && v != nil {
			return stringify(v), true
		}
	}
	return "", false
}

func stringify(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []byte:
		return string(x)
	case fmt.Stringer:
		return x.String()
	default:
		return model.CanonicalJSON(v)
	}
}

func buildEvidence(ev model.Event, r Rule, matched string) map[string]any {
	evd := map[string]any{
		"rule_id":     r.ID,
		"event_kind":  ev.Kind,
		"event_id":    ev.ID,
		"session_id":  ev.SessionID,
		"pid":         ev.PID,
		"matched":     truncate(matched, 400),
		"observed_at": ev.Timestamp.UTC().Format("2006-01-02T15:04:05.999Z07:00"),
	}
	for k, v := range ev.Data {
		if s, ok := v.(string); ok {
			evd[k] = truncate(s, 400)
		} else {
			evd[k] = v
		}
	}
	return evd
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "..."
}
