package watch

import (
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/warm3snow/praesul/pkg/model"
)

const (
	ansiReset   = "\x1b[0m"
	ansiBold    = "\x1b[1m"
	ansiDim     = "\x1b[2m"
	ansiReverse = "\x1b[7m"
	ansiRed     = "\x1b[31m"
	ansiGreen   = "\x1b[32m"
	ansiYellow  = "\x1b[33m"
	ansiBlue    = "\x1b[34m"
	ansiMagenta = "\x1b[35m"
	ansiCyan    = "\x1b[36m"
)

type theme struct {
	noColor bool
}

func (t theme) wrap(code, s string) string {
	if t.noColor {
		return s
	}
	return code + s + ansiReset
}

func (t theme) dim(s string) string { return t.wrap(ansiDim, s) }
func (t theme) section(title string) string {
	return t.wrap(ansiBold+ansiCyan, "▌ "+title)
}

func styleCode(style string) string {
	switch style {
	case "red":
		return ansiRed
	case "green":
		return ansiGreen
	case "yellow":
		return ansiYellow
	case "cyan":
		return ansiCyan
	case "magenta":
		return ansiMagenta
	case "dim":
		return ansiDim
	case "bold":
		return ansiBold
	default:
		return ""
	}
}

func severityStyle(s model.Severity) string {
	switch s {
	case model.SeverityCritical, model.SeverityHigh:
		return "red"
	case model.SeverityMedium:
		return "yellow"
	case model.SeverityLow:
		return "cyan"
	default:
		return "dim"
	}
}

func verdictStyle(v model.Verdict) string {
	switch v {
	case model.VerdictPass:
		return "green"
	case model.VerdictConditional:
		return "yellow"
	case model.VerdictReject:
		return "red"
	default:
		return "dim"
	}
}

func statusStyle(status string) string {
	switch status {
	case "completed", "pass", "active", "closed", "resolved", "approved":
		return "green"
	case "failed", "reject", "denied":
		return "red"
	case "running", "queued", "pending", "open", "conditional":
		return "yellow"
	default:
		return ""
	}
}

type cell struct {
	text  string
	style string
}

func plainCell(s string) cell { return cell{text: s} }

func styledCell(s, style string) cell { return cell{text: s, style: style} }

func fit(s string, width int) string {
	if width <= 0 {
		return ""
	}
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\t", " ")
	r := []rune(s)
	if len(r) <= width {
		return s + strings.Repeat(" ", width-len(r))
	}
	if width == 1 {
		return string(r[:1])
	}
	return string(r[:width-1]) + "…"
}

func visibleLen(s string) int {
	n := 0
	for i := 0; i < len(s); {
		if s[i] == 0x1b {
			j := i + 1
			if j < len(s) && s[j] == '[' {
				j++
				for j < len(s) && !(s[j] >= '@' && s[j] <= '~') {
					j++
				}
				if j < len(s) {
					j++
				}
			} else {
				j++
			}
			i = j
			continue
		}
		_, size := utf8.DecodeRuneInString(s[i:])
		n++
		i += size
	}
	return n
}

func truncateANSI(s string, width int) string {
	if width <= 0 {
		return ""
	}
	if visibleLen(s) <= width {
		return s
	}
	var b strings.Builder
	visible := 0
	for i := 0; i < len(s); {
		if s[i] == 0x1b {
			j := i + 1
			if j < len(s) && s[j] == '[' {
				j++
				for j < len(s) && !(s[j] >= '@' && s[j] <= '~') {
					j++
				}
				if j < len(s) {
					j++
				}
			} else {
				j++
			}
			b.WriteString(s[i:j])
			i = j
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if visible >= width {
			break
		}
		b.WriteRune(r)
		visible++
		i += size
	}
	if strings.Contains(b.String(), "\x1b") && !strings.HasSuffix(b.String(), ansiReset) {
		b.WriteString(ansiReset)
	}
	return b.String()
}

func padANSI(s string, width int) string {
	if n := visibleLen(s); n < width {
		return s + strings.Repeat(" ", width-n)
	}
	return s
}

func (t theme) table(headers []string, rows [][]cell, width int) []string {
	if len(headers) == 0 {
		return nil
	}
	widths := make([]int, len(headers))
	for i, h := range headers {
		widths[i] = utf8.RuneCountInString(h)
	}
	for _, row := range rows {
		for i := 0; i < len(row) && i < len(widths); i++ {
			if l := utf8.RuneCountInString(row[i].text); l > widths[i] {
				widths[i] = l
			}
		}
	}
	gaps := 2 * (len(headers) - 1)
	available := width - gaps
	if available < len(headers) {
		available = len(headers)
	}
	for {
		sum := 0
		maxIdx := 0
		for i, w := range widths {
			sum += w
			if w > widths[maxIdx] {
				maxIdx = i
			}
		}
		if sum <= available {
			break
		}
		if widths[maxIdx] <= 4 {
			break
		}
		widths[maxIdx]--
	}
	line := func(cells []cell, header bool) string {
		var b strings.Builder
		for i, h := range headers {
			if i > 0 {
				b.WriteString("  ")
			}
			text, style := "", ""
			if header {
				text = h
				style = "bold"
			} else if i < len(cells) {
				text = cells[i].text
				style = cells[i].style
			}
			part := fit(text, widths[i])
			if code := styleCode(style); code != "" {
				part = t.wrap(code, part)
			}
			b.WriteString(part)
		}
		return b.String()
	}
	out := []string{t.dim(line(nil, true))}
	sepWidth := 0
	for i, w := range widths {
		if i > 0 {
			sepWidth += 2
		}
		sepWidth += w
	}
	out = append(out, t.dim(strings.Repeat("─", sepWidth)))
	for _, row := range rows {
		out = append(out, line(row, false))
	}
	return out
}

func joinColumns(left, right []string, width int) []string {
	if width < 90 {
		out := append([]string{}, left...)
		out = append(out, "")
		out = append(out, right...)
		return out
	}
	gap := 4
	leftW := (width - gap) / 2
	rightW := width - gap - leftW
	n := len(left)
	if len(right) > n {
		n = len(right)
	}
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		l, r := "", ""
		if i < len(left) {
			l = left[i]
		}
		if i < len(right) {
			r = right[i]
		}
		out = append(out, padANSI(l, leftW)+strings.Repeat(" ", gap)+truncateANSI(r, rightW))
	}
	return out
}

func (t theme) bar(n, max, width int, color string) string {
	if width <= 0 {
		return ""
	}
	if max <= 0 {
		max = 1
	}
	filled := n * width / max
	if filled > width {
		filled = width
	}
	if filled < 0 {
		filled = 0
	}
	return t.wrap(color, strings.Repeat("█", filled)) + t.dim(strings.Repeat("░", width-filled))
}

func (t theme) kv(label string, value any) string {
	return "  " + t.dim(fit(label, 24)) + fmt.Sprint(value)
}

func (t theme) distribution(title string, counts []Count, total, width int) []string {
	lines := []string{t.section(title)}
	if len(counts) == 0 {
		return append(lines, "  "+t.dim("no data"))
	}
	max := 1
	for _, c := range counts {
		if c.Count > max {
			max = c.Count
		}
	}
	barW := width - 34
	if barW < 8 {
		barW = 8
	}
	if barW > 30 {
		barW = 30
	}
	for _, c := range counts {
		name := fit(c.Name, 20)
		line := "  " + name + " " + t.bar(c.Count, max, barW, ansiCyan) + fmt.Sprintf(" %4d", c.Count)
		if total > 0 {
			line += t.dim(fmt.Sprintf(" %5.1f%%", float64(c.Count)*100/float64(total)))
		}
		lines = append(lines, line)
	}
	return lines
}

func (t theme) header(title string, generated time.Time, interval time.Duration, width int) string {
	right := t.dim("updated " + generated.Local().Format("15:04:05"))
	if interval > 0 {
		right += t.dim(fmt.Sprintf(" · every %s", interval))
	}
	left := t.wrap(ansiBold+ansiCyan, title)
	gap := width - visibleLen(left) - visibleLen(right)
	if gap < 1 {
		gap = 1
	}
	return left + strings.Repeat(" ", gap) + right
}

func (t theme) tabs(names []string, active int, width int) string {
	var b strings.Builder
	for i, name := range names {
		label := fmt.Sprintf(" %d %s ", i+1, name)
		if i == active {
			b.WriteString(t.wrap(ansiReverse+ansiBold, label))
		} else {
			b.WriteString(t.dim(label))
		}
		b.WriteString(" ")
	}
	return truncateANSI(b.String(), width)
}

func (t theme) frame(title string, generated time.Time, interval time.Duration, tabNames []string, active int, content []string, width, height int, footer string) string {
	if width < 60 {
		width = 60
	}
	if height < 12 {
		height = 12
	}
	if active < 0 || active >= len(tabNames) {
		active = 0
	}
	lines := []string{
		truncateANSI(t.header(title, generated, interval, width), width),
		t.tabs(tabNames, active, width),
		t.dim(strings.Repeat("─", width)),
	}
	bodyHeight := height - len(lines) - 1
	if bodyHeight < 1 {
		bodyHeight = 1
	}
	if len(content) > bodyHeight {
		more := len(content) - bodyHeight + 1
		content = append([]string{}, content[:bodyHeight-1]...)
		content = append(content, t.dim(fmt.Sprintf("… %d more lines (enlarge terminal)", more)))
	}
	lines = append(lines, content...)
	lines = append(lines, truncateANSI(t.dim(footer), width))
	return strings.Join(lines, "\n")
}

// RenderPreflight renders one Preflight dashboard frame.
func RenderPreflight(snap PreflightSnapshot, width, height, tab int, interval time.Duration, noColor bool) string {
	t := theme{noColor: noColor}
	tabs := []string{"Overview", "Scans", "Findings", "Passports"}
	if tab < 0 || tab >= len(tabs) {
		tab = 0
	}
	var content []string
	switch tab {
	case 0:
		content = renderPreflightOverview(t, snap, width)
	case 1:
		content = renderPreflightScans(t, snap, width)
	case 2:
		content = renderPreflightFindings(t, snap, width)
	case 3:
		content = renderPreflightPassports(t, snap, width)
	}
	footer := "q quit · r refresh · 1-4/tab switch view"
	return t.frame("Praesul · Preflight Engine", snap.GeneratedAt, interval, tabs, tab, content, width, height, footer)
}

func renderPreflightOverview(t theme, snap PreflightSnapshot, width int) []string {
	left := []string{
		t.section("Engine"),
		t.kv("Agents", snap.Stats.Agents),
		t.kv("Scan runs", snap.Stats.ScanRuns),
		t.kv("Findings", snap.Stats.Findings),
		t.kv("Passports", snap.Stats.Passports),
		t.kv("Approvals", snap.Stats.Approvals),
		"",
		t.section("Scans by status"),
	}
	left = append(left, t.distribution("", statusCounts(snap.RunsByStatus), snap.Stats.ScanRuns, width/2-4)[1:]...)
	kindCounts := make([]Count, 0, len(snap.RunsByKind))
	for k, v := range snap.RunsByKind {
		kindCounts = append(kindCounts, Count{Name: string(k), Count: v})
	}
	sortCounts(kindCounts)
	left = append(left, "", t.section("Scans by kind"))
	left = append(left, t.distribution("", kindCounts, snap.Stats.ScanRuns, width/2-4)[1:]...)

	right := []string{
		t.section("Findings by severity"),
	}
	sevCounts := make([]Count, 0, len(snap.FindingsBySeverity))
	for s, n := range snap.FindingsBySeverity {
		sevCounts = append(sevCounts, Count{Name: string(s), Count: n})
	}
	sortCountsBySeverity(sevCounts)
	right = append(right, t.distribution("", sevCounts, snap.Stats.Findings, width/2-4)[1:]...)
	right = append(right, "", t.section("Findings by engine"))
	engCounts := make([]Count, 0, len(snap.FindingsByEngine))
	for e, n := range snap.FindingsByEngine {
		engCounts = append(engCounts, Count{Name: e, Count: n})
	}
	sortCounts(engCounts)
	right = append(right, t.distribution("", engCounts, snap.Stats.Findings, width/2-4)[1:]...)
	right = append(right, "", t.section("Passport verdicts"))
	verdicts := make([]Count, 0, len(snap.PassportsByVerdict))
	for v, n := range snap.PassportsByVerdict {
		verdicts = append(verdicts, Count{Name: string(v), Count: n})
	}
	sortCounts(verdicts)
	right = append(right, t.distribution("", verdicts, snap.Stats.Passports, width/2-4)[1:]...)
	right = append(right, "", t.section("Top rules"))
	if len(snap.TopRules) == 0 {
		right = append(right, "  "+t.dim("no data"))
	} else {
		for _, c := range snap.TopRules {
			right = append(right, fmt.Sprintf("  %-22s %5d", fit(c.Name, 22), c.Count))
		}
	}
	return joinColumns(left, right, width)
}

func renderPreflightScans(t theme, snap PreflightSnapshot, width int) []string {
	rows := make([][]cell, 0, len(snap.Runs))
	for _, r := range snap.Runs {
		verdict := string(r.Summary.Verdict)
		rows = append(rows, []cell{
			plainCell(r.ID),
			plainCell(string(r.Kind)),
			styledCell(string(r.Status), statusStyle(string(r.Status))),
			styledCell(verdict, verdictStyle(r.Summary.Verdict)),
			plainCell(fmt.Sprintf("%d", r.Summary.RiskScore)),
			plainCell(fmt.Sprintf("%d", snap.RunFindings[r.ID])),
			plainCell(r.StartedAt.Local().Format("15:04:05")),
			plainCell(r.Target),
		})
	}
	if len(rows) == 0 {
		return []string{t.section("Scans"), "  " + t.dim("no scan runs yet")}
	}
	return append([]string{t.section(fmt.Sprintf("Scans (%d)", len(rows)))},
		t.table([]string{"ID", "Kind", "Status", "Verdict", "Risk", "Findings", "Started", "Target"}, rows, width)...)
}

func renderPreflightFindings(t theme, snap PreflightSnapshot, width int) []string {
	rows := make([][]cell, 0, len(snap.Findings))
	for _, f := range snap.Findings {
		rows = append(rows, []cell{
			styledCell(string(f.Severity), severityStyle(f.Severity)),
			plainCell(f.Engine),
			plainCell(f.RuleID),
			styledCell(f.Status, statusStyle(f.Status)),
			plainCell(f.Title),
			plainCell(f.Location),
		})
	}
	if len(rows) == 0 {
		return []string{t.section("Findings"), "  " + t.dim("no findings yet")}
	}
	return append([]string{t.section(fmt.Sprintf("Findings (%d)", len(rows)))},
		t.table([]string{"Severity", "Engine", "Rule", "Status", "Title", "Location"}, rows, width)...)
}

func renderPreflightPassports(t theme, snap PreflightSnapshot, width int) []string {
	rows := make([][]cell, 0, len(snap.Passports))
	for _, p := range snap.Passports {
		agent := snap.AgentNames[p.AgentID]
		if agent == "" {
			agent = p.AgentID
		}
		rows = append(rows, []cell{
			plainCell(agent),
			plainCell(p.AgentVersion),
			styledCell(string(p.Verdict), verdictStyle(p.Verdict)),
			plainCell(fmt.Sprintf("%d", p.RiskScore)),
			plainCell(p.IssuedAt.Local().Format("01-02 15:04")),
			plainCell(p.ID),
		})
	}
	if len(rows) == 0 {
		return []string{t.section("Passports"), "  " + t.dim("no passports issued yet")}
	}
	return append([]string{t.section(fmt.Sprintf("Passports (%d)", len(rows)))},
		t.table([]string{"Agent", "Version", "Verdict", "Risk", "Issued", "ID"}, rows, width)...)
}

func statusCounts(m map[model.ScanStatus]int) []Count {
	out := make([]Count, 0, len(m))
	for k, v := range m {
		out = append(out, Count{Name: string(k), Count: v})
	}
	sortCounts(out)
	return out
}

func sortCounts(c []Count) {
	sort.Slice(c, func(i, j int) bool {
		if c[i].Count != c[j].Count {
			return c[i].Count > c[j].Count
		}
		return c[i].Name < c[j].Name
	})
}

func sortCountsBySeverity(c []Count) {
	sort.Slice(c, func(i, j int) bool {
		return model.Severity(c[i].Name).Rank() > model.Severity(c[j].Name).Rank()
	})
}

// RenderRuntime renders one Runtime dashboard frame.
func RenderRuntime(snap RuntimeSnapshot, width, height, tab int, interval time.Duration, noColor bool) string {
	t := theme{noColor: noColor}
	tabs := []string{"Overview", "Sessions", "Alerts", "Activity", "Inventory"}
	if tab < 0 || tab >= len(tabs) {
		tab = 0
	}
	var content []string
	switch tab {
	case 0:
		content = renderRuntimeOverview(t, snap, width)
	case 1:
		content = renderRuntimeSessions(t, snap, width)
	case 2:
		content = renderRuntimeAlerts(t, snap, width)
	case 3:
		content = renderRuntimeActivity(t, snap, width)
	case 4:
		content = renderRuntimeInventory(t, snap, width)
	}
	footer := "q quit · r refresh · 1-5/tab switch view"
	return t.frame("Praesul · Runtime Engine", snap.GeneratedAt, interval, tabs, tab, content, width, height, footer)
}

func renderRuntimeOverview(t theme, snap RuntimeSnapshot, width int) []string {
	left := []string{
		t.section("Engine"),
		t.kv("Sessions total", snap.Stats.Sessions),
		t.kv("Sessions active", snap.ActiveSessions),
		t.kv("Shadow sessions", snap.ShadowSessions),
		t.kv("Events total", snap.Stats.Events),
		t.kv("Events analyzed", fmt.Sprintf("%d (latest)", snap.EventsSampled)),
		t.kv("Alerts", snap.Stats.Alerts),
		t.kv("Open alerts", snap.Stats.OpenAlerts),
		t.kv("Pending approvals", snap.PendingApprovals),
		t.kv("Runtime findings", snap.Stats.Findings),
		"",
		t.section("Events by kind (sampled)"),
	}
	left = append(left, t.distribution("", snap.EventsByKind, snap.EventsSampled, width/2-4)[1:]...)
	left = append(left, "", t.section("Top risk sessions"))
	if len(snap.TopRiskSessions) == 0 {
		left = append(left, "  "+t.dim("no sessions"))
	} else {
		limit := 8
		if len(snap.TopRiskSessions) < limit {
			limit = len(snap.TopRiskSessions)
		}
		for _, s := range snap.TopRiskSessions[:limit] {
			name := s.AgentName
			if s.Shadow {
				name += " (shadow)"
			}
			left = append(left, fmt.Sprintf("  %-24s risk %3d  %s", fit(name, 24), s.RiskScore, t.dim(s.Status)))
		}
	}

	right := []string{t.section("Alerts by severity")}
	sev := make([]Count, 0, len(snap.AlertsBySeverity))
	for s, n := range snap.AlertsBySeverity {
		sev = append(sev, Count{Name: string(s), Count: n})
	}
	sortCountsBySeverity(sev)
	right = append(right, t.distribution("", sev, snap.Stats.Alerts, width/2-4)[1:]...)
	right = append(right, "", t.section("Alerts by status"))
	st := make([]Count, 0, len(snap.AlertsByStatus))
	for s, n := range snap.AlertsByStatus {
		st = append(st, Count{Name: s, Count: n})
	}
	sortCounts(st)
	right = append(right, t.distribution("", st, snap.Stats.Alerts, width/2-4)[1:]...)
	right = append(right, "", t.section("Top alert rules"))
	if len(snap.AlertsByRule) == 0 {
		right = append(right, "  "+t.dim("no alerts"))
	} else {
		for _, c := range snap.AlertsByRule {
			right = append(right, fmt.Sprintf("  %-22s %5d", fit(c.Name, 22), c.Count))
		}
	}
	return joinColumns(left, right, width)
}

func renderRuntimeSessions(t theme, snap RuntimeSnapshot, width int) []string {
	rows := make([][]cell, 0, len(snap.Sessions))
	for _, s := range snap.Sessions {
		shadow := ""
		if s.Shadow {
			shadow = "yes"
		}
		rows = append(rows, []cell{
			plainCell(s.ID),
			plainCell(s.AgentName),
			styledCell(shadow, map[bool]string{true: "yellow", false: ""}[s.Shadow]),
			styledCell(s.Status, statusStyle(s.Status)),
			plainCell(fmt.Sprintf("%d", s.RiskScore)),
			plainCell(s.Host),
			plainCell(fmt.Sprintf("%d", s.RootPID)),
			plainCell(s.LastSeenAt.Local().Format("15:04:05")),
		})
	}
	if len(rows) == 0 {
		return []string{t.section("Sessions"), "  " + t.dim("no sessions yet")}
	}
	return append([]string{t.section(fmt.Sprintf("Sessions (%d)", len(rows)))},
		t.table([]string{"ID", "Agent", "Shadow", "Status", "Risk", "Host", "RootPID", "Last seen"}, rows, width)...)
}

func renderRuntimeAlerts(t theme, snap RuntimeSnapshot, width int) []string {
	rows := make([][]cell, 0, len(snap.Alerts))
	for _, a := range snap.Alerts {
		rows = append(rows, []cell{
			styledCell(string(a.Severity), severityStyle(a.Severity)),
			styledCell(a.Status, statusStyle(a.Status)),
			plainCell(a.Action),
			plainCell(a.RuleID),
			plainCell(a.SessionID),
			plainCell(a.CreatedAt.Local().Format("15:04:05")),
			plainCell(a.Title),
		})
	}
	if len(rows) == 0 {
		return []string{t.section("Alerts"), "  " + t.dim("no alerts yet")}
	}
	return append([]string{t.section(fmt.Sprintf("Alerts (%d)", len(rows)))},
		t.table([]string{"Severity", "Status", "Action", "Rule", "Session", "Created", "Title"}, rows, width)...)
}

func renderRuntimeActivity(t theme, snap RuntimeSnapshot, width int) []string {
	half := width/2 - 4
	left := []string{t.section("Top commands (sampled)")}
	left = append(left, countLines(t, snap.TopCommands, half)...)
	left = append(left, "", t.section("Top file paths (sampled)"))
	left = append(left, countLines(t, snap.TopPaths, half)...)

	right := []string{t.section("Top domains (sampled)")}
	right = append(right, countLines(t, snap.TopDomains, half)...)
	right = append(right, "", t.section("Top tools (inventory)"))
	right = append(right, countLines(t, snap.TopTools, half)...)
	return joinColumns(left, right, width)
}

func countLines(t theme, counts []Count, width int) []string {
	if len(counts) == 0 {
		return []string{"  " + t.dim("no data")}
	}
	lines := make([]string, 0, len(counts))
	for _, c := range counts {
		lines = append(lines, "  "+fit(c.Name, width-8)+fmt.Sprintf(" %5d", c.Count))
	}
	return lines
}

func renderRuntimeInventory(t theme, snap RuntimeSnapshot, width int) []string {
	rows := make([][]cell, 0, len(snap.Inventory))
	for _, e := range snap.Inventory {
		shadow := ""
		if e.Shadow {
			shadow = "yes"
		}
		rows = append(rows, []cell{
			plainCell(e.AgentName),
			styledCell(shadow, map[bool]string{true: "yellow", false: ""}[e.Shadow]),
			plainCell(fmt.Sprintf("%d", e.RiskScore)),
			plainCell(fmt.Sprintf("%d", len(e.SessionIDs))),
			plainCell(fmt.Sprintf("%d", len(e.Commands))),
			plainCell(fmt.Sprintf("%d", len(e.Domains))),
			plainCell(fmt.Sprintf("%d", len(e.Files))),
			plainCell(strings.Join(e.Tools, ",")),
		})
	}
	if len(rows) == 0 {
		return []string{t.section("Inventory"), "  " + t.dim("no inventory yet")}
	}
	return append([]string{t.section(fmt.Sprintf("Inventory (%d)", len(rows)))},
		t.table([]string{"Agent", "Shadow", "Risk", "Sessions", "Cmds", "Domains", "Files", "Tools"}, rows, width)...)
}
