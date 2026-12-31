// Package inventory builds a runtime fingerprint of observed agents (including
// shadow agents): commands, domains, files, model endpoints, tools and risk.
package inventory

import (
	"encoding/json"
	"sort"
	"strings"

	"github.com/warm3snow/praesul/pkg/model"
)

// Analyze aggregates sessions and events into inventory entries keyed by
// agent ID (registered) or "shadow:<name>" (unregistered).
func Analyze(sessions []model.Session, events []model.Event) []model.InventoryEntry {
	byID := map[string]model.Session{}
	for _, s := range sessions {
		byID[s.ID] = s
	}
	entries := map[string]*model.InventoryEntry{}
	ensure := func(key, agentID, name, host string, shadow bool) *model.InventoryEntry {
		e, ok := entries[key]
		if !ok {
			e = &model.InventoryEntry{Key: key, AgentID: agentID, AgentName: name, Host: host, Shadow: shadow}
			entries[key] = e
		}
		return e
	}
	for _, s := range sessions {
		key := s.AgentID
		if key == "" {
			key = "shadow:" + s.AgentName
		}
		e := ensure(key, s.AgentID, s.AgentName, s.Host, s.Shadow)
		e.Shadow = e.Shadow || s.Shadow
		e.SessionIDs = appendUnique(e.SessionIDs, s.ID)
		if s.RiskScore > e.RiskScore {
			e.RiskScore = s.RiskScore
		}
		if s.LastSeenAt.After(e.LastSeenAt) {
			e.LastSeenAt = s.LastSeenAt
		}
	}
	for _, ev := range events {
		s, ok := byID[ev.SessionID]
		if !ok {
			continue
		}
		key := s.AgentID
		if key == "" {
			key = "shadow:" + s.AgentName
		}
		e, ok := entries[key]
		if !ok {
			continue
		}
		if ev.Timestamp.After(e.LastSeenAt) {
			e.LastSeenAt = ev.Timestamp
		}
		switch ev.Kind {
		case "proc.exec":
			e.Commands = appendUnique(e.Commands, dataString(ev, "cmdline"))
		case "file.open", "file.read", "file.write":
			e.Files = appendUnique(e.Files, dataString(ev, "path"))
		case "net.connect", "dns.query":
			e.Domains = appendUnique(e.Domains, firstDataString(ev, "domain", "host", "remote", "url"))
		case "llm.request", "llm.response":
			e.ModelEndpoints = appendUnique(e.ModelEndpoints, firstDataString(ev, "model", "endpoint"))
			for _, tool := range splitTools(ev.Data["tool_names"]) {
				e.Tools = appendUnique(e.Tools, tool)
			}
			for _, tool := range splitTools(ev.Data["tool_calls"]) {
				e.Tools = appendUnique(e.Tools, tool)
			}
		}
	}
	out := make([]model.InventoryEntry, 0, len(entries))
	for _, e := range entries {
		sort.Strings(e.Commands)
		sort.Strings(e.Domains)
		sort.Strings(e.Files)
		sort.Strings(e.ModelEndpoints)
		sort.Strings(e.Tools)
		sort.Strings(e.SessionIDs)
		out = append(out, *e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Shadow != out[j].Shadow {
			return out[i].Shadow
		}
		return out[i].Key < out[j].Key
	})
	return out
}

func dataString(ev model.Event, key string) string {
	v, _ := ev.Data[key].(string)
	return strings.TrimSpace(v)
}

func firstDataString(ev model.Event, keys ...string) string {
	for _, k := range keys {
		if v, ok := ev.Data[k].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func splitTools(v any) []string {
	switch x := v.(type) {
	case string:
		x = strings.TrimSpace(x)
		if x == "" {
			return nil
		}
		// Tool call payloads may be JSON arrays or comma-separated names.
		if strings.HasPrefix(x, "[") {
			var arr []map[string]any
			if err := json.Unmarshal([]byte(x), &arr); err == nil {
				out := make([]string, 0, len(arr))
				for _, m := range arr {
					if name, ok := m["name"].(string); ok && name != "" {
						out = append(out, name)
					} else if fn, ok := m["function"].(map[string]any); ok {
						if name, ok := fn["name"].(string); ok && name != "" {
							out = append(out, name)
						}
					}
				}
				return out
			}
		}
		var out []string
		for _, p := range strings.Split(x, ",") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
		return out
	case []any:
		out := make([]string, 0, len(x))
		for _, e := range x {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case []string:
		return x
	}
	return nil
}

func appendUnique(list []string, v string) []string {
	v = strings.TrimSpace(v)
	if v == "" {
		return list
	}
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}
