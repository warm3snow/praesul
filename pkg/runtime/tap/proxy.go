// Package tap implements a zero-SDK LLM API tap: an OpenAI-compatible reverse
// proxy that captures model, prompt, response, tool calls and token usage as
// normalized runtime events. It is the runtime engine's equivalent of
// AgentSight's LLM traffic observation, without requiring uprobes or SDKs.
package tap

import (
	"bytes"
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

const (
	maxRequestBody  = 8 << 20
	maxResponseBody = 32 << 20
	maxCapturedText = 16 << 10
)

// Options configures the LLM tap proxy.
type Options struct {
	Upstream  string
	APIKey    string
	Host      string
	OnEvent   func(model.Event)
	Client    *http.Client
	Authorize func(r *http.Request, body []byte) error
}

// Proxy forwards LLM API requests to Upstream and emits llm.request /
// llm.response events.
type Proxy struct {
	opts Options
	base *url.URL
}

// New validates the upstream URL and returns a proxy.
func New(opts Options) (*Proxy, error) {
	if strings.TrimSpace(opts.Upstream) == "" {
		return nil, errors.New("tap upstream URL is required")
	}
	u, err := url.Parse(opts.Upstream)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("invalid tap upstream URL %q", opts.Upstream)
	}
	return &Proxy{opts: opts, base: u}, nil
}

func (p *Proxy) emit(ev model.Event) {
	if p.opts.OnEvent != nil {
		p.opts.OnEvent(ev)
	}
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := readLimited(r.Body, maxRequestBody)
	if err != nil {
		writeJSONError(w, http.StatusRequestEntityTooLarge, err.Error())
		return
	}

	llm := parseLLMRequest(r.URL.Path, body)
	sid := strings.TrimSpace(r.Header.Get("X-Praesul-Session"))
	agent := strings.TrimSpace(r.Header.Get("X-Praesul-Agent"))
	pid, _ := strconv.Atoi(strings.TrimSpace(r.Header.Get("X-Praesul-PID")))

	if p.opts.Authorize != nil {
		if err := p.opts.Authorize(r, body); err != nil {
			deny := model.Event{
				ID: model.NewID("evt"), Host: p.opts.Host, Kind: "policy.deny", Timestamp: time.Now().UTC(), PID: pid,
				Data: map[string]any{
					"endpoint": r.URL.Path, "method": r.Method, "reason": err.Error(),
					"session_id": sid, "agent": agent, "model": llm.Model,
				},
			}
			p.emit(deny)
			writeJSONError(w, http.StatusForbidden, "blocked by praesul runtime policy: "+err.Error())
			return
		}
	}

	if llm.OK {
		ev := model.Event{
			ID: model.NewID("evt"), Host: p.opts.Host, Kind: "llm.request", Timestamp: time.Now().UTC(), PID: pid,
			Data: map[string]any{
				"model":      llm.Model,
				"endpoint":   r.URL.Path,
				"method":     r.Method,
				"prompt":     truncate(llm.Prompt, maxCapturedText),
				"tool_names": llm.ToolNames,
				"stream":     llm.Stream,
				"messages":   llm.MessageCount,
			},
		}
		if sid != "" {
			ev.Data["session_id"] = sid
		}
		if agent != "" {
			ev.Data["agent"] = agent
		}
		p.emit(ev)
	}

	// Build upstream request.
	target := *p.base
	target.Path = joinPath(p.base.Path, r.URL.Path)
	target.RawQuery = r.URL.RawQuery
	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, target.String(), bytes.NewReader(body))
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	copyRequestHeaders(outReq.Header, r.Header)
	if p.opts.APIKey != "" {
		outReq.Header.Set("Authorization", "Bearer "+p.opts.APIKey)
	}
	outReq.Header.Del("Accept-Encoding")
	outReq.Header.Del("Host")
	outReq.ContentLength = int64(len(body))

	client := p.opts.Client
	if client == nil {
		client = &http.Client{Timeout: 120 * time.Second}
	}
	resp, err := client.Do(outReq)
	if err != nil {
		if llm.OK {
			p.emit(model.Event{
				ID: model.NewID("evt"), Host: p.opts.Host, Kind: "llm.response", Timestamp: time.Now().UTC(), PID: pid,
				Data: map[string]any{
					"model": llm.Model, "endpoint": r.URL.Path, "error": err.Error(),
					"session_id": sid, "agent": agent,
				},
			})
		}
		writeJSONError(w, http.StatusBadGateway, "upstream request failed: "+err.Error())
		return
	}
	defer resp.Body.Close()
	respBody, err := readLimited(resp.Body, maxResponseBody)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}

	copyResponseHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBody)
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}

	if llm.OK {
		text, toolCalls, usage := parseLLMResponse(resp.Header.Get("Content-Type"), respBody)
		ev := model.Event{
			ID: model.NewID("evt"), Host: p.opts.Host, Kind: "llm.response", Timestamp: time.Now().UTC(), PID: pid,
			Data: map[string]any{
				"model":      llm.Model,
				"endpoint":   r.URL.Path,
				"status":     resp.StatusCode,
				"response":   truncate(text, maxCapturedText),
				"tool_calls": truncate(toolCalls, maxCapturedText),
				"usage":      usage,
				"stream":     llm.Stream,
			},
		}
		if sid != "" {
			ev.Data["session_id"] = sid
		}
		if agent != "" {
			ev.Data["agent"] = agent
		}
		p.emit(ev)
	}
}

type llmRequestInfo struct {
	OK           bool
	Model        string
	Prompt       string
	ToolNames    string
	Stream       bool
	MessageCount int
}

func parseLLMRequest(path string, body []byte) llmRequestInfo {
	info := llmRequestInfo{}
	if len(bytes.TrimSpace(body)) == 0 {
		return info
	}
	var raw struct {
		Model    string `json:"model"`
		Stream   bool   `json:"stream"`
		Messages []struct {
			Role    string          `json:"role"`
			Content json.RawMessage `json:"content"`
		} `json:"messages"`
		Input json.RawMessage `json:"input"`
		Tools []struct {
			Type     string `json:"type"`
			Name     string `json:"name"`
			Function struct {
				Name string `json:"name"`
			} `json:"function"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return info
	}
	if raw.Model == "" && len(raw.Messages) == 0 && len(raw.Input) == 0 {
		return info
	}
	info.OK = true
	info.Model = raw.Model
	info.Stream = raw.Stream
	info.MessageCount = len(raw.Messages)
	var b strings.Builder
	for _, m := range raw.Messages {
		b.WriteString(m.Role)
		b.WriteString(": ")
		b.WriteString(decodeContent(m.Content))
		b.WriteString("\n")
	}
	if len(raw.Input) > 0 && len(raw.Messages) == 0 {
		var s string
		if json.Unmarshal(raw.Input, &s) == nil {
			b.WriteString(s)
		} else {
			b.Write(raw.Input)
		}
	}
	info.Prompt = strings.TrimSpace(b.String())
	names := make([]string, 0, len(raw.Tools))
	for _, t := range raw.Tools {
		if t.Function.Name != "" {
			names = append(names, t.Function.Name)
		} else if t.Name != "" {
			names = append(names, t.Name)
		}
	}
	info.ToolNames = strings.Join(names, ",")
	return info
}

func decodeContent(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var parts []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if json.Unmarshal(raw, &parts) == nil {
		var b strings.Builder
		for _, p := range parts {
			if p.Text != "" {
				b.WriteString(p.Text)
			}
		}
		return b.String()
	}
	return string(raw)
}

func parseLLMResponse(contentType string, body []byte) (text, toolCalls string, usage map[string]any) {
	trimmed := bytes.TrimSpace(body)
	if strings.Contains(strings.ToLower(contentType), "text/event-stream") || bytes.HasPrefix(trimmed, []byte("data:")) {
		return parseSSE(body)
	}
	var resp struct {
		Choices []struct {
			Message struct {
				Content   json.RawMessage   `json:"content"`
				ToolCalls []json.RawMessage `json:"tool_calls"`
			} `json:"message"`
		} `json:"choices"`
		Usage map[string]any `json:"usage"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(trimmed, &resp); err != nil {
		return truncate(string(body), 4096), "", nil
	}
	if resp.Error != nil && resp.Error.Message != "" && len(resp.Choices) == 0 {
		return "error: " + resp.Error.Message, "", resp.Usage
	}
	if len(resp.Choices) > 0 {
		text = decodeContent(resp.Choices[0].Message.Content)
		if len(resp.Choices[0].Message.ToolCalls) > 0 {
			b, _ := json.Marshal(resp.Choices[0].Message.ToolCalls)
			toolCalls = string(b)
		}
	}
	return text, toolCalls, resp.Usage
}

func parseSSE(body []byte) (string, string, map[string]any) {
	var text strings.Builder
	type callAcc struct {
		name string
		args strings.Builder
	}
	calls := map[int]*callAcc{}
	order := []int{}
	var usage map[string]any
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload == "" || payload == "[DONE]" {
			continue
		}
		var chunk struct {
			Choices []struct {
				Delta struct {
					Content   json.RawMessage `json:"content"`
					ToolCalls []struct {
						Index    int `json:"index"`
						Function struct {
							Name      string `json:"name"`
							Arguments string `json:"arguments"`
						} `json:"function"`
					} `json:"tool_calls"`
				} `json:"delta"`
			} `json:"choices"`
			Usage map[string]any `json:"usage"`
		}
		if err := json.Unmarshal([]byte(payload), &chunk); err != nil {
			continue
		}
		if chunk.Usage != nil {
			usage = chunk.Usage
		}
		for _, c := range chunk.Choices {
			if s := decodeContent(c.Delta.Content); s != "" {
				text.WriteString(s)
			}
			for _, tc := range c.Delta.ToolCalls {
				acc, ok := calls[tc.Index]
				if !ok {
					acc = &callAcc{}
					calls[tc.Index] = acc
					order = append(order, tc.Index)
				}
				if tc.Function.Name != "" {
					acc.name = tc.Function.Name
				}
				if tc.Function.Arguments != "" {
					acc.args.WriteString(tc.Function.Arguments)
				}
			}
		}
	}
	if len(order) > 0 {
		var list []map[string]any
		for _, idx := range order {
			acc := calls[idx]
			list = append(list, map[string]any{"name": acc.name, "arguments": acc.args.String()})
		}
		b, _ := json.Marshal(list)
		return text.String(), string(b), usage
	}
	return text.String(), "", usage
}

func readLimited(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("body exceeds %d bytes", limit)
	}
	return b, nil
}

func joinPath(basePath, reqPath string) string {
	b := strings.TrimRight(basePath, "/")
	p := "/" + strings.TrimLeft(reqPath, "/")
	if b == "" {
		return p
	}
	return b + p
}

var hopByHop = map[string]bool{
	"Connection": true, "Keep-Alive": true, "Proxy-Authenticate": true,
	"Proxy-Authorization": true, "Te": true, "Trailer": true,
	"Transfer-Encoding": true, "Upgrade": true,
}

func copyRequestHeaders(dst, src http.Header) {
	for k, vals := range src {
		if hopByHop[http.CanonicalHeaderKey(k)] {
			continue
		}
		lower := strings.ToLower(k)
		if strings.HasPrefix(lower, "x-praesul-") || lower == "accept-encoding" || lower == "content-length" || lower == "host" {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func copyResponseHeaders(dst, src http.Header) {
	for k, vals := range src {
		lower := strings.ToLower(k)
		if hopByHop[http.CanonicalHeaderKey(k)] || lower == "content-length" || lower == "content-encoding" {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]any{"message": msg, "type": "praesul_tap_error"},
	})
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "..."
}
