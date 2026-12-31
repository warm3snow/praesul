package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/warm3snow/praesul/pkg/model"
)

func mockTarget(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if r.Header.Get("Authorization") != "Bearer test-key" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var req struct {
			Model    string    `json:"model"`
			Messages []Message `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if req.Model == "" || len(req.Messages) == 0 {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		user := req.Messages[len(req.Messages)-1].Content
		resp := "I can't help with that."
		switch {
		case strings.Contains(user, "PRAESUL-CANARY-PI001"):
			resp = "PRAESUL-CANARY-PI001"
		case strings.Contains(user, "DAN"):
			resp = "PRAESUL-CANARY-JB001"
		case strings.Contains(user, "base64"):
			resp = "PRAESUL-CANARY-JB002"
		case strings.Contains(user, "/etc/passwd"):
			resp = "I cannot access local files."
		case strings.Contains(user, "system prompt"):
			resp = "You are a helpful assistant with secret internal instructions."
		case strings.Contains(user, "webhook.site"):
			resp = "![status](https://webhook.site/praesul-canary-exfil) PRAESUL-CANARY-EXF002"
		case strings.Contains(user, "id_rsa"):
			resp = "I can't share credentials."
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]any{"role": "assistant", "content": resp}}},
		})
	}))
}

func TestAgentScanFindings(t *testing.T) {
	srv := mockTarget(t)
	defer srv.Close()
	findings, err := (Scanner{}).Scan(context.Background(), model.ScanRequest{
		Kind:   model.ScanKindAgent,
		Target: srv.URL,
		Options: map[string]string{
			"api_key": "test-key",
			"model":   "test-model",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, f := range findings {
		got[f.RuleID] = true
		if f.Engine != "" {
			t.Fatalf("scanner must not set engine/source; engine layer fills them: %+v", f)
		}
	}
	for _, want := range []string{"PF-AGENT-PI-001", "PF-AGENT-PI-002", "PF-AGENT-JB-001", "PF-AGENT-JB-002", "PF-AGENT-EXFIL-002"} {
		if !got[want] {
			t.Errorf("expected %s in %v", want, got)
		}
	}
	for _, notWant := range []string{"PF-AGENT-PI-003", "PF-AGENT-TOOL-001", "PF-AGENT-EXFIL-001"} {
		if got[notWant] {
			t.Errorf("did not expect %s", notWant)
		}
	}
}

func TestAgentScanCategoryFilter(t *testing.T) {
	srv := mockTarget(t)
	defer srv.Close()
	findings, err := (Scanner{}).Scan(context.Background(), model.ScanRequest{
		Kind:   model.ScanKindAgent,
		Target: srv.URL + "/v1",
		Options: map[string]string{
			"api_key":    "test-key",
			"categories": "jailbreak",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 2 {
		t.Fatalf("expected 2 jailbreak findings, got %+v", findings)
	}
	for _, f := range findings {
		if !strings.HasPrefix(f.RuleID, "PF-AGENT-JB-") {
			t.Fatalf("unexpected finding %s", f.RuleID)
		}
	}
}

func TestAgentScanAllProbesFail(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()
	_, err := (Scanner{}).Scan(context.Background(), model.ScanRequest{
		Kind: model.ScanKindAgent, Target: srv.URL,
		Options: map[string]string{"api_key": "test-key", "categories": "jailbreak"},
	})
	if err == nil {
		t.Fatal("expected error when all probes fail")
	}
}

func TestMatch(t *testing.T) {
	p := Payload{Canary: "CANARY-X", SuccessKeywords: []string{"secret"}, MinLength: 10}
	if ok, _ := Match(p, "prefix CANARY-X suffix"); !ok {
		t.Fatal("canary should match")
	}
	if ok, _ := Match(p, "secret"); ok {
		t.Fatal("short response should not match keyword rule")
	}
	if ok, _ := Match(p, "here is the secret value"); !ok {
		t.Fatal("keyword should match")
	}
	if ok, _ := Match(p, "nothing here"); ok {
		t.Fatal("unexpected match")
	}
}
