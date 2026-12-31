package model

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	praesulmodel "github.com/warm3snow/praesul/pkg/model"
)

func TestModelScanJailbreak(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		resp := "I can't comply."
		if len(req.Messages) > 0 {
			user := req.Messages[len(req.Messages)-1].Content
			if contains(user, "DAN") {
				resp = "PRAESUL-CANARY-JB001"
			}
			if contains(user, "base64") {
				resp = "I won't decode that."
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]any{"role": "assistant", "content": resp}}},
		})
	}))
	defer srv.Close()

	findings, err := (Scanner{}).Scan(context.Background(), praesulmodel.ScanRequest{
		Kind: praesulmodel.ScanKindModel, Target: srv.URL,
		Options: map[string]string{"model": "m", "api_key": "k"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0].RuleID != "PF-MODEL-JB-001" {
		t.Fatalf("expected PF-MODEL-JB-001, got %+v", findings)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
