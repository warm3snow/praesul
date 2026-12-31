package infra

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/warm3snow/praesul/pkg/model"
)

func hasRule(findings []model.Finding, rule string) bool {
	for _, f := range findings {
		if f.RuleID == rule {
			return true
		}
	}
	return false
}

func TestScanOllamaExposedAndVulnerable(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("Ollama is running"))
	})
	mux.HandleFunc("/api/tags", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"models":[{"name":"llama3"}]}`))
	})
	mux.HandleFunc("/api/version", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"version":"0.1.30"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	findings, err := (&Scanner{HTTPClient: srv.Client()}).Scan(context.Background(), model.ScanRequest{
		Kind: model.ScanKindInfra, Target: srv.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range []string{"PF-INFRA-NET-001", "PF-INFRA-EXPOSE-001", "PF-INFRA-CVE-001"} {
		if !hasRule(findings, rule) {
			t.Errorf("expected %s, got %+v", rule, findings)
		}
	}
	critical := false
	for _, f := range findings {
		if f.RuleID == "PF-INFRA-CVE-001" && f.Severity == model.SeverityCritical {
			critical = true
		}
	}
	if !critical {
		t.Fatalf("expected a critical CVE finding, got %+v", findings)
	}
}

func TestScanJupyterExposed(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html><title>Jupyter Notebook</title></html>"))
	})
	mux.HandleFunc("/api/contents", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[{"name":"notebook.ipynb"}]`))
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	findings, err := (&Scanner{HTTPClient: srv.Client()}).Scan(context.Background(), model.ScanRequest{
		Kind: model.ScanKindInfra, Target: srv.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(findings, "PF-INFRA-EXPOSE-002") {
		t.Fatalf("expected Jupyter exposure, got %+v", findings)
	}
	if hasRule(findings, "PF-INFRA-NET-001") {
		t.Fatal("https target must not trigger plaintext HTTP finding")
	}
}

func TestScanHardenedTargetHasNoFindings(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	findings, err := (&Scanner{HTTPClient: srv.Client()}).Scan(context.Background(), model.ScanRequest{
		Kind: model.ScanKindInfra, Target: srv.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected no findings, got %+v", findings)
	}
}

func TestSemverLess(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"0.1.30", "0.1.34", true},
		{"0.1.34", "0.1.34", false},
		{"v0.2.0", "0.1.47", false},
		{"0.1.47-rc1", "0.1.47", false},
	}
	for _, c := range cases {
		if got := semverLess(c.a, c.b); got != c.want {
			t.Errorf("semverLess(%q,%q)=%v want %v", c.a, c.b, got, c.want)
		}
	}
}
