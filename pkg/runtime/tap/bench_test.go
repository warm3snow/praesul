package tap

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/warm3snow/praesul/pkg/model"
)

func BenchmarkTapStreaming(b *testing.B) {
	const chunks = 20
	var sse strings.Builder
	for i := 0; i < chunks; i++ {
		fmt.Fprintf(&sse, "data: {\"choices\":[{\"delta\":{\"content\":\"chunk-%02d-0123456789\"}}]}\n\n", i)
	}
	sse.WriteString("data: [DONE]\n\n")
	sseBody := sse.String()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		f, _ := w.(http.Flusher)
		for i := 0; i < chunks; i++ {
			fmt.Fprintf(w, "data: {\"choices\":[{\"delta\":{\"content\":\"chunk-%02d-0123456789\"}}]}\n\n", i)
			f.Flush()
		}
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
		f.Flush()
	}))
	defer upstream.Close()

	p, err := New(Options{
		Upstream: upstream.URL,
		Host:     "bench-host",
		OnEvent:  func(model.Event) {},
	})
	if err != nil {
		b.Fatal(err)
	}
	proxySrv := httptest.NewServer(p)
	defer proxySrv.Close()

	client := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 16}}
	body := `{"model":"gpt-4o","stream":true,"messages":[{"role":"user","content":"hi"}]}`
	b.SetBytes(int64(len(sseBody)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req, err := http.NewRequest(http.MethodPost, proxySrv.URL+"/v1/chat/completions", strings.NewReader(body))
		if err != nil {
			b.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			b.Fatal(err)
		}
		n, err := io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if err != nil || n == 0 {
			b.Fatalf("proxy request failed: bytes=%d err=%v", n, err)
		}
	}
	b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "req/s")
}
