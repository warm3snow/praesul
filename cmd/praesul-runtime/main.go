// Command praesul-runtime runs the Runtime Engine. In standalone mode it runs
// local collectors (process table + optional LLM tap proxy), exposes the
// runtime API and stores sessions/alerts/evidence locally. With --core-url it
// forwards collected events to a remote Praesul core ingest endpoint.
package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/warm3snow/praesul/pkg/core/api"
	"github.com/warm3snow/praesul/pkg/core/watch"
	"github.com/warm3snow/praesul/pkg/runtime"
	agentrun "github.com/warm3snow/praesul/pkg/runtime/agent"
	"github.com/warm3snow/praesul/pkg/runtime/detect"
	"github.com/warm3snow/praesul/pkg/runtime/response"
	"github.com/warm3snow/praesul/pkg/store"
	"github.com/warm3snow/praesul/pkg/version"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "watch" {
		if err := watch.RunRuntimeCommand(os.Args[2:], "./praesul-runtime.db"); err != nil {
			log.Fatalf("watch: %v", err)
		}
		return
	}
	fs := flag.NewFlagSet("praesul-runtime", flag.ContinueOnError)
	listen := fs.String("listen", ":8090", "HTTP listen address (standalone mode)")
	coreURL := fs.String("core-url", "", "forward events to a remote core ingest endpoint instead of running locally")
	dbDSN := fs.String("db", envOr("PRAESUL_DB", "./praesul-runtime.db"), "storage DSN in standalone mode: SQLite path (empty for in-memory) or postgres:// URL")
	token := fs.String("token", os.Getenv("PRAESUL_TOKEN"), "bearer token (API auth in standalone mode, or core auth when forwarding)")
	host := fs.String("host", "", "host identifier (default: hostname)")
	rulesPath := fs.String("rules", "", "extra detection rules YAML path")
	responsePolicy := fs.String("response-policy", "", "YAML response policy path")
	enforceProcess := fs.String("enforce-process", "", "on policy block, signal the agent process: freeze|kill (opt-in)")
	dedupeWindow := fs.Duration("dedupe-window", 60*time.Second, "runtime alert dedupe window (negative disables)")
	sessionTTL := fs.Duration("session-ttl", 30*time.Minute, "runtime idle session TTL (negative disables)")
	interval := fs.Duration("interval", time.Second, "process collector poll interval")
	collect := fs.Bool("collect", true, "run the local process collector")
	ebpf := fs.Bool("ebpf", false, "run the Linux eBPF collector instead of the process collector (requires root)")
	tapListen := fs.String("tap", "", "run the LLM tap proxy on this address (e.g. :8088)")
	upstream := fs.String("upstream", "https://api.openai.com", "LLM tap upstream base URL")
	upstreamKey := fs.String("upstream-key", "", "optional API key injected by the LLM tap")
	spoolDir := fs.String("spool-dir", "", "directory for buffering undelivered events when --core-url is unreachable (default: OS temp dir)")
	spoolMaxFiles := fs.Int("spool-max-files", 1000, "maximum number of spooled event batch files")
	if err := fs.Parse(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *coreURL != "" {
		runner, err := agentrun.New(agentrun.Config{
			CoreURL: *coreURL, Token: *token, Host: *host, Interval: *interval,
			Collect: *collect, EBPF: *ebpf, TapListen: *tapListen, Upstream: *upstream, UpstreamKey: *upstreamKey,
			SpoolDir: *spoolDir, SpoolMaxFiles: *spoolMaxFiles,
		})
		if err != nil {
			log.Fatalf("runtime agent: %v", err)
		}
		if err := runner.Run(ctx); err != nil {
			log.Fatalf("runtime agent: %v", err)
		}
		return
	}

	st, err := store.New(*dbDSN)
	if err != nil {
		log.Fatalf("store: %v", err)
	}
	defer st.Close()
	cfg := runtime.Config{Host: *host, DedupeWindow: *dedupeWindow, SessionTTL: *sessionTTL}
	if *enforceProcess != "" {
		enf, err := response.NewProcessEnforcer(*enforceProcess)
		if err != nil {
			log.Fatalf("enforce process: %v", err)
		}
		cfg.Enforcer = enf
	}
	if *rulesPath != "" {
		rules, err := detect.LoadRules(*rulesPath)
		if err != nil {
			log.Fatalf("rules: %v", err)
		}
		cfg.ExtraRules = rules
	}
	if *responsePolicy != "" {
		p, err := response.LoadPolicy(*responsePolicy)
		if err != nil {
			log.Fatalf("response policy: %v", err)
		}
		cfg.Policy = p
	}
	eng, err := runtime.NewEngine(st, cfg)
	if err != nil {
		log.Fatalf("runtime engine: %v", err)
	}
	apiSrv := api.New(api.Options{Store: st, Runtime: eng, Token: *token, Version: version.Version})
	srv := &http.Server{Addr: *listen, Handler: apiSrv.Handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second}
	errCh := make(chan error, 2)
	go func() {
		log.Printf("praesul-runtime %s listening on %s", version.Version, *listen)
		errCh <- srv.ListenAndServe()
	}()

	runner, err := agentrun.New(agentrun.Config{
		Engine: eng, Host: *host, Interval: *interval,
		Collect: *collect, EBPF: *ebpf, TapListen: *tapListen, Upstream: *upstream, UpstreamKey: *upstreamKey,
		SpoolDir: *spoolDir, SpoolMaxFiles: *spoolMaxFiles,
	})
	if err != nil {
		log.Fatalf("runtime agent: %v", err)
	}
	go func() { errCh <- runner.Run(ctx) }()

	select {
	case <-ctx.Done():
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("runtime error: %v", err)
		}
		stop()
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
