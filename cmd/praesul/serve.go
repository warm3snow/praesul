package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/warm3snow/praesul/pkg/core/api"
	"github.com/warm3snow/praesul/pkg/preflight"
	"github.com/warm3snow/praesul/pkg/preflight/admission"
	"github.com/warm3snow/praesul/pkg/runtime"
	agentrun "github.com/warm3snow/praesul/pkg/runtime/agent"
	"github.com/warm3snow/praesul/pkg/runtime/detect"
	"github.com/warm3snow/praesul/pkg/runtime/response"
	"github.com/warm3snow/praesul/pkg/store"
	"github.com/warm3snow/praesul/pkg/version"
)

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	listen := fs.String("listen", ":8080", "HTTP listen address")
	dbDSN := fs.String("db", envOr("PRAESUL_DB", "./praesul.db"), "storage DSN: SQLite path (empty for in-memory) or postgres:// URL")
	token := fs.String("token", os.Getenv("PRAESUL_TOKEN"), "bearer token for API auth (empty disables auth)")
	host := fs.String("host", "", "host identifier for runtime events (default: hostname)")
	admissionPolicy := fs.String("admission-policy", "", "YAML admission policy path")
	scanWorkers := fs.Int("scan-workers", 2, "preflight async scan workers")
	scanQueue := fs.Int("scan-queue", 64, "preflight async scan queue size")
	scanTimeout := fs.Duration("scan-timeout", 5*time.Minute, "per-scan timeout")
	rulesPath := fs.String("rules", "", "extra runtime detection rules YAML path")
	responsePolicy := fs.String("response-policy", "", "YAML runtime response policy path")
	enforceProcess := fs.String("enforce-process", "", "on policy block, signal the agent process: freeze|kill (opt-in)")
	dedupeWindow := fs.Duration("dedupe-window", 60*time.Second, "runtime alert dedupe window (negative disables)")
	sessionTTL := fs.Duration("session-ttl", 30*time.Minute, "runtime idle session TTL (negative disables)")
	collect := fs.Bool("collect", false, "also run the local process collector")
	ebpf := fs.Bool("ebpf", false, "also run the Linux eBPF collector (replaces the process collector)")
	interval := fs.Duration("interval", time.Second, "process collector poll interval")
	tapListen := fs.String("tap", "", "also run the LLM tap proxy on this address (e.g. :8088)")
	upstream := fs.String("upstream", "https://api.openai.com", "LLM tap upstream base URL")
	upstreamKey := fs.String("upstream-key", "", "optional API key injected by the LLM tap")
	noPreflight := fs.Bool("no-preflight", false, "disable the Preflight Engine")
	noRuntime := fs.Bool("no-runtime", false, "disable the Runtime Engine")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	st, err := store.New(*dbDSN)
	if err != nil {
		return err
	}
	defer st.Close()

	opts := api.Options{Store: st, Token: *token, Version: version.Version}

	if !*noPreflight {
		peOpts := preflight.Options{Workers: *scanWorkers, QueueSize: *scanQueue, ScanTimeout: *scanTimeout}
		if *admissionPolicy != "" {
			p, err := admission.LoadPolicy(*admissionPolicy)
			if err != nil {
				return err
			}
			peOpts.AdmissionPolicy = &p
		}
		opts.Preflight = preflight.DefaultEngine(st, peOpts)
		defer opts.Preflight.Close()
	}

	var re *runtime.Engine
	if !*noRuntime {
		cfg := runtime.Config{Host: *host, DedupeWindow: *dedupeWindow, SessionTTL: *sessionTTL}
		if *enforceProcess != "" {
			enf, err := response.NewProcessEnforcer(*enforceProcess)
			if err != nil {
				return err
			}
			cfg.Enforcer = enf
		}
		if *rulesPath != "" {
			rules, err := detect.LoadRules(*rulesPath)
			if err != nil {
				return err
			}
			cfg.ExtraRules = rules
		}
		if *responsePolicy != "" {
			p, err := response.LoadPolicy(*responsePolicy)
			if err != nil {
				return err
			}
			cfg.Policy = p
		}
		re, err = runtime.NewEngine(st, cfg)
		if err != nil {
			return err
		}
		opts.Runtime = re
	}

	srv := &http.Server{
		Addr:              *listen,
		Handler:           api.New(opts).Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var runnerErr chan error
	if (*collect || *ebpf || *tapListen != "") && re != nil {
		runner, err := agentrun.New(agentrun.Config{
			Engine: re, Host: *host, Interval: *interval,
			Collect: *collect, EBPF: *ebpf, TapListen: *tapListen,
			Upstream: *upstream, UpstreamKey: *upstreamKey,
		})
		if err != nil {
			return err
		}
		runnerErr = make(chan error, 1)
		go func() { runnerErr <- runner.Run(ctx) }()
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("praesul %s listening on %s (preflight=%v runtime=%v db=%q)", version.Version, *listen, opts.Preflight != nil, opts.Runtime != nil, *dbDSN)
		errCh <- srv.ListenAndServe()
	}()

	select {
	case <-ctx.Done():
		log.Printf("shutting down")
	case err := <-errCh:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case err := <-runnerErr:
		if err != nil {
			return err
		}
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("shutdown: %w", err)
	}
	return nil
}
