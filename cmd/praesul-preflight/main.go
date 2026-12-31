// Command praesul-preflight runs the Preflight Engine as a standalone HTTP
// service (pre-launch red team, MCP/Skill/Model/Infra scans and admission).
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
	"github.com/warm3snow/praesul/pkg/core/watch"
	"github.com/warm3snow/praesul/pkg/preflight"
	"github.com/warm3snow/praesul/pkg/preflight/admission"
	"github.com/warm3snow/praesul/pkg/store"
	"github.com/warm3snow/praesul/pkg/version"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "watch" {
		if err := watch.RunPreflightCommand(os.Args[2:], "./praesul-preflight.db"); err != nil {
			log.Fatalf("watch: %v", err)
		}
		return
	}
	fs := flag.NewFlagSet("praesul-preflight", flag.ContinueOnError)
	listen := fs.String("listen", ":8081", "HTTP listen address")
	dbDSN := fs.String("db", envOr("PRAESUL_DB", "./praesul-preflight.db"), "storage DSN: SQLite path (empty for in-memory) or postgres:// URL")
	token := fs.String("token", os.Getenv("PRAESUL_TOKEN"), "bearer token for API auth")
	admissionPolicy := fs.String("admission-policy", "", "YAML admission policy path")
	scanWorkers := fs.Int("scan-workers", 2, "preflight async scan workers")
	scanQueue := fs.Int("scan-queue", 64, "preflight async scan queue size")
	scanTimeout := fs.Duration("scan-timeout", 5*time.Minute, "per-scan timeout")
	if err := fs.Parse(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		os.Exit(2)
	}

	st, err := store.New(*dbDSN)
	if err != nil {
		log.Fatalf("store: %v", err)
	}
	defer st.Close()
	opts := preflight.Options{Workers: *scanWorkers, QueueSize: *scanQueue, ScanTimeout: *scanTimeout}
	if *admissionPolicy != "" {
		p, err := admission.LoadPolicy(*admissionPolicy)
		if err != nil {
			log.Fatalf("admission policy: %v", err)
		}
		opts.AdmissionPolicy = &p
	}
	eng := preflight.DefaultEngine(st, opts)
	defer eng.Close()
	apiSrv := api.New(api.Options{Store: st, Preflight: eng, Token: *token, Version: version.Version})
	srv := &http.Server{Addr: *listen, Handler: apiSrv.Handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errCh := make(chan error, 1)
	go func() {
		log.Printf("praesul-preflight %s listening on %s", version.Version, *listen)
		errCh <- srv.ListenAndServe()
	}()
	select {
	case <-ctx.Done():
	case err := <-errCh:
		if !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("server: %v", err)
		}
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		fmt.Fprintf(os.Stderr, "shutdown: %v\n", err)
	}
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
