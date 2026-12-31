package watch

import (
	"context"
	"errors"
	"flag"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/warm3snow/praesul/pkg/store"
)

// RunPreflightCommand parses watch flags, opens the store and runs the
// Preflight dashboard.
func RunPreflightCommand(args []string, defaultDB string) error {
	return runCommand("preflight watch", args, defaultDB, RunPreflight)
}

// RunRuntimeCommand parses watch flags, opens the store and runs the Runtime
// dashboard.
func RunRuntimeCommand(args []string, defaultDB string) error {
	return runCommand("runtime watch", args, defaultDB, RunRuntime)
}

func runCommand(name string, args []string, defaultDB string, run func(context.Context, *store.Store, Options) error) error {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	if env := os.Getenv("PRAESUL_DB"); env != "" {
		defaultDB = env
	}
	dbDSN := fs.String("db", defaultDB, "storage DSN: SQLite path (empty for in-memory) or postgres:// URL")
	interval := fs.Duration("interval", time.Second, "refresh interval")
	once := fs.Bool("once", false, "print one snapshot and exit")
	noColor := fs.Bool("no-color", false, "disable ANSI colors")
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
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return run(ctx, st, Options{Refresh: *interval, Once: *once, NoColor: *noColor})
}
