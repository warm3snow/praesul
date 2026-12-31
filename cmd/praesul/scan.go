package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/warm3snow/praesul/pkg/model"
	"github.com/warm3snow/praesul/pkg/preflight"
	"github.com/warm3snow/praesul/pkg/preflight/admission"
	"github.com/warm3snow/praesul/pkg/preflight/sarif"
	"github.com/warm3snow/praesul/pkg/store"
)

type optionList map[string]string

func (o optionList) String() string { return fmt.Sprint(map[string]string(o)) }
func (o optionList) Set(v string) error {
	k, val, ok := strings.Cut(v, "=")
	if !ok || strings.TrimSpace(k) == "" {
		return errors.New("option must be key=value")
	}
	o[strings.TrimSpace(k)] = val
	return nil
}

func preflightUsage() {
	fmt.Fprint(os.Stderr, `Praesul Preflight Engine

Usage:
  praesul preflight scan [flags]     Run a preflight scan (agent|mcp|skill|model|infra|bundle)
  praesul preflight watch [flags]    Interactive Preflight dashboard

Run "praesul preflight scan --help" or "praesul preflight watch --help" for flags.
`)
}

func runPreflightCLI(args []string) error {
	if len(args) > 0 && args[0] == "watch" {
		return runPreflightWatch(args[1:])
	}
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		preflightUsage()
		return nil
	}
	if args[0] != "scan" {
		preflightUsage()
		return fmt.Errorf("unknown preflight command %q", args[0])
	}
	fs := flag.NewFlagSet("preflight scan", flag.ContinueOnError)
	kind := fs.String("kind", "", "scan kind: agent|mcp|skill|model|infra|bundle")
	target := fs.String("target", "", "scan target: path, directory or URL")
	agentID := fs.String("agent-id", "", "optional registered agent id")
	agentVersion := fs.String("agent-version", "", "optional agent version")
	dbDSN := fs.String("db", "", "optional storage DSN (SQLite path or postgres:// URL) to persist findings/passport")
	admissionPolicy := fs.String("admission-policy", "", "YAML admission policy path")
	format := fs.String("format", "json", "output format: json|sarif")
	failOn := fs.String("fail-on", "reject", "exit non-zero on verdict: reject|conditional|none")
	opts := optionList{}
	fs.Var(opts, "option", "scanner option as key=value (repeatable), e.g. -option model=gpt-4o -option api_key=...)")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if *kind == "" || *target == "" {
		return errors.New("--kind and --target are required")
	}
	if *format != "json" && *format != "sarif" {
		return errors.New("--format must be json or sarif")
	}

	st, err := store.New(*dbDSN)
	if err != nil {
		return err
	}
	defer st.Close()
	peOpts := preflight.Options{}
	if *admissionPolicy != "" {
		p, err := admission.LoadPolicy(*admissionPolicy)
		if err != nil {
			return err
		}
		peOpts.AdmissionPolicy = &p
	}
	eng := preflight.DefaultEngine(st, peOpts)
	defer eng.Close()
	res, err := eng.Run(context.Background(), model.ScanRequest{
		Kind:         model.ScanKind(strings.ToLower(*kind)),
		AgentID:      *agentID,
		AgentVersion: *agentVersion,
		Target:       *target,
		Options:      map[string]string(opts),
	})
	if err != nil {
		return err
	}

	if *format == "sarif" {
		if err := sarif.Write(os.Stdout, res.Findings); err != nil {
			return err
		}
	} else {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			return err
		}
	}

	verdict := res.Run.Summary.Verdict
	if res.Passport != nil {
		verdict = res.Passport.Verdict
	}
	switch strings.ToLower(*failOn) {
	case "none", "":
		return nil
	case "conditional":
		if verdict == model.VerdictReject || verdict == model.VerdictConditional {
			return fmt.Errorf("admission verdict: %s", verdict)
		}
	case "reject":
		if verdict == model.VerdictReject {
			return fmt.Errorf("admission verdict: %s", verdict)
		}
	default:
		return errors.New("--fail-on must be reject, conditional or none")
	}
	return nil
}
