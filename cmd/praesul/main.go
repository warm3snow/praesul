// Command praesul is the unified Praesul CLI and all-in-one control plane.
//
//	praesul serve                 run Core API + Preflight Engine + Runtime Engine
//	praesul preflight scan ...    run a preflight scan from the CLI (JSON/SARIF)
//	praesul preflight watch ...   interactive Preflight Engine dashboard
//	praesul runtime watch ...     interactive Runtime Engine dashboard
//	praesul version               print version
package main

import (
	"fmt"
	"os"

	"github.com/warm3snow/praesul/pkg/version"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = runServe(os.Args[2:])
	case "preflight":
		err = runPreflightCLI(os.Args[2:])
	case "runtime":
		err = runRuntimeCLI(os.Args[2:])
	case "version", "--version", "-v":
		fmt.Printf("praesul %s — %s\n", version.Version, version.Tagline)
	case "help", "--help", "-h":
		usage()
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `Praesul — AI agent security platform
Preflight before launch. Runtime in production.

Usage:
  praesul serve [flags]                  Start the all-in-one control plane
  praesul preflight scan [flags]         Run a Preflight scan (agent|mcp|skill|model|infra|bundle)
  praesul preflight watch [flags]        Interactive Preflight dashboard
  praesul runtime watch [flags]          Interactive Runtime dashboard
  praesul version                        Print version
  praesul help                           Show this help

Run "praesul <command> --help" for command flags.
`)
}
