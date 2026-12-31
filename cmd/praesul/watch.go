package main

import (
	"fmt"
	"os"

	"github.com/warm3snow/praesul/pkg/core/watch"
)

func runPreflightWatch(args []string) error {
	return watch.RunPreflightCommand(args, "./praesul.db")
}

func runtimeUsage() {
	fmt.Fprint(os.Stderr, `Praesul Runtime Engine

Usage:
  praesul runtime watch [flags]      Interactive Runtime dashboard

Run "praesul runtime watch --help" for flags.
`)
}

func runRuntimeCLI(args []string) error {
	if len(args) > 0 && args[0] == "watch" {
		return watch.RunRuntimeCommand(args[1:], "./praesul.db")
	}
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		runtimeUsage()
		return nil
	}
	runtimeUsage()
	return fmt.Errorf("unknown runtime command %q", args[0])
}
