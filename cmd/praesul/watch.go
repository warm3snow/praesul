package main

import (
	"fmt"

	"github.com/warm3snow/praesul/pkg/core/watch"
)

func runPreflightWatch(args []string) error {
	return watch.RunPreflightCommand(args, "./praesul.db")
}

func runRuntimeCLI(args []string) error {
	if len(args) > 0 && args[0] == "watch" {
		return watch.RunRuntimeCommand(args[1:], "./praesul.db")
	}
	return fmt.Errorf("usage: praesul runtime watch [--db <dsn>] [--interval 1s] [--once] [--no-color]")
}
