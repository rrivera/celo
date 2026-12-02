package main

import (
	"context"
	"os"
	"os/signal"

	"github.com/rrivera/celo/internal/termutil"
)

var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	code := Run(ctx, os.Args[1:], os.Getenv, os.Stdout, os.Stderr, termutil.DefaultPasswordReader())
	os.Exit(code)
}
