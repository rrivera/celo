// Command celo is the CLI for streaming AES-256-GCM file encryption (.celo),
// fast in-place sparse obfuscation (.celob), keyfile generation, and Windows
// context menu registration.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/rrivera/celo/internal/termutil"
)

// version is overridden at build time via -ldflags "-X main.version=...".
var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	code := Run(ctx, os.Args[1:], os.Getenv, os.Stdout, os.Stderr, termutil.ContextPasswordReader(ctx))
	os.Exit(code)
}
