// Command celo is the CLI for streaming AES-256-GCM file encryption (.celo),
// fast in-place sparse obfuscation (.celob), keyfile generation, and Windows
// context menu registration.
package main

import (
	"context"
	"os"
	"os/signal"

	"github.com/rrivera/celo/internal/termutil"
)

// version is overridden at build time via -ldflags "-X main.version=...".
var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	code := Run(ctx, os.Args[1:], os.Getenv, os.Stdout, os.Stderr, termutil.DefaultPasswordReader())
	os.Exit(code)
}
