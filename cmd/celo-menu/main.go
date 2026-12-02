// Command celo-menu is the right-click context menu helper binary invoked by
// Linux file managers (Dolphin, Nemo, Nautilus, Thunar) and Windows Explorer.
// On Windows it compiles as a GUI-subsystem binary and coalesces multi-file
// Explorer launches over a per-user named pipe, driving native dialogs via
// desktop/dialog.
package main

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"syscall"

	"github.com/rrivera/celo/desktop/dialog"
)

// version is overridden at build time via -ldflags "-X main.version=...".
var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	ui := dialog.NewZenityPrompter()
	if err := RunMenuAction(ctx, os.Args[1:], ui); err != nil {
		if !isCanceled(err) && !errors.Is(err, errAlreadyNotified) {
			_ = ui.NotifyError("Celo", err.Error())
		}
		os.Exit(1)
	}
}
