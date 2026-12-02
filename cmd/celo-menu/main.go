// Command celo-menu is the Windows GUI-subsystem helper binary invoked by
// Windows Explorer's right-click Celo submenu. It coalesces multi-file Explorer
// launches over a per-user named pipe and drives native dialogs via desktop/dialog.
package main

import (
	"context"
	"os"
	"os/signal"

	"github.com/rrivera/celo/desktop/dialog"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	ui := dialog.NewZenityPrompter()
	if err := RunMenuAction(ctx, os.Args[1:], ui); err != nil {
		if !isCanceled(err) {
			_ = ui.NotifyError("Celo", err.Error())
		}
		os.Exit(1)
	}
}
