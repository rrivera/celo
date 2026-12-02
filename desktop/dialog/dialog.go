// Package dialog defines a testable native OS dialog abstraction and its
// zero-CGo implementation backed by github.com/ncruces/zenity.
package dialog

import (
	"context"
	"errors"
)

// Method represents the credential source chosen in a GUI prompt.
type Method uint8

const (
	// MethodPassphrase indicates the user chose interactive passphrase entry.
	MethodPassphrase Method = iota + 1
	// MethodKeyFile indicates the user chose a portable keyfile from disk.
	MethodKeyFile
)

// ErrCanceled indicates the user canceled or dismissed a dialog.
var ErrCanceled = errors.New("dialog canceled")

// ProgressHandle updates and closes an active native progress dialog.
type ProgressHandle interface {
	// SetPercent updates the progress bar to pct (clamped to 0..100).
	SetPercent(pct int) error
	// SetText updates the status message shown inside the progress dialog.
	SetText(text string) error
	// Close dismisses the progress dialog and releases associated resources.
	Close() error
}

// Prompter abstracts native OS dialogs so GUI flows can be tested without a display server.
type Prompter interface {
	// Password prompts for a hidden passphrase with title and prompt text.
	Password(title, prompt string) ([]byte, error)
	// ConfirmPassword prompts for a passphrase and confirmation, retrying on mismatch.
	ConfirmPassword(title, prompt string) ([]byte, error)
	// SelectKeyFile opens a file picker filtered for Celo keyfiles.
	SelectKeyFile(title string) (string, error)
	// ChooseCredentialMethod asks the user to pick between Passphrase and Keyfile.
	ChooseCredentialMethod(title string) (Method, error)
	// ConfirmOverwrite asks whether to replace an existing file at path.
	// Clicking Skip/Cancel returns (false, nil) rather than an error.
	ConfirmOverwrite(path string) (bool, error)
	// StartProgress opens a cancellable progress dialog derived from parent.
	// Clicking Cancel in the UI cancels the returned context.
	StartProgress(parent context.Context, title, text string) (context.Context, ProgressHandle, context.CancelFunc, error)
	// NotifyInfo displays an informational modal dialog.
	NotifyInfo(title, message string) error
	// NotifyError displays an error modal dialog.
	NotifyError(title, message string) error
}
