package dialog

import (
	"context"
	"errors"
)

// Method represents the credential source chosen in a GUI prompt.
type Method uint8

const (
	MethodPassphrase Method = iota + 1
	MethodKeyFile
)

// ErrCanceled indicates the user canceled or dismissed a dialog.
var ErrCanceled = errors.New("dialog canceled")

// ProgressHandle updates and closes an active native progress dialog.
type ProgressHandle interface {
	SetPercent(pct int) error
	SetText(text string) error
	Close() error
}

// Prompter abstracts native OS dialogs so GUI flows can be tested without a display server.
type Prompter interface {
	Password(title, prompt string) ([]byte, error)
	ConfirmPassword(title, prompt string) ([]byte, error)
	SelectKeyFile(title string) (string, error)
	ChooseCredentialMethod(title string) (Method, error)
	ConfirmOverwrite(path string) (bool, error)
	StartProgress(parent context.Context, title, text string) (context.Context, ProgressHandle, context.CancelFunc, error)
	NotifyInfo(title, message string) error
	NotifyError(title, message string) error
}
