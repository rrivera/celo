// Package menu manages per-user OS right-click context menu registration for
// Celo (Linux file managers Dolphin/Nemo/Nautilus/Thunar and Windows Explorer
// HKCU Registry; returns ErrUnsupportedOS elsewhere).
package menu

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// ErrUnsupportedOS is returned when context menu registration is not
// implemented on the current OS.
var ErrUnsupportedOS = errors.New("context menu unsupported on this OS")

// ActionSpec defines one right-click context menu action under the Celo submenu.
type ActionSpec struct {
	// ID is the stable action identifier determining display order.
	ID string
	// Label is the menu item text displayed to the user.
	Label string
	// Args are the subcommand and flags passed to celo-menu before the file
	// path.
	Args []string
}

// DefaultActions returns the six Celo context menu actions in display order.
func DefaultActions() []ActionSpec {
	return []ActionSpec{
		{ID: "01encrypt", Label: "Encrypt", Args: []string{"encrypt"}},
		{ID: "02encrypt_rm", Label: "Encrypt (delete source)", Args: []string{"encrypt", "-rm-source"}},
		{ID: "03decrypt", Label: "Decrypt", Args: []string{"decrypt"}},
		{ID: "04decrypt_rm", Label: "Decrypt (delete source)", Args: []string{"decrypt", "-rm-source"}},
		{ID: "05obfuscate", Label: "Obfuscate (Fast)", Args: []string{"obfuscate"}},
		{ID: "06unobfuscate", Label: "Unobfuscate", Args: []string{"unobfuscate"}},
	}
}

// Options configures Install and Uninstall. Empty fields default to the
// current user's environment.
type Options struct {
	// MenuBinaryPath is an explicit path to celo-menu (celo-menu.exe on
	// Windows); auto-detected when empty.
	MenuBinaryPath string
	// XDGDataHome overrides $XDG_DATA_HOME (~/.local/share) on Linux.
	XDGDataHome string
	// XDGConfigHome overrides $XDG_CONFIG_HOME (~/.config) on Linux.
	XDGConfigHome string
	// LookPath overrides exec.LookPath for file manager detection on Linux.
	LookPath func(string) (string, error)
}

// InstallReport lists the OS integration targets updated by Install or
// Uninstall.
type InstallReport struct {
	// Targets lists the modified target identifiers (e.g. "dolphin", "nemo",
	// "nautilus", "thunar", or "windows-explorer-hkcu").
	Targets []string
}

// FormatWindowsCommand builds a Windows Registry shell command line for the
// compiled celo-menu.exe, inserting "--" before "%1" so filenames beginning
// with '-' are never parsed as flags.
func FormatWindowsCommand(binPath string, args []string) string {
	var b strings.Builder
	b.WriteByte('"')
	b.WriteString(binPath)
	b.WriteByte('"')
	for _, a := range args {
		b.WriteByte(' ')
		b.WriteString(a)
	}
	b.WriteString(` -- "%1"`)
	return b.String()
}

// ValidateMenuBinaryPath canonicalizes binPath to an absolute regular file path
// and rejects quotes or control characters that could corrupt desktop or
// Registry command strings.
func ValidateMenuBinaryPath(binPath string) (string, error) {
	if binPath == "" {
		return "", errors.New("menu binary path must not be empty")
	}
	for _, r := range binPath {
		if r == '"' || r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("menu binary path contains invalid character: %q", binPath)
		}
	}
	abs, err := filepath.Abs(binPath)
	if err != nil {
		return "", fmt.Errorf("resolve absolute menu binary path: %w", err)
	}
	fi, err := os.Stat(abs)
	if err != nil {
		return "", fmt.Errorf("stat menu binary %q: %w", abs, err)
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("menu binary %q is not a regular file", abs)
	}
	return abs, nil
}

// ResolveMenuBinaryPath locates the sibling celo-menu binary next to the
// current executable, falling back to $PATH, and validates the resolved path.
func ResolveMenuBinaryPath() (string, error) {
	binName := "celo-menu"
	if runtime.GOOS == "windows" {
		binName = "celo-menu.exe"
	}

	if exe, err := os.Executable(); err == nil {
		sibling := filepath.Join(filepath.Dir(exe), binName)
		if validated, err := ValidateMenuBinaryPath(sibling); err == nil {
			return validated, nil
		}
	}
	if found, err := exec.LookPath(binName); err == nil {
		return ValidateMenuBinaryPath(found)
	}
	return "", fmt.Errorf("could not locate %s next to celo or on PATH (use -bin to specify it)", binName)
}
