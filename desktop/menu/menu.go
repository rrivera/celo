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

// ErrUnsupportedOS is returned when context menu registration is not implemented on the current OS.
var ErrUnsupportedOS = errors.New("context menu unsupported on this OS")

// ActionSpec defines one right-click context menu action under the Celo submenu.
type ActionSpec struct {
	ID    string
	Label string
	Args  []string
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

// Options configures Install and Uninstall. Empty fields default to the current user's environment.
type Options struct {
	MenuBinaryPath string
	XDGDataHome    string
	XDGConfigHome  string
	LookPath       func(string) (string, error)
}

// InstallReport lists the file managers or OS registries updated by Install or Uninstall.
type InstallReport struct {
	Targets []string
}

// FormatWindowsCommand builds a Windows Registry shell command line for celo-menu.exe.
func FormatWindowsCommand(binPath string, args []string) string {
	var b strings.Builder
	b.WriteByte('"')
	b.WriteString(binPath)
	b.WriteByte('"')
	for _, a := range args {
		b.WriteByte(' ')
		b.WriteString(a)
	}
	b.WriteString(` "%1"`)
	return b.String()
}

// ResolveMenuBinaryPath locates the sibling celo-menu binary next to the current
// executable, falling back to $PATH.
func ResolveMenuBinaryPath() (string, error) {
	binName := "celo-menu"
	if runtime.GOOS == "windows" {
		binName = "celo-menu.exe"
	}

	if exe, err := os.Executable(); err == nil {
		sibling := filepath.Join(filepath.Dir(exe), binName)
		if fi, err := os.Stat(sibling); err == nil && !fi.IsDir() {
			return sibling, nil
		}
	}
	if found, err := exec.LookPath(binName); err == nil {
		return found, nil
	}
	return "", fmt.Errorf("could not locate %s next to celo or on PATH (use -bin to specify it)", binName)
}
