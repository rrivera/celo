package menu

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestDefaultActionsAndWindowsCommandFormatting(t *testing.T) {
	actions := DefaultActions()
	if len(actions) != 6 {
		t.Fatalf("len(DefaultActions) = %d, want 6", len(actions))
	}

	got := FormatWindowsCommand(`C:\Program Files\Celo\celo-menu.exe`, []string{"encrypt", "-rm-source"})
	want := `"C:\Program Files\Celo\celo-menu.exe" encrypt -rm-source -- "%1"`
	if got != want {
		t.Fatalf("FormatWindowsCommand:\ngot  %s\nwant %s", got, want)
	}
}

func TestValidateMenuBinaryPath(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "celo-menu.exe")
	if err := os.WriteFile(bin, []byte("stub"), 0o755); err != nil {
		t.Fatal(err)
	}

	got, err := ValidateMenuBinaryPath(bin)
	if err != nil {
		t.Fatalf("ValidateMenuBinaryPath valid: %v", err)
	}
	if !filepath.IsAbs(got) {
		t.Fatalf("expected absolute path, got %q", got)
	}

	for _, bad := range []string{"", filepath.Join(dir, "missing.exe"), dir, bin + `"bad`, bin + "\n"} {
		if _, err := ValidateMenuBinaryPath(bad); err == nil {
			t.Fatalf("ValidateMenuBinaryPath(%q) expected error, got nil", bad)
		}
	}
}

func TestNonWindowsReturnsUnsupportedOS(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("non-windows test")
	}
	if _, err := Install(Options{}); !errors.Is(err, ErrUnsupportedOS) {
		t.Fatalf("Install: got %v, want ErrUnsupportedOS", err)
	}
	if _, err := Uninstall(Options{}); !errors.Is(err, ErrUnsupportedOS) {
		t.Fatalf("Uninstall: got %v, want ErrUnsupportedOS", err)
	}
}

func TestRootPackageHasZeroDesktopDeps(t *testing.T) {
	cmd := exec.Command("go", "list", "-deps", "github.com/rrivera/celo")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps: %v\n%s", err, string(out))
	}
	for _, forbidden := range []string{"desktop", "zenity", "go-winio", "golang.org/x/term"} {
		if strings.Contains(string(out), forbidden) {
			t.Fatalf("root celo package transitively imports forbidden dependency %q", forbidden)
		}
	}
}
