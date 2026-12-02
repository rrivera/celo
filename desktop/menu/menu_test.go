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

func TestLinuxMenuInstallIdempotencyAndSpaces(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux-only menu filesystem test")
	}

	tmp := t.TempDir()
	dataHome := filepath.Join(tmp, "data")
	configHome := filepath.Join(tmp, "config")
	thunarDir := filepath.Join(configHome, "Thunar")
	if err := os.MkdirAll(thunarDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Pre-existing Thunar uca.xml with a custom user action.
	const existingUCA = `<?xml version="1.0" encoding="UTF-8"?>
<actions>
<action>
	<icon>utilities-terminal</icon>
	<name>Open Terminal Here</name>
	<unique-id>user-custom-1</unique-id>
	<command>exo-open --working-directory %f --launch TerminalEmulator</command>
	<description>Custom user action</description>
	<patterns>*</patterns>
	<directories/>
</action>
</actions>
`
	ucaPath := filepath.Join(thunarDir, "uca.xml")
	if err := os.WriteFile(ucaPath, []byte(existingUCA), 0o644); err != nil {
		t.Fatal(err)
	}

	// Create a real stub binary inside a path with spaces so ValidateMenuBinaryPath succeeds.
	binDir := filepath.Join(tmp, "My Celo Tools")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	binWithSpaces := filepath.Join(binDir, "celo-menu")
	if err := os.WriteFile(binWithSpaces, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	opts := Options{
		MenuBinaryPath: binWithSpaces,
		XDGDataHome:    dataHome,
		XDGConfigHome:  configHome,
		LookPath: func(name string) (string, error) {
			return "/usr/bin/" + name, nil
		},
	}

	// Non-existent MenuBinaryPath must be rejected.
	badOpts := opts
	badOpts.MenuBinaryPath = filepath.Join(tmp, "missing-celo-menu")
	if _, err := Install(badOpts); err == nil {
		t.Fatal("Install with nonexistent MenuBinaryPath expected error, got nil")
	}

	// Install twice to verify idempotency.
	rep1, err := Install(opts)
	if err != nil {
		t.Fatalf("Install #1: %v", err)
	}
	if len(rep1.Targets) != 4 {
		t.Fatalf("Targets = %v, want 4 (dolphin, nemo, nautilus, thunar)", rep1.Targets)
	}
	if _, err := Install(opts); err != nil {
		t.Fatalf("Install #2: %v", err)
	}

	// Dolphin servicemenu checks (-- %F and quoted binary path).
	dolphinFile := filepath.Join(dataHome, "kio", "servicemenus", "celo.desktop")
	dolphinData, err := os.ReadFile(dolphinFile)
	if err != nil {
		t.Fatalf("read dolphin desktop: %v", err)
	}
	if !strings.Contains(string(dolphinData), `"`+binWithSpaces+`" encrypt -rm-source -- %F`) {
		t.Fatalf("dolphin desktop missing hardened Exec line:\n%s", string(dolphinData))
	}

	// Nemo actions checks (-- %F and quoted binary path).
	nemoFile := filepath.Join(dataHome, "nemo", "actions", "celo-05obfuscate.nemo_action")
	nemoData, err := os.ReadFile(nemoFile)
	if err != nil {
		t.Fatalf("read nemo action: %v", err)
	}
	if !strings.Contains(string(nemoData), `"`+binWithSpaces+`" obfuscate -- %F`) {
		t.Fatalf("nemo action missing hardened Exec line:\n%s", string(nemoData))
	}

	// Nautilus script checks (executable, shell-quoted path, and -- before files).
	nautScript := filepath.Join(dataHome, "nautilus", "scripts", "Celo", "Encrypt (delete source)")
	nautInfo, err := os.Stat(nautScript)
	if err != nil {
		t.Fatalf("stat nautilus script: %v", err)
	}
	if nautInfo.Mode().Perm()&0o111 == 0 {
		t.Fatalf("nautilus script is not executable: %o", nautInfo.Mode().Perm())
	}
	nautData, _ := os.ReadFile(nautScript)
	if !strings.Contains(string(nautData), "'"+binWithSpaces+"'") || !strings.Contains(string(nautData), `-- "${files[@]}"`) {
		t.Fatalf("nautilus script missing hardened exec line:\n%s", string(nautData))
	}

	// Thunar uca.xml checks: custom action preserved + no duplicate Celo entries after 2 installs.
	ucaAfterInstall, err := os.ReadFile(ucaPath)
	if err != nil {
		t.Fatal(err)
	}
	ucaStr := string(ucaAfterInstall)
	if !strings.Contains(ucaStr, "Open Terminal Here") || !strings.Contains(ucaStr, "<directories/>") {
		t.Fatalf("existing Thunar action was damaged:\n%s", ucaStr)
	}
	if count := strings.Count(ucaStr, "celo-v2-01encrypt"); count != 1 {
		t.Fatalf("expected 1 celo-v2-01encrypt in uca.xml after 2 installs, got %d", count)
	}
	if !strings.Contains(ucaStr, `-- %F`) {
		t.Fatalf("Thunar uca.xml missing -- %%F separator:\n%s", ucaStr)
	}

	// Uninstall removes all Celo entries while preserving Open Terminal Here.
	if _, err := Uninstall(opts); err != nil {
		t.Fatalf("Uninstall: %v", err)
	}
	if _, err := os.Stat(dolphinFile); !os.IsNotExist(err) {
		t.Fatalf("dolphin desktop not removed")
	}
	if _, err := os.Stat(nemoFile); !os.IsNotExist(err) {
		t.Fatalf("nemo action not removed")
	}
	if _, err := os.Stat(nautScript); !os.IsNotExist(err) {
		t.Fatalf("nautilus script not removed")
	}
	ucaAfterUninstall, err := os.ReadFile(ucaPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(ucaAfterUninstall), "Open Terminal Here") {
		t.Fatalf("existing Thunar action lost on uninstall:\n%s", string(ucaAfterUninstall))
	}
	if strings.Contains(string(ucaAfterUninstall), "celo-v2-") {
		t.Fatalf("celo entries remained in uca.xml after uninstall:\n%s", string(ucaAfterUninstall))
	}
}

func TestUnsupportedOSReturnsErrUnsupportedOS(t *testing.T) {
	if runtime.GOOS == "linux" || runtime.GOOS == "windows" {
		t.Skip("linux/windows have context menu implementations")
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
